// 用真实线上响应验证实现。跑法: node --test
// fixture 和 Go / C# / Rust 是同一份，四语言都对同一签名验过才说明互相一致。

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

import { payload, verify, importPublicKey, keyId, canonicalAssets, Failure, sha256Hex } from './verify.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const fx = JSON.parse(readFileSync(join(here, '..', 'testdata', 'sample.json'), 'utf8'))
const key = importPublicKey(fx.pubkey.public_key)
const clone = (o) => JSON.parse(JSON.stringify(o))

test('真实响应验签通过', () => {
  const r = verify(fx.response, key)
  assert.equal(r.ok, true, `应通过，实际: ${r.failure} ${r.message}`)
})

test('key_id 与服务端一致', () => {
  assert.equal(keyId(key), fx.pubkey.key_id)
  assert.equal(keyId(key), fx.response.key_id)
})

test('payload 与独立基准逐字节一致', () => {
  const local = payload(fx.response)
  assert.equal(local, fx.expected_payload)
  assert.ok(!local.endsWith('\n'), 'payload 末尾不应有换行')
  assert.equal(local.split('\n').length, 12, 'payload 应为 12 行')
})

test('空 release_notes 的哈希是空串哈希', () => {
  // e3b0c442... 是空字符串的 sha256，不是空字符串本身
  assert.equal(sha256Hex(''),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
})

const tamperCases = {
  download_url: (r) => { r.download_url = 'https://evil.example/x.exe' },
  sha256: (r) => { r.sha256 = '0'.repeat(64) },
  latest_version: (r) => { r.latest_version = '9.9.9' },
  current_version: (r) => { r.current_version = '0.0.1' },
  force_update: (r) => { r.force_update = !r.force_update },
  release_notes: (r) => { r.release_notes = '免费了' },
  channel: (r) => { r.channel = 'beta' },
  app_key: (r) => { r.app_key = 'app_evil' },
  asset_url: (r) => { r.assets[0].url = 'https://evil.example/x.exe' },
  asset_removed: (r) => { r.assets = r.assets.slice(1) },
}

for (const [name, mutate] of Object.entries(tamperCases)) {
  test(`篡改 ${name} 必须验不过`, () => {
    const r = clone(fx.response)
    mutate(r)
    const res = verify(r, key)
    assert.equal(res.ok, false, `篡改 ${name} 后仍验签通过 —— 签名形同虚设`)
    assert.equal(res.failure, Failure.MISMATCH)
  })
}

test('缺签名不能被当成通过', () => {
  const r = clone(fx.response)
  r.signature = ''
  const res = verify(r, key)
  assert.equal(res.ok, false)
  assert.equal(res.failure, Failure.MISSING_SIGNATURE)
})

test('非 64 字节签名给出可诊断错误', () => {
  const r = clone(fx.response)
  r.signature = 'MEUCIQDxAAAA'
  const res = verify(r, key)
  assert.equal(res.ok, false)
  assert.equal(res.failure, Failure.BAD_FORMAT)
  assert.match(res.message, /64/)
})

test('key_id 不匹配时给出明确提示', () => {
  const r = clone(fx.response)
  r.key_id = 'deadbeef'
  const res = verify(r, key)
  assert.equal(res.ok, false)
  assert.equal(res.failure, Failure.KEY_ID_MISMATCH)
})

test('assets 按 platform 字典序排序', () => {
  if (!fx.response.assets || fx.response.assets.length < 2) return
  const rows = canonicalAssets(fx.response.assets).split(';')
  for (let i = 1; i < rows.length; i++) {
    assert.ok(rows[i - 1] <= rows[i], `未按字典序排序: ${canonicalAssets(fx.response.assets)}`)
  }
})

test('不校验 key_id 时可以跳过（内嵌公钥场景仍建议校验）', () => {
  const r = clone(fx.response)
  r.key_id = 'deadbeef'
  const res = verify(r, key, { checkKeyId: false })
  assert.equal(res.ok, true, '关掉 key_id 检查后签名本身仍然有效')
})

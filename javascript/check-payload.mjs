// 独立的一致性检查：本地算出的 payload 必须和 testdata 里预存的基准逐字节相同。
//
// 这个基准由独立的 Python 实现算出（不是本 SDK 自己生成的），
// 所以它能发现「实现和文档一起走偏」这类问题。
//
// 跑法: node check-payload.mjs

import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import { payload } from './verify.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const fx = JSON.parse(readFileSync(join(here, '..', 'testdata', 'sample.json'), 'utf8'))

const got = payload(fx.response)
const want = fx.expected_payload

if (got !== want) {
  console.error('payload 与基准不一致')
  console.error('得到:', JSON.stringify(got))
  console.error('期望:', JSON.stringify(want))
  process.exit(1)
}

const lines = got.split('\n')
if (lines.length !== 12) {
  console.error(`payload 应为 12 行，实际 ${lines.length} 行`)
  process.exit(1)
}
if (got.endsWith('\n')) {
  console.error('payload 末尾不应有换行')
  process.exit(1)
}

console.log(`payload 一致，共 ${lines.length} 行、${Buffer.byteLength(got, 'utf8')} 字节`)

// BumpAPI 官方 Node 验签实现（Node 18+，零依赖，只用 node:crypto）
//
// 为什么需要一个库而不是一段文档：签名是 ECDSA P-256，但坑全在细节。
//   - 签名是 IEEE P1363（r||s 各 32 字节），Node 的 crypto.verify 必须显式写
//     dsaEncoding: 'ieee-p1363'，默认按 DER 解析，会静默返回 false。
//     ——这条是接入方最容易踩的，报错只会说「验签失败」，看不出是编码问题。
//   - 待签名串 12 行，固定顺序，末尾不加换行。
//   - release_notes 先算 sha256 再拼；空 notes 的哈希是空串哈希，不是空字符串。
//   - assets 按 platform 字典序排序后拼成 a|b|c;d|e|f。

import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto'

/** 待签名串首行。服务端换协议时会变。 */
export const PAYLOAD_VERSION = 'v1'

export const Failure = Object.freeze({
  NONE: 'none',
  MISSING_SIGNATURE: 'missing_signature',
  BAD_FORMAT: 'bad_format',
  MISMATCH: 'mismatch',
  KEY_ID_MISMATCH: 'key_id_mismatch',
  BAD_PUBLIC_KEY: 'bad_public_key',
})

/** 空字符串的 sha256 是 e3b0c442...，不是空串 —— 这里最容易写错。 */
export function sha256Hex(s) {
  return createHash('sha256').update(s ?? '', 'utf8').digest('hex')
}

/**
 * 把多平台包拼成待签名串里 assets 那一行。
 * 必须按 platform 字典序排序：服务端返回顺序不保证稳定，
 * 不排序的话两次请求算出的 payload 不同，签名自然对不上。
 */
export function canonicalAssets(assets) {
  if (!assets || assets.length === 0) return ''
  return assets
    .map((a) => `${a.platform}|${a.url}|${a.sha256}`)
    .sort() // 默认字典序，和 Go sort.Strings 一致
    .join(';')
}

/**
 * 构造待签名的字节串。格式（\n 分隔，末尾不加换行）：
 * v1 / app_key= / current_version= / latest_version= / release_notes_sha256= /
 * force_update= / publish_time= / platform= / download_url= / sha256= / channel= / assets=
 */
export function payload(r) {
  return [
    PAYLOAD_VERSION,
    `app_key=${r.app_key ?? ''}`,
    `current_version=${r.current_version ?? ''}`,
    `latest_version=${r.latest_version ?? ''}`,
    `release_notes_sha256=${sha256Hex(r.release_notes ?? '')}`,
    `force_update=${r.force_update ? 'true' : 'false'}`,
    `publish_time=${r.publish_time ?? ''}`,
    `platform=${r.platform ?? ''}`,
    `download_url=${r.download_url ?? ''}`,
    `sha256=${r.sha256 ?? ''}`,
    `channel=${r.channel ?? ''}`,
    `assets=${canonicalAssets(r.assets)}`,
  ].join('\n')
}

/** 从 SPKI PEM 导入公钥。 */
export function importPublicKey(pem) {
  return createPublicKey(pem)
}

/**
 * 算公钥的 key_id（sha256(SPKI DER) 前 4 字节的十六进制），与服务端一致。
 * 客户端内嵌公钥后可用它核对响应，轮换时能分辨「密钥换了」和「签名坏了」。
 */
export function keyId(key) {
  const der = key.export({ type: 'spki', format: 'der' })
  return createHash('sha256').update(der).digest('hex').slice(0, 8)
}

/**
 * 校验签名。返回 { ok, failure, message }。
 * ok=false 时调用方必须拒绝这次更新，不要把失败当警告。
 */
export function verify(r, key, { checkKeyId = true } = {}) {
  if (!r.signature) {
    return {
      ok: false,
      failure: Failure.MISSING_SIGNATURE,
      message: '响应没有 signature 字段，不能当成验签通过',
    }
  }

  let sig
  try {
    sig = Buffer.from(r.signature, 'base64')
  } catch {
    return { ok: false, failure: Failure.BAD_FORMAT, message: 'signature 不是合法 base64' }
  }

  if (sig.length !== 64) {
    return {
      ok: false,
      failure: Failure.BAD_FORMAT,
      message: `签名应为 64 字节（P1363），实际 ${sig.length} 字节。若上游给的是 DER，需要先拆 r/s`,
    }
  }

  if (checkKeyId && r.key_id) {
    const local = keyId(key)
    if (local !== r.key_id) {
      return {
        ok: false,
        failure: Failure.KEY_ID_MISMATCH,
        message: `本地公钥 key_id=${local}，响应 key_id=${r.key_id}。服务端可能轮换了签名密钥`,
      }
    }
  }

  // 关键：dsaEncoding 必须写 'ieee-p1363'。默认是 DER，会静默返回 false。
  const ok = cryptoVerify('sha256', Buffer.from(payload(r), 'utf8'),
    { key, dsaEncoding: 'ieee-p1363' }, sig)

  return ok
    ? { ok: true, failure: Failure.NONE, message: null }
    : { ok: false, failure: Failure.MISMATCH, message: '签名校验失败，响应可能被篡改' }
}

//! BumpAPI 官方验签实现（Rust）
//!
//! 为什么需要一个库而不是一段文档：签名是 ECDSA P-256，但坑全在细节。
//!   - 签名是 IEEE P1363（r||s 各 32 字节）的 base64，不是 DER。
//!   - 待签名串 12 行，固定顺序，末尾不加换行。
//!   - `release_notes` 先算 sha256 再拼；空 notes 的哈希是空串哈希，不是空字符串。
//!   - assets 按 platform 字典序排序后拼成 a|b|c;d|e|f。
//!
//! 抄错任何一条的后果只有两种：永远验不过（用户卡在旧版），
//! 或者你以为验过了其实没验（签名形同虚设）。后者更危险。

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// 待签名串首行。服务端换协议时会变。
pub const PAYLOAD_VERSION: &str = "v1";

/// 一个平台的安装包。
#[derive(Debug, Clone, Deserialize)]
pub struct Asset {
    pub platform: String,
    pub url: String,
    pub sha256: String,
}

/// `/api/v1/check` 的响应。
#[derive(Debug, Clone, Deserialize)]
pub struct CheckResponse {
    #[serde(default)]
    pub has_update: bool,
    #[serde(default)]
    pub app_key: String,
    #[serde(default)]
    pub current_version: String,
    #[serde(default)]
    pub latest_version: String,
    #[serde(default)]
    pub release_notes: String,
    #[serde(default)]
    pub force_update: bool,
    #[serde(default)]
    pub publish_time: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub download_url: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub channel: String,
    #[serde(default)]
    pub assets: Option<Vec<Asset>>,

    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub signature_alg: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
}

/// 验签失败的原因。调用方据此决定「拒绝更新」还是「更新公钥」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// 响应没有 signature。不能当成验过。
    MissingSignature,
    /// 签名不是合法 base64，或长度不是 64 字节。
    BadSignatureFormat,
    /// 签名校验不通过——响应被篡改，必须拒绝更新。
    SignatureMismatch,
    /// key_id 与本地公钥不符，多半是服务端轮换了密钥。
    KeyIdMismatch,
}

impl Failure {
    pub fn message(&self) -> &'static str {
        match self {
            Failure::MissingSignature => "响应没有 signature 字段，不能当成验签通过",
            Failure::BadSignatureFormat => {
                "签名应为 64 字节（P1363 r||s），不是 DER。若上游给的是 DER，需要先拆 r/s"
            }
            Failure::SignatureMismatch => "签名校验失败，响应可能被篡改",
            Failure::KeyIdMismatch => "响应的 key_id 与本地公钥不匹配，服务端可能轮换了签名密钥",
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message())
    }
}

impl std::error::Error for Failure {}

/// 把多平台包拼成待签名串里 assets 那一行。
///
/// 必须按 platform 字典序排序：服务端返回顺序不保证稳定，
/// 不排序的话两次请求算出的 payload 不同，签名自然对不上。
pub fn canonical_assets(assets: &Option<Vec<Asset>>) -> String {
    let Some(list) = assets else {
        return String::new();
    };
    if list.is_empty() {
        return String::new();
    }
    let mut rows: Vec<String> = list
        .iter()
        .map(|a| format!("{}|{}|{}", a.platform, a.url, a.sha256))
        .collect();
    rows.sort(); // 按字节序，和 Go/JS/C# 的字典序一致
    rows.join(";")
}

/// 空字符串的 sha256 是 e3b0c442...，不是空串 —— 这里最容易写错。
pub fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    format!("{:x}", h.finalize())
}

impl CheckResponse {
    /// 构造待签名的字节串。格式（`\n` 分隔，末尾不加换行）：
    ///
    /// ```text
    /// v1
    /// app_key=...
    /// current_version=...
    /// latest_version=...
    /// release_notes_sha256=...
    /// force_update=true|false
    /// publish_time=...
    /// platform=...
    /// download_url=...
    /// sha256=...
    /// channel=...
    /// assets=a|b|c;d|e|f
    /// ```
    pub fn payload(&self) -> String {
        let force = if self.force_update { "true" } else { "false" };
        [
            PAYLOAD_VERSION.to_string(),
            format!("app_key={}", self.app_key),
            format!("current_version={}", self.current_version),
            format!("latest_version={}", self.latest_version),
            format!("release_notes_sha256={}", sha256_hex(&self.release_notes)),
            format!("force_update={}", force),
            format!("publish_time={}", self.publish_time),
            format!("platform={}", self.platform),
            format!("download_url={}", self.download_url),
            format!("sha256={}", self.sha256),
            format!("channel={}", self.channel),
            format!("assets={}", canonical_assets(&self.assets)),
        ]
        .join("\n")
    }

    /// 用公钥校验签名。
    pub fn verify(&self, key: &VerifyingKey) -> Result<(), Failure> {
        let sig_b64 = self.signature.as_deref().ok_or(Failure::MissingSignature)?;
        let raw = B64.decode(sig_b64).map_err(|_| Failure::BadSignatureFormat)?;
        if raw.len() != 64 {
            return Err(Failure::BadSignatureFormat);
        }
        let sig = Signature::from_slice(&raw).map_err(|_| Failure::BadSignatureFormat)?;
        key.verify(self.payload().as_bytes(), &sig)
            .map_err(|_| Failure::SignatureMismatch)
    }

    /// 验签并核对 key_id。比单独 verify 多一层：轮换时能给出更明确的错误。
    pub fn verify_with_key_id(&self, key: &VerifyingKey) -> Result<(), Failure> {
        if let Some(expect) = self.key_id.as_deref() {
            if !expect.is_empty() && expect != key_id(key) {
                return Err(Failure::KeyIdMismatch);
            }
        }
        self.verify(key)
    }
}

/// 从 SPKI PEM 导入公钥（`/api/v1/pubkey` 的 `public_key` 字段）。
///
/// 先按 RFC 7468 严格解析；失败则把 base64 主体重新按 64 字符折行再试一次。
///
/// 为什么要这个兜底：RustCrypto 的 pem 解析是严格模式，只认每行 ≤64 字符，
/// 而很多服务端（包括这版修复之前的 BumpAPI）会把整段 base64 输出成一行。
/// Go / Node / C# 都宽松接受，只有 Rust 会报 Base64(InvalidEncoding)——
/// 报错信息完全看不出是折行问题，接入方会以为是公钥本身坏了。
pub fn import_public_key_pem(pem_text: &str) -> Result<VerifyingKey, Box<dyn std::error::Error>> {
    if let Ok(k) = VerifyingKey::from_public_key_pem(pem_text) {
        return Ok(k);
    }

    // 宽松路径：抽出 base64 主体，重新按 64 字符折行
    let mut in_body = false;
    let mut b64 = String::new();
    for line in pem_text.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN") {
            in_body = true;
            continue;
        }
        if t.starts_with("-----END") {
            break;
        }
        if in_body {
            b64.push_str(t);
        }
    }
    if b64.is_empty() {
        return Err("PEM 里没有公钥主体".into());
    }

    let mut wrapped = String::from("-----BEGIN PUBLIC KEY-----\n");
    let chars: Vec<char> = b64.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let end = (i + 64).min(chars.len());
        wrapped.push_str(&chars[i..end].iter().collect::<String>());
        wrapped.push('\n');
        i = end;
    }
    wrapped.push_str("-----END PUBLIC KEY-----\n");

    Ok(VerifyingKey::from_public_key_pem(&wrapped)?)
}

/// 算公钥的 key_id（`sha256(SPKI DER)` 前 4 字节的十六进制），与服务端一致。
///
/// 客户端内嵌公钥后可用它核对响应，轮换时能分辨「密钥换了」和「签名坏了」。
pub fn key_id(key: &VerifyingKey) -> String {
    use p256::pkcs8::EncodePublicKey;
    let der = key.to_public_key_der().expect("公钥 DER 编码不应失败");
    let mut h = Sha256::new();
    h.update(der.as_bytes());
    let sum = h.finalize();
    format!("{:02x}{:02x}{:02x}{:02x}", sum[0], sum[1], sum[2], sum[3])
}

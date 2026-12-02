# BumpAPI 验签 SDK

接入 [BumpAPI](https://bump.tinyaii.cn) 的官方验签实现。四种语言，同一份测试样本，互相验证一致。

## 为什么需要它

签名本身是 ECDSA P-256，但接入时踩的坑全在细节，而且**踩错了不会报错**：

| 坑 | 后果 |
|---|---|
| 签名是 IEEE P1363（`r‖s` 各 32 字节），不是 DER | 用 OpenSSL 的习惯转 DER → 永远验不过（用户卡在旧版） |
| 待签名串 12 行，固定顺序，**末尾不加换行** | 多一个 `\n` → 验不过，但报错只说「签名不对」 |
| `release_notes` 要先算 sha256 | 空 notes 的哈希是 `e3b0c442…`，不是空字符串 |
| `assets` 要按 platform **字典序排序** | 服务端返回顺序不保证稳定，不排序两次请求算出的 payload 不同 |
| Node 的 `crypto.verify` 默认按 DER 解析 | 必须显式 `dsaEncoding: 'ieee-p1363'`，否则静默返回 false |
| RustCrypto 的 PEM 解析是严格模式 | 只认每行 ≤64 字符，单行 PEM 会报 `Base64(InvalidEncoding)` |

最后一条我们在开发这个 SDK 时真踩到了：服务端当时把 PEM 输出成单行 124 字符，Go / Node / C# 都宽松接受，只有 Rust 拒绝。**已修**（服务端现在是 64 字符折行），SDK 里也留了宽松兜底。

## 四种语言

| 语言 | 目录 | 依赖 | 测试 |
|---|---|---|---|
| Go | [`go/`](go/) | 零依赖（标准库） | 8 个 |
| C# | [`csharp/`](csharp/) | 零依赖（.NET 8） | 16 个 |
| JavaScript | [`javascript/`](javascript/) | 零依赖（`node:crypto`） | 19 个 |
| Rust | [`rust/`](rust/) | p256 / sha2 / base64 / serde | 10 个 |

每种语言都验同一份真实线上响应（[`testdata/sample.json`](testdata/sample.json)），四份都对才说明实现一致。

### Go

```go
import "github.com/TinyAII/bumpapi-sdk/go/bumpapi"

pub, _ := bumpapi.ParsePublicKeyPEM(pemFromPubkeyAPI)
var r bumpapi.CheckResponse
json.Unmarshal(body, &r)

if err := r.VerifyWithKeyID(pub); err != nil {
    // 必须拒绝更新。不要在这里"降级为不验签"。
    return fmt.Errorf("验签失败，拒绝更新: %w", err)
}
// 只有到这里，r.DownloadURL / r.SHA256 才值得信任
```

### C#

```csharp
using BumpApi;

var r = BumpVerify.Parse(json);
using var pub = BumpVerify.ImportPublicKeyPem(pem);   // 通常硬编码进程序
var result = BumpVerify.Verify(r, pub);

if (!result.Ok) {
    // result.Failure 能区分「被篡改」和「密钥轮换了」
    throw new Exception($"验签失败: {result.Failure} {result.Message}");
}
```

### JavaScript / Node

```js
import { verify, importPublicKey } from './verify.mjs'

const key = importPublicKey(pem)
const res = verify(await resp.json(), key)
if (!res.ok) throw new Error(`验签失败: ${res.failure} ${res.message}`)
```

### Rust

```rust
use bumpapi_verify::*;

let key = import_public_key_pem(&pem)?;
let r: CheckResponse = serde_json::from_str(&body)?;
r.verify_with_key_id(&key).map_err(|f| anyhow!("验签失败: {f}"))?;
```

## 三条接入纪律

**1. 验不过就拒绝更新。** 不要「验不过但还是用」——那签名等于没有。

**2. 拉不到公钥时，用内嵌的那份。** 把公钥写进客户端，不要每次启动都依赖网络；`/api/v1/pubkey` 是给调试和轮换用的。

**3. 空 values / 无更新不必验签。** 响应是 `{"has_update": false}` 时没有签名，这属于正常情况，不是错误。

## 待签名串格式

逐字节对应，`\n` 分隔，**末尾不加换行**：

```
v1
app_key=app_xxx
current_version=1.0.0
latest_version=1.0.3
release_notes_sha256=f722b3b3…
force_update=false
publish_time=2026-12-02
platform=windows-arm64
download_url=https://example.com/c.exe
sha256=cccc…
channel=stable
assets=linux-x64|https://…|dddd;macos-arm64|https://…|bbbb;windows-arm64|https://…|cccc
```

字段值优先取**响应体里的同名字段**（`current_version` 已回显），不要用自己请求时传的参数——两者在边界情况下可能不同。

## 跑测试

```bash
# Go
cd go && go mod tidy && go test -count=1 ./...

# C#
cd csharp && dotnet test BumpApi.Tests/BumpApi.Tests.csproj

# JS（Node 18+）
cd javascript && node --test

# Rust
cd rust && cargo test
```

CI 会四种语言都跑一遍，见 [`.github/workflows/test.yml`](.github/workflows/test.yml)。

## 测试覆盖了什么

每种语言都验这些情况：

- **真实响应验签通过** —— 用线上真实签名，不是自己造的
- **payload 与独立基准逐字节一致** —— 基准由另一套独立实现算出，不是「自己证明自己」
- **篡改任何签名覆盖的字段都验不过** —— 改 URL / sha256 / 版本号 / `current_version` / `force_update` / notes / 通道 / app_key / assets
- **缺签名不能当成通过**
- **非 64 字节签名给出能看懂的错**
- **key_id 不匹配时提示「可能要换公钥」**
- **assets 确实按 platform 排了序**

## 许可

MIT。`testdata/` 里的签名样本来自线上真实响应，可自由用于测试。

// Package bumpapi 是 BumpAPI 的官方 Go 客户端，覆盖验签这一层最容易写错的部分。
//
// 为什么要有这个包：签名是 ECDSA P-256，但坑不在算法，在细节——
//   - 签名是 IEEE P1363（r||s 各 32 字节、共 64 字节）的 base64，不是 DER。
//     Go 的 ecdsa.VerifyASN1 要 ASN.1 编码，直接喂 64 字节会静默返回 false。
//   - 待签名串有 12 行，固定顺序、末尾不加换行。少一行、多一行、换个顺序，
//     验签都会失败，但报错信息只会告诉你「签名不对」。
//   - release_notes 要先算 sha256 再拼进串。空 notes 的哈希是
//     e3b0c442...（空串的哈希），不是空字符串。
//   - assets 要按 platform 字典序排序后拼成 a|b|c;d|e|f。
//
// 这些规则抄错任何一条，结果只有两种：要么永远验不过（用户卡在旧版），
// 要么你以为验过了其实没验（签名形同虚设）。后者更危险。
//
// 用法见 README。
package bumpapi

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
)

// PayloadVersion 是待签名串的首行。服务端换协议时会变，客户端应当核对。
const PayloadVersion = "v1"

var (
	// ErrNoSignature 表示响应没有签名。签名缺失时**不能**当成验过。
	ErrNoSignature = errors.New("bumpapi: 响应没有 signature 字段")

	// ErrBadSignature 表示验签失败。调用方应当拒绝这次更新。
	ErrBadSignature = errors.New("bumpapi: 签名校验失败")

	// ErrKeyMismatch 表示响应的 key_id 和本地公钥对不上（多半是服务端轮换了密钥）。
	ErrKeyMismatch = errors.New("bumpapi: 响应的 key_id 与本地公钥不匹配，可能需要更新内嵌公钥")

	// ErrPayloadFormat 表示待签名串无法构造（通常是字段缺失）。
	ErrPayloadFormat = errors.New("bumpapi: 无法构造待签名串")
)

// Asset 是一个平台的安装包。
type Asset struct {
	Platform string `json:"platform"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256"`
}

// CheckResponse 是 /api/v1/check 的响应。
//
// 用手写字段而不是直接 unmarshal 到 map，是为了让「签名覆盖哪些字段」这件事
// 在类型上就明确——你不可能漏掉某一行而不被发现。
type CheckResponse struct {
	HasUpdate      bool    `json:"has_update"`
	AppKey         string  `json:"app_key"`
	CurrentVersion string  `json:"current_version"`
	LatestVersion  string  `json:"latest_version"`
	ReleaseNotes   string  `json:"release_notes"`
	ForceUpdate    bool    `json:"force_update"`
	PublishTime    string  `json:"publish_time"`
	Platform       string  `json:"platform"`
	DownloadURL    string  `json:"download_url"`
	SHA256         string  `json:"sha256"`
	Channel        string  `json:"channel"`
	Assets         []Asset `json:"assets"`

	Signature    string `json:"signature"`
	SignatureAlg string `json:"signature_alg"`
	KeyID        string `json:"key_id"`

	// PayloadFormat 由服务端提供，用于核对版本。为空时不检查。
	PayloadFormat string `json:"payload_format"`
}

// CanonicalAssets 把多平台包拼成待签名串里 assets 那一行的值。
//
// 必须按 platform 字典序排序：服务端返回的顺序不保证稳定，
// 不排序的话同一次更新的两次请求算出的 payload 会不一样，签名自然对不上。
// 分隔符是 "|" 和 ";",不是 JSON。
func CanonicalAssets(assets []Asset) string {
	if len(assets) == 0 {
		return ""
	}
	rows := make([]string, 0, len(assets))
	for _, a := range assets {
		rows = append(rows, a.Platform+"|"+a.URL+"|"+a.SHA256)
	}
	sort.Strings(rows)
	return strings.Join(rows, ";")
}

// Payload 构造待签名的字节串。
//
// 格式（\n 分隔，末尾**不加**换行）：
//
//	v1
//	app_key=<...>
//	current_version=<...>
//	latest_version=<...>
//	release_notes_sha256=<空串或 notes 的 sha256，小写十六进制>
//	force_update=<true|false>
//	publish_time=<YYYY-MM-DD>
//	platform=<...>
//	download_url=<...>
//	sha256=<...>
//	channel=<...>
//	assets=<platform|url|sha256 按 platform 排序后以 ; 连接；无多平台时为空>
func (r CheckResponse) Payload() string {
	var b strings.Builder
	b.WriteString(PayloadVersion + "\n")
	b.WriteString("app_key=" + r.AppKey + "\n")
	b.WriteString("current_version=" + r.CurrentVersion + "\n")
	b.WriteString("latest_version=" + r.LatestVersion + "\n")
	b.WriteString("release_notes_sha256=" + sha256Hex(r.ReleaseNotes) + "\n")
	b.WriteString("force_update=" + boolStr(r.ForceUpdate) + "\n")
	b.WriteString("publish_time=" + r.PublishTime + "\n")
	b.WriteString("platform=" + r.Platform + "\n")
	b.WriteString("download_url=" + r.DownloadURL + "\n")
	b.WriteString("sha256=" + r.SHA256 + "\n")
	b.WriteString("channel=" + r.Channel + "\n")
	b.WriteString("assets=" + CanonicalAssets(r.Assets))
	return b.String()
}

// Verify 用公钥校验签名。
//
// 返回 nil 表示通过；返回 ErrBadSignature 表示不通过——调用方此时应当拒绝更新。
// 不要把非 nil 的 error 当成「警告」，也不要在出错时继续使用响应里的 download_url。
func (r CheckResponse) Verify(pub *ecdsa.PublicKey) error {
	if r.Signature == "" {
		return ErrNoSignature
	}

	sig, err := base64.StdEncoding.DecodeString(r.Signature)
	if err != nil {
		return fmt.Errorf("%w: 签名不是合法 base64: %v", ErrBadSignature, err)
	}
	// P1363：r||s 各 32 字节。长度不对多半是被转成了 DER（70 字节左右）。
	if len(sig) != 64 {
		return fmt.Errorf("%w: 签名应为 64 字节（P1363），实际 %d 字节。"+
			"若上游给了 DER 编码，需要先拆 r/s", ErrBadSignature, len(sig))
	}

	digest := sha256.Sum256([]byte(r.Payload()))
	rr := new(big.Int).SetBytes(sig[:32])
	ss := new(big.Int).SetBytes(sig[32:])

	if !ecdsa.Verify(pub, digest[:], rr, ss) {
		return ErrBadSignature
	}
	return nil
}

// ParsePublicKeyPEM 解析服务端 /api/v1/pubkey 给出的 SPKI PEM。
// 客户端通常把它硬编码进程序，这个函数主要是给「从接口拉」的场景用。
func ParsePublicKeyPEM(pemText string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("bumpapi: 公钥不是合法 PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("bumpapi: 解析公钥失败: %w", err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("bumpapi: 公钥不是 ECDSA")
	}
	if pub.Curve.Params().BitSize != 256 {
		return nil, fmt.Errorf("bumpapi: 公钥曲线应为 P-256，实际 %d 位", pub.Curve.Params().BitSize)
	}
	return pub, nil
}

// KeyID 算出公钥对应的 key_id，和服务端 /api/v1/pubkey 的 key_id 一致。
//
// 算法是 sha256(SPKI DER) 的前 4 字节、小写十六进制。用途：客户端内嵌了公钥后，
// 可以核对响应的 key_id 是不是自己这把——服务端轮换密钥时，这一句能让你
// 立刻分辨「是密钥换了，不是签名坏了」，而不是给用户看一个没头没尾的「验签失败」。
func KeyID(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:4]), nil
}

// VerifyWithKeyID 验签并检查 key_id 是否匹配。
// 比单独 Verify 多一层：密钥轮换时给出更明确的错误，而不是笼统的「签名校验失败」。
func (r CheckResponse) VerifyWithKeyID(pub *ecdsa.PublicKey) error {
	if r.KeyID != "" {
		id, err := KeyID(pub)
		if err != nil {
			return err
		}
		if id != r.KeyID {
			return fmt.Errorf("%w: 本地公钥 %s，响应 %s", ErrKeyMismatch, id, r.KeyID)
		}
	}
	return r.Verify(pub)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

package bumpapi_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TinyAII/bumpapi-sdk/go/bumpapi"
)

// fixture 是真实线上响应，四语言共用同一份，确保各语言实现互相一致。
type fixture struct {
	Response bumpapi.CheckResponse `json:"response"`
	Pubkey   struct {
		KeyID     string `json:"key_id"`
		PublicKey string `json:"public_key"`
	} `json:"pubkey"`
	// ExpectedPayload 是「按文档规则手算出」的待签名串，作为独立基准。
	// 不用服务端实现来生成：SDK 不该依赖主项目的 internal 包（Go 也不允许），
	// 而且用被测方当基准等于自己证明自己。
	// 这份基准是另一个独立实现（Python）算的，两边一致才有意义。
	ExpectedPayload string `json:"expected_payload"`
}

func loadFixture(t *testing.T) fixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "sample.json"))
	if err != nil {
		t.Fatalf("读 fixture 失败: %v", err)
	}
	var f fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("解析 fixture 失败: %v", err)
	}
	return f
}

// TestVerifyRealResponse 是最核心的一条：用线上真实签名验签必须通过。
func TestVerifyRealResponse(t *testing.T) {
	f := loadFixture(t)
	pub, err := bumpapi.ParsePublicKeyPEM(f.Pubkey.PublicKey)
	if err != nil {
		t.Fatalf("解析公钥失败: %v", err)
	}
	if err := f.Response.VerifyWithKeyID(pub); err != nil {
		t.Fatalf("真实响应验签应当通过，实际失败: %v", err)
	}
}

// TestKeyIDMatches 确认 key_id 算法和服务端一致——轮换诊断依赖这一条。
func TestKeyIDMatches(t *testing.T) {
	f := loadFixture(t)
	pub, err := bumpapi.ParsePublicKeyPEM(f.Pubkey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	id, err := bumpapi.KeyID(pub)
	if err != nil {
		t.Fatal(err)
	}
	if id != f.Pubkey.KeyID {
		t.Fatalf("key_id 不一致：算出 %s，服务端 %s", id, f.Pubkey.KeyID)
	}
	if id != f.Response.KeyID {
		t.Fatalf("响应里的 key_id 也不一致：%s vs %s", id, f.Response.KeyID)
	}
}

// TestPayloadMatchesCanonical 逐字节核对本地 payload 与独立基准。
func TestPayloadMatchesCanonical(t *testing.T) {
	f := loadFixture(t)
	local := f.Response.Payload()

	if local != f.ExpectedPayload {
		t.Fatalf("payload 与基准不一致。\n本地:\n%s\n\n基准:\n%s", local, f.ExpectedPayload)
	}
	if strings.HasSuffix(local, "\n") {
		t.Fatal("payload 末尾不应有换行")
	}
	if n := len(strings.Split(local, "\n")); n != 12 {
		t.Fatalf("payload 应为 12 行，实际 %d 行", n)
	}
}

// TestTamperDetection 篡改任何一项都必须验不过。
// 尤其 current_version：不签它的话，攻击者能把 has_update 翻成 false。
func TestTamperDetection(t *testing.T) {
	f := loadFixture(t)
	pub, err := bumpapi.ParsePublicKeyPEM(f.Pubkey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		mutate func(*bumpapi.CheckResponse)
	}{
		{"改下载地址", func(r *bumpapi.CheckResponse) { r.DownloadURL = "https://evil.example/x.exe" }},
		{"改 sha256", func(r *bumpapi.CheckResponse) { r.SHA256 = strings.Repeat("0", 64) }},
		{"改版本号", func(r *bumpapi.CheckResponse) { r.LatestVersion = "9.9.9" }},
		{"改 current_version", func(r *bumpapi.CheckResponse) { r.CurrentVersion = "0.0.1" }},
		{"把 force_update 翻成 false", func(r *bumpapi.CheckResponse) { r.ForceUpdate = !r.ForceUpdate }},
		{"改 release_notes", func(r *bumpapi.CheckResponse) { r.ReleaseNotes = "免费了" }},
		{"改 assets 里的 url", func(r *bumpapi.CheckResponse) { r.Assets[0].URL = "https://evil.example/x.exe" }},
		{"删掉一个 asset", func(r *bumpapi.CheckResponse) { r.Assets = r.Assets[:len(r.Assets)-1] }},
		{"改通道", func(r *bumpapi.CheckResponse) { r.Channel = "beta" }},
		{"改 app_key", func(r *bumpapi.CheckResponse) { r.AppKey = "app_evil" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := f.Response
			r.Assets = append([]bumpapi.Asset(nil), f.Response.Assets...)
			tc.mutate(&r)
			if err := r.Verify(pub); err == nil {
				t.Fatal("篡改后仍然验签通过 —— 签名形同虚设")
			}
		})
	}
}

// TestMissingSignature 没有签名时不能当成验过。
func TestMissingSignature(t *testing.T) {
	f := loadFixture(t)
	pub, err := bumpapi.ParsePublicKeyPEM(f.Pubkey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	r := f.Response
	r.Signature = ""
	if err := r.Verify(pub); err == nil {
		t.Fatal("没有 signature 却通过了")
	} else if err != bumpapi.ErrNoSignature {
		t.Fatalf("应返回 ErrNoSignature，实际: %v", err)
	}
}

// TestBadLengthSignature 长度不对时必须给出可诊断的提示。
func TestBadLengthSignature(t *testing.T) {
	f := loadFixture(t)
	pub, _ := bumpapi.ParsePublicKeyPEM(f.Pubkey.PublicKey)
	r := f.Response
	r.Signature = "MEUCIQDxAAAA"
	err := r.Verify(pub)
	if err == nil {
		t.Fatal("非 64 字节签名却通过了")
	}
	if !strings.Contains(err.Error(), "64") {
		t.Fatalf("错误信息应提示长度问题，实际: %v", err)
	}
}

// TestKeyMismatch 用不匹配的 key_id 验签要报明确的错。
func TestKeyMismatch(t *testing.T) {
	f := loadFixture(t)
	pub, _ := bumpapi.ParsePublicKeyPEM(f.Pubkey.PublicKey)
	r := f.Response
	r.KeyID = "deadbeef"
	err := r.VerifyWithKeyID(pub)
	if err == nil {
		t.Fatal("key_id 不匹配却通过了")
	}
	if !strings.Contains(err.Error(), "key_id") && !strings.Contains(err.Error(), "公钥") {
		t.Fatalf("应提示密钥不匹配，实际: %v", err)
	}
}

// TestAssetsSorted 断言 assets 那一行确实按 platform 排了序。
func TestAssetsSorted(t *testing.T) {
	f := loadFixture(t)
	if len(f.Response.Assets) < 2 {
		t.Skip("fixture 里 assets 少于 2 条，无法验证排序")
	}
	canonical := bumpapi.CanonicalAssets(f.Response.Assets)
	rows := strings.Split(canonical, ";")
	for i := 1; i < len(rows); i++ {
		if rows[i-1] > rows[i] {
			t.Fatalf("assets 未按字典序排序:\n%s", canonical)
		}
	}
	rawRows := make([]string, 0, len(f.Response.Assets))
	for _, a := range f.Response.Assets {
		rawRows = append(rawRows, a.Platform+"|"+a.URL+"|"+a.SHA256)
	}
	if strings.Join(rawRows, ";") == canonical {
		t.Log("提示：fixture 的 assets 恰好有序，这条没测到乱序场景")
	}
}

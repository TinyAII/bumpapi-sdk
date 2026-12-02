using System.Text;
using System.Text.Json;
using BumpApi;
using Xunit;

namespace BumpApi.Tests;

/// <summary>
/// 用真实线上响应验证实现。fixture 和 Go / JS / Rust 是同一份文件，
/// 四语言都对同一签名验过，才说明各语言实现互相一致。
///
/// 跑法：dotnet test
/// </summary>
public class VerifyTests
{
    private static (CheckResponse resp, string pem, string keyId, string expectedPayload) Load()
    {
        // 从仓库里找 sdk/testdata/sample.json（测试项目在 sdk/csharp 下）
        var dir = AppContext.BaseDirectory;
        string? path = null;
        for (var d = new DirectoryInfo(dir); d != null; d = d.Parent)
        {
            var candidate = Path.Combine(d.FullName, "testdata", "sample.json");
            if (File.Exists(candidate)) { path = candidate; break; }
        }
        if (path is null) throw new FileNotFoundException("找不到 sdk/testdata/sample.json");

        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var root = doc.RootElement;

        var resp = BumpVerify.Parse(root.GetProperty("response").GetRawText())!;
        var pub = root.GetProperty("pubkey");
        var pem = pub.GetProperty("public_key").GetString()!;
        var keyId = pub.GetProperty("key_id").GetString()!;
        var expected = root.GetProperty("expected_payload").GetString()!;
        return (resp, pem, keyId, expected);
    }

    [Fact]
    public void 真实响应验签通过()
    {
        var (resp, pem, _, _) = Load();
        using var pub = BumpVerify.ImportPublicKeyPem(pem);
        var result = BumpVerify.Verify(resp, pub);
        Assert.True(result.Ok, $"验签应通过，实际: {result.Failure} {result.Message}");
    }

    [Fact]
    public void KeyId与服务端一致()
    {
        var (resp, pem, keyId, _) = Load();
        using var pub = BumpVerify.ImportPublicKeyPem(pem);
        Assert.Equal(keyId, BumpVerify.KeyId(pub));
        Assert.Equal(resp.KeyId, BumpVerify.KeyId(pub));
    }

    [Fact]
    public void Payload与独立基准逐字节一致()
    {
        var (resp, _, _, expected) = Load();
        var local = BumpVerify.Payload(resp);
        Assert.Equal(expected, local);
        Assert.False(local.EndsWith("\n"), "payload 末尾不应有换行");
        Assert.Equal(12, local.Split('\n').Length);
    }

    [Theory]
    [InlineData("download_url")]
    [InlineData("sha256")]
    [InlineData("latest_version")]
    [InlineData("current_version")]
    [InlineData("force_update")]
    [InlineData("release_notes")]
    [InlineData("channel")]
    [InlineData("app_key")]
    public void 篡改任何签名覆盖的字段都必须验不过(string field)
    {
        var (resp, pem, _, _) = Load();
        using var pub = BumpVerify.ImportPublicKeyPem(pem);

        var tampered = BumpVerify.Parse(JsonSerializer.Serialize(resp))!;
        switch (field)
        {
            case "download_url": tampered.DownloadUrl = "https://evil.example/x.exe"; break;
            case "sha256": tampered.Sha256 = new string('0', 64); break;
            case "latest_version": tampered.LatestVersion = "9.9.9"; break;
            case "current_version": tampered.CurrentVersion = "0.0.1"; break;
            case "force_update": tampered.ForceUpdate = !tampered.ForceUpdate; break;
            case "release_notes": tampered.ReleaseNotes = "免费了"; break;
            case "channel": tampered.Channel = "beta"; break;
            case "app_key": tampered.AppKey = "app_evil"; break;
        }

        var result = BumpVerify.Verify(tampered, pub);
        Assert.False(result.Ok, $"篡改 {field} 后仍验签通过 —— 签名形同虚设");
        Assert.Equal(VerifyFailure.SignatureMismatch, result.Failure);
    }

    [Fact]
    public void 篡改assets里的url必须验不过()
    {
        var (resp, pem, _, _) = Load();
        using var pub = BumpVerify.ImportPublicKeyPem(pem);
        var tampered = BumpVerify.Parse(JsonSerializer.Serialize(resp))!;
        tampered.Assets![0].Url = "https://evil.example/x.exe";
        Assert.False(BumpVerify.Verify(tampered, pub).Ok);
    }

    [Fact]
    public void 缺签名不能被当成通过()
    {
        var (resp, pem, _, _) = Load();
        using var pub = BumpVerify.ImportPublicKeyPem(pem);
        var r = BumpVerify.Parse(JsonSerializer.Serialize(resp))!;
        r.Signature = "";
        var result = BumpVerify.Verify(r, pub);
        Assert.False(result.Ok);
        Assert.Equal(VerifyFailure.MissingSignature, result.Failure);
    }

    [Fact]
    public void 非64字节签名给出可诊断的错误()
    {
        var (resp, pem, _, _) = Load();
        using var pub = BumpVerify.ImportPublicKeyPem(pem);
        var r = BumpVerify.Parse(JsonSerializer.Serialize(resp))!;
        r.Signature = "MEUCIQDxAAAA";
        var result = BumpVerify.Verify(r, pub);
        Assert.False(result.Ok);
        Assert.Equal(VerifyFailure.BadSignatureFormat, result.Failure);
        Assert.Contains("64", result.Message);
    }

    [Fact]
    public void KeyId不匹配时给出明确提示()
    {
        var (resp, pem, _, _) = Load();
        using var pub = BumpVerify.ImportPublicKeyPem(pem);
        var r = BumpVerify.Parse(JsonSerializer.Serialize(resp))!;
        r.KeyId = "deadbeef";
        var result = BumpVerify.Verify(r, pub);
        Assert.False(result.Ok);
        Assert.Equal(VerifyFailure.KeyIdMismatch, result.Failure);
    }

    [Fact]
    public void assets按platform字典序排序()
    {
        var (resp, _, _, _) = Load();
        if (resp.Assets is null || resp.Assets.Count < 2) return;
        var canonical = BumpVerify.CanonicalAssets(resp.Assets);
        var rows = canonical.Split(';');
        for (var i = 1; i < rows.Length; i++)
            Assert.True(string.CompareOrdinal(rows[i - 1], rows[i]) <= 0,
                $"assets 未按字典序排序:\n{canonical}");
    }
}

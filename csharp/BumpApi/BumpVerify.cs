// BumpApi.Verify —— BumpAPI 官方 C# 验签实现（.NET 8，零依赖）
//
// 为什么需要一个库而不是一段文档：签名是 ECDSA P-256，但坑全在细节。
//   - 签名是 IEEE P1363（r||s 各 32 字节），不是 DER。
//     .NET 的 ECDsa.VerifyData 默认就是 P1363，别自作聪明转 DER——
//     OpenSSL 那套习惯在这里正好是错的。
//   - 待签名串 12 行，固定顺序，末尾不加换行。
//   - release_notes 先算 sha256 再拼；空 notes 的哈希是空串哈希，不是空字符串。
//   - assets 必须按 platform 字典序排序后拼成 a|b|c;d|e|f。
//
// 抄错任何一条的后果只有两种：永远验不过（用户卡在旧版），
// 或者你以为验过了其实没验（签名形同虚设）。后者更危险。

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BumpApi;

/// <summary>一个平台的安装包。</summary>
public sealed class Asset
{
    [JsonPropertyName("platform")] public string Platform { get; set; } = "";
    [JsonPropertyName("url")] public string Url { get; set; } = "";
    [JsonPropertyName("sha256")] public string Sha256 { get; set; } = "";
}

/// <summary>/api/v1/check 的响应。</summary>
public sealed class CheckResponse
{
    [JsonPropertyName("has_update")] public bool HasUpdate { get; set; }
    [JsonPropertyName("app_key")] public string AppKey { get; set; } = "";
    [JsonPropertyName("current_version")] public string CurrentVersion { get; set; } = "";
    [JsonPropertyName("latest_version")] public string LatestVersion { get; set; } = "";
    [JsonPropertyName("release_notes")] public string? ReleaseNotes { get; set; }
    [JsonPropertyName("force_update")] public bool ForceUpdate { get; set; }
    [JsonPropertyName("publish_time")] public string PublishTime { get; set; } = "";
    [JsonPropertyName("platform")] public string Platform { get; set; } = "";
    [JsonPropertyName("download_url")] public string DownloadUrl { get; set; } = "";
    [JsonPropertyName("sha256")] public string Sha256 { get; set; } = "";
    [JsonPropertyName("channel")] public string Channel { get; set; } = "";
    [JsonPropertyName("assets")] public List<Asset>? Assets { get; set; }

    [JsonPropertyName("signature")] public string? Signature { get; set; }
    [JsonPropertyName("signature_alg")] public string? SignatureAlg { get; set; }
    [JsonPropertyName("key_id")] public string? KeyId { get; set; }
}

/// <summary>验签失败的原因，方便调用方分辨「该拒绝更新」还是「该更新公钥」。</summary>
public enum VerifyFailure
{
    None = 0,
    /// <summary>响应没有 signature。不能当成验过。</summary>
    MissingSignature,
    /// <summary>签名不是合法 base64，或长度不是 64 字节。</summary>
    BadSignatureFormat,
    /// <summary>签名校验不通过——响应被篡改，必须拒绝更新。</summary>
    SignatureMismatch,
    /// <summary>响应的 key_id 与本地公钥不符，多半是服务端轮换了密钥。</summary>
    KeyIdMismatch,
    /// <summary>公钥无法解析。</summary>
    BadPublicKey,
}

public sealed class VerifyResult
{
    public bool Ok { get; init; }
    public VerifyFailure Failure { get; init; }
    public string? Message { get; init; }

    public static VerifyResult Success() => new() { Ok = true, Failure = VerifyFailure.None };
    public static VerifyResult Fail(VerifyFailure f, string msg) =>
        new() { Ok = false, Failure = f, Message = msg };
}

public static class BumpVerify
{
    public const string PayloadVersion = "v1";

    /// <summary>把多平台包拼成待签名串里 assets 那一行。必须按 platform 字典序排序。</summary>
    public static string CanonicalAssets(IEnumerable<Asset>? assets)
    {
        if (assets is null) return "";
        var rows = assets
            .Select(a => $"{a.Platform}|{a.Url}|{a.Sha256}")
            .ToList();
        if (rows.Count == 0) return "";
        // Ordinal：不能受当前区域设置影响排序结果
        rows.Sort(StringComparer.Ordinal);
        return string.Join(";", rows);
    }

    /// <summary>
    /// 构造待签名的字节串。格式（\n 分隔，末尾不加换行）：
    /// v1 / app_key= / current_version= / latest_version= / release_notes_sha256= /
    /// force_update= / publish_time= / platform= / download_url= / sha256= / channel= / assets=
    /// </summary>
    public static string Payload(CheckResponse r)
    {
        var lines = new[]
        {
            PayloadVersion,
            "app_key=" + r.AppKey,
            "current_version=" + r.CurrentVersion,
            "latest_version=" + r.LatestVersion,
            "release_notes_sha256=" + Sha256Hex(r.ReleaseNotes ?? ""),
            "force_update=" + (r.ForceUpdate ? "true" : "false"),
            "publish_time=" + r.PublishTime,
            "platform=" + r.Platform,
            "download_url=" + r.DownloadUrl,
            "sha256=" + r.Sha256,
            "channel=" + r.Channel,
            "assets=" + CanonicalAssets(r.Assets),
        };
        // string.Join 不会在末尾加分隔符，正是我们要的
        return string.Join("\n", lines);
    }

    /// <summary>用公钥校验签名。返回值 Failure == None 表示通过。</summary>
    public static VerifyResult Verify(CheckResponse r, ECDsa pub, bool checkKeyId = true)
    {
        if (string.IsNullOrEmpty(r.Signature))
            return VerifyResult.Fail(VerifyFailure.MissingSignature,
                "响应没有 signature 字段，不能当成验签通过");

        byte[] sig;
        try
        {
            sig = Convert.FromBase64String(r.Signature);
        }
        catch (FormatException)
        {
            return VerifyResult.Fail(VerifyFailure.BadSignatureFormat, "signature 不是合法 base64");
        }

        // P1363：r||s 各 32 字节。长度不对多半是被转成了 DER（通常 68-72 字节）。
        if (sig.Length != 64)
            return VerifyResult.Fail(VerifyFailure.BadSignatureFormat,
                $"签名应为 64 字节（P1363），实际 {sig.Length} 字节。" +
                "若上游给的是 DER 编码，需要先拆 r/s 再拼成 64 字节");

        if (checkKeyId && !string.IsNullOrEmpty(r.KeyId))
        {
            var localId = KeyId(pub);
            if (!string.Equals(localId, r.KeyId, StringComparison.Ordinal))
                return VerifyResult.Fail(VerifyFailure.KeyIdMismatch,
                    $"本地公钥 key_id={localId}，响应 key_id={r.KeyId}。" +
                    "服务端可能轮换了签名密钥，需要更新内嵌公钥");
        }

        var payloadBytes = Encoding.UTF8.GetBytes(Payload(r));
        // 注意：不指定 DSASignatureFormat 时 .NET 默认按 IEEE P1363 解析，
        // 这是它的默认值，和 OpenSSL 的 DER 习惯相反。
        var ok = pub.VerifyData(payloadBytes, sig, HashAlgorithmName.SHA256);
        return ok
            ? VerifyResult.Success()
            : VerifyResult.Fail(VerifyFailure.SignatureMismatch, "签名校验失败，响应可能被篡改");
    }

    /// <summary>从 SPKI PEM 导入公钥（/api/v1/pubkey 的 public_key 字段）。</summary>
    public static ECDsa ImportPublicKeyPem(string pem)
    {
        var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(pem);
        return ecdsa;
    }

    /// <summary>
    /// 算公钥的 key_id（sha256(SPKI DER) 前 4 字节的十六进制），与服务端一致。
    /// 客户端内嵌公钥后可用它核对响应，轮换时能立刻分辨「是密钥换了，不是签名坏了」。
    /// </summary>
    public static string KeyId(ECDsa pub)
    {
        var der = pub.ExportSubjectPublicKeyInfo();
        var hash = SHA256.HashData(der);
        return Convert.ToHexString(hash.AsSpan(0, 4)).ToLowerInvariant();
    }

    /// <summary>空字符串的 sha256 是 e3b0c442...，不是空串——这里最容易写错。</summary>
    public static string Sha256Hex(string s)
    {
        var h = SHA256.HashData(Encoding.UTF8.GetBytes(s));
        return Convert.ToHexString(h).ToLowerInvariant();
    }

    /// <summary>反序列化 check 响应。缺字段不会抛异常，按默认值处理。</summary>
    public static CheckResponse? Parse(string json) =>
        JsonSerializer.Deserialize<CheckResponse>(json,
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
}

// 用真实线上响应验证实现。跑法: cargo test
// fixture 和 Go / C# / JS 是同一份，四语言都对同一签名验过才说明互相一致。

use bumpapi_verify::*;

fn fixture() -> serde_json::Value {
    // 从 crate 目录往上找 sdk/testdata/sample.json
    let mut dir = std::env::current_dir().expect("取不到当前目录");
    for _ in 0..4 {
        let p = dir.join("testdata").join("sample.json");
        if p.exists() {
            let raw = std::fs::read_to_string(&p).expect("读 fixture 失败");
            return serde_json::from_str(&raw).expect("解析 fixture 失败");
        }
        dir = dir.parent().expect("找不到 testdata").to_path_buf();
    }
    panic!("找不到 sdk/testdata/sample.json");
}

fn resp() -> CheckResponse {
    let f = fixture();
    serde_json::from_value(f["response"].clone()).expect("解析响应失败")
}

fn key() -> p256::ecdsa::VerifyingKey {
    let f = fixture();
    let pem = f["pubkey"]["public_key"].as_str().expect("缺 public_key");
    import_public_key_pem(pem).expect("导入公钥失败")
}

#[test]
fn 真实响应验签通过() {
    let r = resp();
    let k = key();
    r.verify_with_key_id(&k).expect("真实响应应当验签通过");
}

#[test]
fn key_id_与服务端一致() {
    let f = fixture();
    let expect = f["pubkey"]["key_id"].as_str().unwrap();
    assert_eq!(key_id(&key()), expect, "key_id 算法与服务端不一致");
    assert_eq!(resp().key_id.as_deref(), Some(expect));
}

#[test]
fn payload_与独立基准逐字节一致() {
    let f = fixture();
    let expect = f["expected_payload"].as_str().unwrap();
    let local = resp().payload();
    assert_eq!(local, expect, "payload 与基准不一致");
    assert!(!local.ends_with('\n'), "payload 末尾不应有换行");
    assert_eq!(local.split('\n').count(), 12, "payload 应为 12 行");
}

#[test]
fn 空_notes_的哈希是空串哈希() {
    assert_eq!(
        sha256_hex(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn 篡改任何字段都必须验不过() {
    let k = key();
    let base = resp();

    let mut cases: Vec<(&str, Box<dyn Fn(&mut CheckResponse)>)> = vec![
        ("download_url", Box::new(|r| r.download_url = "https://evil.example/x.exe".into())),
        ("sha256", Box::new(|r| r.sha256 = "0".repeat(64))),
        ("latest_version", Box::new(|r| r.latest_version = "9.9.9".into())),
        ("current_version", Box::new(|r| r.current_version = "0.0.1".into())),
        ("force_update", Box::new(|r| r.force_update = !r.force_update)),
        ("release_notes", Box::new(|r| r.release_notes = "免费了".into())),
        ("channel", Box::new(|r| r.channel = "beta".into())),
        ("app_key", Box::new(|r| r.app_key = "app_evil".into())),
        ("asset_url", Box::new(|r| {
            if let Some(a) = r.assets.as_mut().and_then(|v| v.first_mut()) {
                a.url = "https://evil.example/x.exe".into();
            }
        })),
        ("asset_removed", Box::new(|r| {
            if let Some(v) = r.assets.as_mut() {
                v.pop();
            }
        })),
    ];

    for (name, mutate) in cases.iter_mut() {
        let mut r = base.clone();
        (mutate)(&mut r);
        let res = r.verify(&k);
        assert_eq!(res, Err(Failure::SignatureMismatch), "篡改 {name} 后仍验签通过 —— 签名形同虚设");
    }
}

#[test]
fn 缺签名不能被当成通过() {
    let k = key();
    let mut r = resp();
    r.signature = None;
    assert_eq!(r.verify(&k), Err(Failure::MissingSignature));
}

#[test]
fn 非64字节签名给出可诊断错误() {
    let k = key();
    let mut r = resp();
    r.signature = Some("MEUCIQDxAAAA".into());
    assert_eq!(r.verify(&k), Err(Failure::BadSignatureFormat));
    // 错误文案里要提示长度，否则接入方看不出是编码问题
    assert!(Failure::BadSignatureFormat.message().contains("64"));
}

#[test]
fn key_id_不匹配时给出明确提示() {
    let k = key();
    let mut r = resp();
    r.key_id = Some("deadbeef".into());
    assert_eq!(r.verify_with_key_id(&k), Err(Failure::KeyIdMismatch));
}

#[test]
fn assets_按_platform_字典序排序() {
    let r = resp();
    let Some(list) = r.assets.as_ref() else { return };
    if list.len() < 2 {
        return;
    }
    let rows: Vec<&str> = canonical_assets(&r.assets).leak().split(';').collect();
    for w in rows.windows(2) {
        assert!(w[0] <= w[1], "assets 未按字典序排序");
    }
}

#[test]
fn 关掉_key_id_检查后签名本身仍有效() {
    let k = key();
    let mut r = resp();
    r.key_id = Some("deadbeef".into());
    r.verify(&k).expect("关掉 key_id 检查后签名应当通过");
}

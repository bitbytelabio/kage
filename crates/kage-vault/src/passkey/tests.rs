//! The authenticator against a real relying party (webauthn-rs-core) as the oracle.

use std::time::Duration;

use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, COSEAlgorithm, Credential, PublicKeyCredential,
    RegisterPublicKeyCredential, UserVerificationPolicy,
};

use super::*;
use crate::store::Account;

fn rp() -> WebauthnCore {
    WebauthnCore::new_unsafe_experts_only(
        "Kage",
        "t.com",
        vec![url::Url::parse("https://t.com").expect("static URL")],
        Duration::from_secs(60),
        None,
        None,
    )
}

fn vault(name: &str) -> (std::path::PathBuf, Vault) {
    let d = std::env::temp_dir().join(format!("kage-passkey-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let v = Vault::open(&d).expect("open vault");
    v.account_new(&Account {
        name: "alice".into(),
        ..Account::default()
    })
    .expect("account");
    (d, v)
}

fn rp_register(rp: &WebauthnCore, p: &PasskeyRecord, attestation: &str) -> Credential {
    let b = rp
        .new_challenge_register_builder(&p.user_handle, "alice", "Alice")
        .expect("builder")
        .attestation(if attestation == "none" {
            AttestationConveyancePreference::None
        } else {
            AttestationConveyancePreference::Direct
        })
        .user_verification_policy(UserVerificationPolicy::Preferred)
        .credential_algorithms(vec![
            COSEAlgorithm::ES256,
            COSEAlgorithm::EDDSA,
            COSEAlgorithm::RS256,
        ]);
    let (ccr, state) = rp
        .generate_challenge_register(b)
        .expect("register challenge");
    let resp = register(
        p,
        &Ceremony {
            origin: "https://t.com".into(),
            challenge: ccr.public_key.challenge.to_vec(),
            attestation: Some(attestation.into()),
            ..Ceremony::default()
        },
    )
    .expect("registration response");
    let reg: RegisterPublicKeyCredential =
        serde_json::from_value(resp).expect("RP parses registration JSON");
    rp.register_credential(&reg, &state, None)
        .expect("RP accepts the registration")
}

fn assert_with(
    rp: &WebauthnCore,
    v: &Vault,
    p: &PasskeyRecord,
    cred: &Credential,
    c: Ceremony,
) -> Result<u32, String> {
    let b = rp
        .new_challenge_authenticate_builder(vec![cred.clone()], None)
        .expect("auth builder");
    let (rcr, state) = rp
        .generate_challenge_authenticate(b)
        .expect("auth challenge");
    let (resp, _) = v
        .passkey_sign(
            p,
            &Ceremony {
                origin: "https://t.com".into(),
                challenge: rcr.public_key.challenge.to_vec(),
                ..c
            },
        )
        .expect("assertion");
    let pkc: PublicKeyCredential = serde_json::from_value(resp).expect("RP parses assertion JSON");
    rp.authenticate_credential(&pkc, &state)
        .map(|r| r.counter())
        .map_err(|e| e.to_string())
}

#[test]
fn next_count_moves_like_the_store() {
    assert_eq!(next_count(Some(4), Counter::Add(1)), Some(5));
    assert_eq!(
        next_count(Some(u32::MAX - 1), Counter::Add(5)),
        Some(u32::MAX)
    );
    assert_eq!(next_count(None, Counter::Add(1)), None);
    assert_eq!(next_count(Some(4), Counter::Keep), Some(4));
    assert_eq!(next_count(None, Counter::Keep), None);
    assert_eq!(next_count(Some(9), Counter::Set(2)), Some(2));
    assert_eq!(next_count(None, Counter::Set(3)), Some(3));
}

#[test]
fn pure_build_register_and_assert_satisfy_a_relying_party() {
    let rp = rp();
    assert!(
        build(&NewPasskey::default()).is_err(),
        "an rp id is required"
    );
    let p = build(&NewPasskey {
        account: "alice".into(),
        rp_id: " t.com ".into(),
        ..NewPasskey::default()
    })
    .expect("build");
    assert_eq!(
        (p.id, p.created, p.rp_id.as_str(), p.sign_count),
        (0, 0, "t.com", Some(0))
    );
    assert_eq!((p.credential_id.len(), p.user_handle.len()), (16, 16));
    let cred = rp_register(&rp, &p, "packed");
    let count = next_count(p.sign_count, Counter::Add(1)).unwrap_or(0);
    let b = rp
        .new_challenge_authenticate_builder(vec![cred], None)
        .expect("auth builder");
    let (rcr, state) = rp
        .generate_challenge_authenticate(b)
        .expect("auth challenge");
    let resp = assert(
        &p,
        &Ceremony {
            origin: "https://t.com".into(),
            challenge: rcr.public_key.challenge.to_vec(),
            ..Ceremony::default()
        },
        count,
    )
    .expect("assertion");
    assert_eq!(resp["signCount"], 1);
    let pkc: PublicKeyCredential = serde_json::from_value(resp).expect("RP parses assertion JSON");
    assert_eq!(
        rp.authenticate_credential(&pkc, &state)
            .map(|r| r.counter())
            .map_err(|e| e.to_string()),
        Ok(1)
    );
}

#[test]
fn every_algorithm_registers_and_asserts() {
    let rp = rp();
    let (d, v) = vault("algs");
    // webauthn-rs-core cannot verify EdDSA; `eddsa_signatures_verify` covers it.
    for (alg, att) in [
        (Alg::Es256, "none"),
        (Alg::Rs256, "packed"),
        (Alg::Es256, "packed"),
    ] {
        let p = v
            .passkey_new(&NewPasskey {
                account: "alice".into(),
                rp_id: "t.com".into(),
                alg,
                ..NewPasskey::default()
            })
            .expect("new passkey");
        let cred = rp_register(&rp, &p, att);
        let p = v.passkey_get(p.id).expect("reload");
        assert_eq!(
            assert_with(&rp, &v, &p, &cred, Ceremony::default()),
            Ok(1),
            "{alg:?}/{att}"
        );
        assert_eq!(
            v.passkey_get(p.id).expect("reload").sign_count,
            Some(1),
            "the vault counter advanced"
        );
    }
    std::fs::remove_dir_all(d).expect("cleanup");
}

#[test]
fn counter_rollback_and_be_flip_are_produced_on_demand() {
    let rp = rp();
    let (d, v) = vault("bend");
    let p = v
        .passkey_new(&NewPasskey {
            account: "alice".into(),
            rp_id: "t.com".into(),
            ..NewPasskey::default()
        })
        .expect("new passkey");
    let mut cred = rp_register(&rp, &p, "none");
    let p = v.passkey_get(p.id).expect("reload");
    assert_eq!(
        assert_with(
            &rp,
            &v,
            &p,
            &cred,
            Ceremony {
                counter: Some(Counter::Set(5)),
                ..Ceremony::default()
            }
        ),
        Ok(5)
    );
    cred.counter = 5;
    // Rollback: the RP sees a non-increasing counter and suspects a clone.
    let p = v.passkey_get(p.id).expect("reload");
    let err = assert_with(
        &rp,
        &v,
        &p,
        &cred,
        Ceremony {
            counter: Some(Counter::Set(2)),
            ..Ceremony::default()
        },
    )
    .unwrap_err();
    assert!(err.contains("compromised"), "{err}");
    assert_eq!(
        v.passkey_get(p.id).expect("reload").sign_count,
        Some(2),
        "rollback is stored"
    );
    // BE flip after registration.
    let p = v.passkey_get(p.id).expect("reload");
    let err = assert_with(
        &rp,
        &v,
        &p,
        &cred,
        Ceremony {
            counter: Some(Counter::Set(9)),
            flags: Some(FLAG_UP | FLAG_UV | FLAG_BE),
            ..Ceremony::default()
        },
    )
    .unwrap_err();
    assert!(!err.is_empty());
    // A foreign rpIdHash and a wrong origin are rejected too.
    let p = v.passkey_get(p.id).expect("reload");
    assert!(
        assert_with(
            &rp,
            &v,
            &p,
            &cred,
            Ceremony {
                counter: Some(Counter::Set(10)),
                rp_id_hash: Some(vec![7; 32]),
                ..Ceremony::default()
            }
        )
        .is_err()
    );
    std::fs::remove_dir_all(d).expect("cleanup");
}

#[test]
fn flags_counters_forge_and_export() {
    assert_eq!(
        parse_flags("UP,UV,BE").expect("names"),
        FLAG_UP | FLAG_UV | FLAG_BE
    );
    assert_eq!(parse_flags("0x45").expect("hex"), 0x45);
    assert!(parse_flags("XX").is_err());
    assert_eq!(Counter::parse("+1").expect("add"), Counter::Add(1));
    assert_eq!(Counter::parse("keep").expect("keep"), Counter::Keep);
    assert_eq!(Counter::parse("3").expect("set"), Counter::Set(3));
    let (d, v) = vault("forge");
    let p = v
        .passkey_new(&NewPasskey {
            account: "alice".into(),
            rp_id: "t.com".into(),
            alg: Alg::EdDsa,
            ..NewPasskey::default()
        })
        .expect("new passkey");
    let sig = forge(&p, b"anything", &[0; 32]).expect("forge");
    assert_eq!(sig.len(), 64);
    let jwk = export(&p, "jwk").expect("jwk");
    assert_eq!(jwk["jwk"]["kty"], "OKP");
    assert!(export(&p, "pem").is_err());
    std::fs::remove_dir_all(d).expect("cleanup");
}

#[test]
fn eddsa_signatures_verify() {
    use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
    let (d, v) = vault("eddsa");
    let p = v
        .passkey_new(&NewPasskey {
            account: "alice".into(),
            rp_id: "t.com".into(),
            alg: Alg::EdDsa,
            ..NewPasskey::default()
        })
        .expect("new passkey");
    let (resp, _) = v
        .passkey_sign(
            &p,
            &Ceremony {
                origin: "https://t.com".into(),
                challenge: b"chal".to_vec(),
                ..Ceremony::default()
            },
        )
        .expect("assertion");
    let field = |k: &str| decode_b64(resp["response"][k].as_str().expect("field")).expect("b64");
    let (ad, cd, sig) = (
        field("authenticatorData"),
        field("clientDataJSON"),
        field("signature"),
    );
    assert_eq!(&ad[..32], Sha256::digest(b"t.com").as_slice());
    assert_eq!(ad[32], FLAG_UP | FLAG_UV);
    assert_eq!(u32::from_be_bytes([ad[33], ad[34], ad[35], ad[36]]), 1);
    let key = CoseKey::from_slice(&p.public_key_cose).expect("COSE key");
    let x = key
        .params
        .iter()
        .find(|(l, _)| *l == coset::Label::Int(-2))
        .and_then(|(_, v)| v.as_bytes().cloned())
        .expect("OKP x");
    let mut msg = ad.clone();
    msg.extend_from_slice(&Sha256::digest(&cd));
    UnparsedPublicKey::new(&ED25519, x)
        .verify(&msg, &sig)
        .expect("EdDSA signature verifies");
    let cdj: serde_json::Value = serde_json::from_slice(&cd).expect("client data JSON");
    assert_eq!(
        (cdj["type"].as_str(), cdj["origin"].as_str()),
        (Some("webauthn.get"), Some("https://t.com"))
    );
    std::fs::remove_dir_all(d).expect("cleanup");
}

#[test]
fn a_stale_record_never_rolls_the_counter_back() {
    let (d, v) = vault("stale");
    let stale = v
        .passkey_new(&NewPasskey {
            account: "alice".into(),
            rp_id: "t.com".into(),
            alg: Alg::EdDsa,
            ..NewPasskey::default()
        })
        .expect("new passkey");
    let start = stale.sign_count.expect("a counted credential");
    let sign = || {
        v.passkey_sign(
            &stale,
            &Ceremony {
                origin: "https://t.com".into(),
                challenge: b"chal".to_vec(),
                ..Ceremony::default()
            },
        )
        .expect("sign")
    };
    let (first, _) = sign();
    let (second, after) = sign();
    assert_eq!(first["signCount"], start + 1);
    assert_eq!(second["signCount"], start + 2, "the second sign counts on");
    assert_eq!(after.sign_count, Some(start + 2));
    std::fs::remove_dir_all(d).expect("cleanup");
}

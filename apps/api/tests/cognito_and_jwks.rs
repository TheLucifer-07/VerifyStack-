mod common;

use std::collections::BTreeSet;
use std::env::VarError;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use vs_api::{
    parse_and_validate_jwks, ApiStartupConfig, AuthenticationError, CognitoAuthConfig,
    CognitoJwtVerifier, HttpsJwksSource, StartupConfigError, MAX_BEARER_TOKEN_BYTES,
    MAX_JWKS_BODY_BYTES, MAX_JWKS_KEYS,
};

use common::{default_test_cognito_config, EphemeralJwtKey, MockJwksSource, TestCognitoClaims};

fn base_claims(now: u64) -> TestCognitoClaims {
    TestCognitoClaims {
        iss: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_VerifyStack".to_owned(),
        sub: "usr-human-001".to_owned(),
        exp: now + 300,
        nbf: Some(now.saturating_sub(10)),
        iat: Some(now.saturating_sub(10)),
        token_use: "access".to_owned(),
        client_id: "client-app-001".to_owned(),
        scope: Some("openid profile".to_owned()),
        aud: None,
    }
}

#[tokio::test]
async fn cognito_access_token_validation_covers_all_22_auth_edge_cases() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let key1 = EphemeralJwtKey::generate_p256("kid-primary");
    let key2 = EphemeralJwtKey::generate_p256("kid-rotated");
    let rogue_key = EphemeralJwtKey::generate_p256("kid-primary");

    let jwks = Arc::new(MockJwksSource::with_keys(&[&key1]));
    let verifier = CognitoJwtVerifier::new(default_test_cognito_config(None), jwks.clone());

    // 1. Valid Cognito-style access token (note: NO `aud` required when expected_audience = None!)
    let valid_jwt = key1.sign_claims(&base_claims(now));
    let principal = verifier
        .verify_access_token(&valid_jwt, now)
        .await
        .unwrap_or_else(|e| panic!("expected valid access token: {e}"));
    assert_eq!(principal.subject(), "usr-human-001");
    assert_eq!(principal.client_id(), "client-app-001");
    assert!(principal.scopes().contains("openid"));
    assert_eq!(jwks.call_count(), 1);

    // Warm cache reuses key without re-fetching JWKS
    assert!(verifier.verify_access_token(&valid_jwt, now).await.is_ok());
    assert_eq!(jwks.call_count(), 1);

    // 2. Invalid signature (same kid signed by different key)
    let bad_sig = rogue_key.sign_claims(&base_claims(now));
    assert_eq!(
        verifier.verify_access_token(&bad_sig, now).await,
        Err(AuthenticationError::InvalidToken)
    );

    // 3. Wrong signing algorithm / HS256 key-confusion attack using public key bytes
    let mut hmac_hdr = Header::new(Algorithm::HS256);
    hmac_hdr.kid = Some("kid-primary".to_owned());
    if let Ok(hmac_key) = EncodingKey::from_secret(&key1.raw_pub_bytes) {
        if let Ok(tok) = encode(&hmac_hdr, &base_claims(now), &hmac_key) {
            assert_eq!(
                verifier.verify_access_token(&tok, now).await,
                Err(AuthenticationError::InvalidToken)
            );
        }
    }

    // 4. Unsigned token (`alg: "none"`)
    let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","kid":"kid-primary"}"#);
    let claims_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&base_claims(now)).unwrap_or_else(|e| panic!("{e}")));
    let alg_none = format!("{none_hdr}.{claims_b64}.");
    assert_eq!(
        verifier.verify_access_token(&alg_none, now).await,
        Err(AuthenticationError::InvalidToken)
    );

    // Header URL/JWK injection (`jku` / `x5u` / `jwk`) rejected BEFORE signature/network
    let mut jku_hdr = Header::new(Algorithm::ES256);
    jku_hdr.kid = Some("kid-primary".to_owned());
    jku_hdr.jku = Some("https://attacker.invalid/jwks.json".to_owned());
    let jku_tok =
        encode(&jku_hdr, &base_claims(now), &key1.encoding_key).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        verifier.verify_access_token(&jku_tok, now).await,
        Err(AuthenticationError::InvalidToken)
    );

    // 5. Wrong issuer
    let mut wrong_iss = base_claims(now);
    wrong_iss.iss = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_OtherPool".to_owned();
    assert_eq!(
        verifier
            .verify_access_token(&key1.sign_claims(&wrong_iss), now)
            .await,
        Err(AuthenticationError::InvalidToken)
    );

    // 6. Wrong client_id
    let mut wrong_client = base_claims(now);
    wrong_client.client_id = "other-client".to_owned();
    assert_eq!(
        verifier
            .verify_access_token(&key1.sign_claims(&wrong_client), now)
            .await,
        Err(AuthenticationError::InvalidToken)
    );

    // 7. Required audience mismatch when expected_audience is configured
    let aud_verifier = CognitoJwtVerifier::new(
        default_test_cognito_config(Some("api://verifystack-control")),
        Arc::new(MockJwksSource::with_keys(&[&key1])),
    );
    let mut wrong_aud = base_claims(now);
    wrong_aud.aud = Some("api://wrong".to_owned());
    assert_eq!(
        aud_verifier
            .verify_access_token(&key1.sign_claims(&wrong_aud), now)
            .await,
        Err(AuthenticationError::InvalidToken)
    );
    let mut right_aud = base_claims(now);
    right_aud.aud = Some("api://verifystack-control".to_owned());
    assert!(aud_verifier
        .verify_access_token(&key1.sign_claims(&right_aud), now)
        .await
        .is_ok());

    // 8. Cognito ID token rejected at access-token boundary (`token_use = "id"`)
    let mut id_tok = base_claims(now);
    id_tok.token_use = "id".to_owned();
    assert_eq!(
        verifier
            .verify_access_token(&key1.sign_claims(&id_tok), now)
            .await,
        Err(AuthenticationError::WrongTokenPurpose)
    );

    // 9. Expired access token
    let mut expired = base_claims(now);
    expired.exp = now.saturating_sub(120);
    assert_eq!(
        verifier
            .verify_access_token(&key1.sign_claims(&expired), now)
            .await,
        Err(AuthenticationError::InvalidToken)
    );

    // 10. Future nbf & future iat beyond leeway
    let mut future_nbf = base_claims(now);
    future_nbf.nbf = Some(now + 120);
    assert_eq!(
        verifier
            .verify_access_token(&key1.sign_claims(&future_nbf), now)
            .await,
        Err(AuthenticationError::InvalidToken)
    );
    let mut future_iat = base_claims(now);
    future_iat.iat = Some(now + 120);
    assert_eq!(
        verifier
            .verify_access_token(&key1.sign_claims(&future_iat), now)
            .await,
        Err(AuthenticationError::InvalidToken)
    );

    // 11. Empty/missing subject
    let mut empty_sub = base_claims(now);
    empty_sub.sub = "   ".to_owned();
    assert_eq!(
        verifier
            .verify_access_token(&key1.sign_claims(&empty_sub), now)
            .await,
        Err(AuthenticationError::InvalidToken)
    );

    // 12. Missing required scope
    let mut missing_scope = base_claims(now);
    missing_scope.scope = Some("openid".to_owned());
    assert_eq!(
        verifier
            .verify_access_token(&key1.sign_claims(&missing_scope), now)
            .await,
        Err(AuthenticationError::InsufficientScopes)
    );

    // 13 & 20. Unknown kid rate limiting: spamming 20 unknown kids refreshes AT MOST once during cooldown
    let pre_calls = jwks.call_count();
    for i in 0..20 {
        let unknown_k = EphemeralJwtKey::generate_p256(&format!("unknown-kid-{i}"));
        let tok = unknown_k.sign_claims(&base_claims(now));
        assert_eq!(
            verifier.verify_access_token(&tok, now).await,
            Err(AuthenticationError::InvalidToken)
        );
    }
    assert!(
        jwks.call_count() <= pre_calls + 1,
        "unknown kid flood triggered too many JWKS refreshes: {}",
        jwks.call_count() - pre_calls
    );

    // 14. Legitimate signing-key rotation succeeds once cooldown elapses
    let mut rot_cfg = default_test_cognito_config(None);
    rot_cfg.unknown_kid_refresh_cooldown = Duration::from_millis(1);
    let rot_src = Arc::new(MockJwksSource::with_keys(&[&key1]));
    let rot_verifier = CognitoJwtVerifier::new(rot_cfg, rot_src.clone());
    assert!(rot_verifier
        .verify_access_token(&key1.sign_claims(&base_claims(now)), now)
        .await
        .is_ok());
    // Rotate JWKS to include key2
    rot_src.set_sticky_keys(&[&key1, &key2]);
    tokio::time::sleep(Duration::from_millis(5)).await;
    let rotated_tok = key2.sign_claims(&base_claims(now));
    let rot_principal = rot_verifier
        .verify_access_token(&rotated_tok, now)
        .await
        .unwrap_or_else(|e| panic!("key rotation verification failed: {e}"));
    assert_eq!(rot_principal.subject(), "usr-human-001");
    assert_eq!(rot_src.call_count(), 2);

    // 15. Unavailable JWKS fails closed (`AuthProviderUnavailable`)
    let down_src = Arc::new(MockJwksSource::default());
    down_src.push_err(AuthenticationError::AuthProviderUnavailable);
    let down_verifier = CognitoJwtVerifier::new(default_test_cognito_config(None), down_src);
    assert_eq!(
        down_verifier.verify_access_token(&valid_jwt, now).await,
        Err(AuthenticationError::AuthProviderUnavailable)
    );

    // 16. Malformed JWKS documents rejected cleanly
    assert_eq!(
        parse_and_validate_jwks(
            b"{not-json",
            MAX_JWKS_BODY_BYTES,
            MAX_JWKS_KEYS,
            &[Algorithm::ES256]
        )
        .err(),
        Some(AuthenticationError::AuthProviderUnavailable)
    );
    let dup_keys_jwks = br#"{"keys":[],"keys":[]}"#;
    assert_eq!(
        parse_and_validate_jwks(
            dup_keys_jwks,
            MAX_JWKS_BODY_BYTES,
            MAX_JWKS_KEYS,
            &[Algorithm::ES256]
        )
        .err(),
        Some(AuthenticationError::AuthProviderUnavailable)
    );
    let oversized_jwks = vec![b' '; MAX_JWKS_BODY_BYTES + 1];
    assert_eq!(
        parse_and_validate_jwks(
            &oversized_jwks,
            MAX_JWKS_BODY_BYTES,
            MAX_JWKS_KEYS,
            &[Algorithm::ES256]
        )
        .err(),
        Some(AuthenticationError::AuthProviderUnavailable)
    );
    // Duplicate `kid` rejected cleanly
    let dup_kid_jwks = serde_json::json!({
        "keys": [key1.jwk_json, key1.jwk_json]
    })
    .to_string()
    .into_bytes();
    assert_eq!(
        parse_and_validate_jwks(
            &dup_kid_jwks,
            MAX_JWKS_BODY_BYTES,
            MAX_JWKS_KEYS,
            &[Algorithm::ES256]
        )
        .err(),
        Some(AuthenticationError::AuthProviderUnavailable)
    );
    // Too many keys rejected
    let many_keys = serde_json::json!({
        "keys": (0..=MAX_JWKS_KEYS).map(|i| EphemeralJwtKey::generate_p256(&format!("k-{i}")).jwk_json).collect::<Vec<_>>()
    })
    .to_string()
    .into_bytes();
    assert_eq!(
        parse_and_validate_jwks(
            &many_keys,
            MAX_JWKS_BODY_BYTES,
            MAX_JWKS_KEYS,
            &[Algorithm::ES256]
        )
        .err(),
        Some(AuthenticationError::AuthProviderUnavailable)
    );

    // 17-19. Header extraction: oversized, duplicate headers, non-Bearer, control chars
    let huge = format!("Bearer a.{}.c", "x".repeat(MAX_BEARER_TOKEN_BYTES));
    assert_eq!(
        CognitoJwtVerifier::extract_bearer_token(&[huge.as_bytes()]),
        Err(AuthenticationError::TokenTooLarge)
    );
    assert_eq!(
        CognitoJwtVerifier::extract_bearer_token(&[b"Bearer a.b.c", b"Bearer a.b.c"]),
        Err(AuthenticationError::MissingOrAmbiguousHeader)
    );
    assert_eq!(
        CognitoJwtVerifier::extract_bearer_token(&[b"Basic dXNlcjpwYXNz"]),
        Err(AuthenticationError::MalformedCredentials)
    );
    assert_eq!(
        CognitoJwtVerifier::extract_bearer_token(&[b"Bearer a.b\t.c"]),
        Err(AuthenticationError::MalformedCredentials)
    );
}

#[test]
fn hosted_config_and_jwks_uri_reject_http_placeholders_and_in_memory_auth() {
    let scopes = BTreeSet::new();
    assert_eq!(
        CognitoAuthConfig::new_https(
            "http://cognito-idp.us-east-1.amazonaws.com/pool",
            "client",
            scopes.clone(),
            None
        )
        .err(),
        Some(AuthenticationError::InvalidToken)
    );
    assert_eq!(
        HttpsJwksSource::new("http://example.com/jwks.json", MAX_JWKS_BODY_BYTES).err(),
        Some(AuthenticationError::InvalidToken)
    );

    // T23: Hosted mode fails closed on local bypass, placeholder Cognito, dummy runner secret, or in-memory DB
    let bypass_in_demo = ApiStartupConfig::from_lookup(|k| match k {
        "APP_ENV" => Ok("demo".to_owned()),
        "ALLOW_LOCAL_AUTH_BYPASS" => Ok("true".to_owned()),
        "COGNITO_ISSUER" => {
            Ok("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_real".to_owned())
        }
        "COGNITO_CLIENT_ID" => Ok("real-client".to_owned()),
        "RUNNER_AUTH_SECRET_REF" => {
            Ok("arn:aws:secretsmanager:us-east-1:123456789012:secret:runner".to_owned())
        }
        _ => Err(VarError::NotPresent),
    });
    assert_eq!(
        bypass_in_demo.err(),
        Some(StartupConfigError::LocalBypassInHostedMode("demo"))
    );

    let placeholder_in_pilot = ApiStartupConfig::from_lookup(|k| match k {
        "APP_ENV" => Ok("pilot".to_owned()),
        "COGNITO_ISSUER" => Ok(
            "https://cognito-idp.REGION_PLACEHOLDER.amazonaws.com/POOL_ID_PLACEHOLDER".to_owned(),
        ),
        "COGNITO_CLIENT_ID" => Ok("CLIENT_ID_PLACEHOLDER".to_owned()),
        _ => Err(VarError::NotPresent),
    });
    assert_eq!(
        placeholder_in_pilot.err(),
        Some(StartupConfigError::InvalidHostedCognitoConfig)
    );

    let valid_cognito_still_fails_without_persistent_db =
        ApiStartupConfig::from_lookup(|k| match k {
            "APP_ENV" => Ok("demo".to_owned()),
            "COGNITO_ISSUER" => {
                Ok("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_DemoPool".to_owned())
            }
            "COGNITO_CLIENT_ID" => Ok("demo-client-id".to_owned()),
            "RUNNER_AUTH_SECRET_REF" => Ok(
                "arn:aws:secretsmanager:us-east-1:123456789012:secret:verifystack/demo/runner-key"
                    .to_owned(),
            ),
            _ => Err(VarError::NotPresent),
        });
    assert_eq!(
        valid_cognito_still_fails_without_persistent_db.err(),
        Some(StartupConfigError::InMemoryAuthDisallowedInHostedMode)
    );

    // Local mode explicitly allowed on loopback only
    let local_ok = ApiStartupConfig::from_lookup(|k| match k {
        "APP_ENV" => Ok("local".to_owned()),
        _ => Err(VarError::NotPresent),
    });
    assert!(local_ok.is_ok());
}

mod common;

use std::collections::BTreeSet;
use std::env::VarError;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header::AUTHORIZATION, Request, StatusCode};
use jsonwebtoken::Algorithm;
use tower::ServiceExt;
use vs_api::{
    build_internal_router, build_public_router, generate_ci_token, generate_runner_token,
    parse_and_validate_jwks, ApiAppEnv, ApiError, ApiStartupConfig, ApprovalContext, AttemptScope,
    AuthPersistenceMode, AuthenticatedPrincipal, AuthenticationError, AuthorizationError,
    Authorizer, CiOperationScope, CiPrincipal, CiTokenAuthenticator, CognitoAuthConfig,
    CognitoJwtVerifier, HttpsJwksSource, InMemoryAuthRepository, JwksSource, OrgMembershipRecord,
    OrganizationScope, Permission, ProjectMembershipRecord, ProjectScope, RecordStatus,
    ResourceOwnershipRecord, Role, RunnerAuthenticator, RunnerId, RunnerOperationScope,
    RunnerPrincipal, StartupConfigError, TargetApprovalRecord, TargetId, UserRecord,
    MAX_JWKS_BODY_BYTES, MAX_JWKS_KEYS,
};

use common::{build_test_api_state, EphemeralJwtKey, MockJwksSource, TestCognitoClaims};

#[tokio::test]
async fn api_cognito_axum_config_ci_and_runner_edge_branches() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Principal ID validation edge cases
    assert!(OrganizationScope::parse("").is_err());
    assert!(OrganizationScope::parse("bad/org").is_err());
    assert!(ProjectScope::parse(" proj").is_err());
    assert!(TargetId::parse("tgt\t1").is_err());
    assert!(RunnerId::parse(&"r".repeat(129)).is_err());
    assert!(AttemptScope::parse("att!").is_err());

    let org = OrganizationScope::parse("org-1").unwrap_or_else(|e| panic!("{e}"));
    let org2 = OrganizationScope::parse("org-2").unwrap_or_else(|e| panic!("{e}"));
    let proj = ProjectScope::parse("proj-1").unwrap_or_else(|e| panic!("{e}"));
    let proj2 = ProjectScope::parse("proj-2").unwrap_or_else(|e| panic!("{e}"));
    let tgt = TargetId::parse("tgt-1").unwrap_or_else(|e| panic!("{e}"));
    let tgt2 = TargetId::parse("tgt-2").unwrap_or_else(|e| panic!("{e}"));
    let att = AttemptScope::parse("att-1").unwrap_or_else(|e| panic!("{e}"));
    let att2 = AttemptScope::parse("att-2").unwrap_or_else(|e| panic!("{e}"));
    let rid = RunnerId::parse("runner-edge").unwrap_or_else(|e| panic!("{e}"));

    assert!(CiPrincipal::new(
        "tok-1".to_owned(),
        org.clone(),
        proj.clone(),
        BTreeSet::new(),
        now + 100
    )
    .is_err());
    assert!(RunnerPrincipal::new(
        rid.clone(),
        org.clone(),
        proj.clone(),
        tgt.clone(),
        None,
        BTreeSet::new()
    )
    .is_err());
    assert!(vs_api::HumanPrincipal::new(
        "".to_owned(),
        "sub".to_owned(),
        "cid".to_owned(),
        BTreeSet::new(),
        now
    )
    .is_err());

    // CognitoAuthConfig negative validation
    let sc = BTreeSet::new();
    assert!(CognitoAuthConfig::new_https("", "cid", sc.clone(), None).is_err());
    assert!(CognitoAuthConfig::new_https(
        "https://user:pass@example.com/p",
        "cid",
        sc.clone(),
        None
    )
    .is_err());
    assert!(
        CognitoAuthConfig::new_https("https://example.com/p?x=1", "cid", sc.clone(), None).is_err()
    );
    assert!(
        CognitoAuthConfig::new_https("https://example.com/p", "   ", sc.clone(), None).is_err()
    );
    assert!(CognitoAuthConfig::new_https(
        "https://example.com/p",
        "cid",
        sc.clone(),
        Some("".to_owned())
    )
    .is_err());
    assert!(HttpsJwksSource::new("https://user@example.com/jwks.json", 1024).is_err());
    let https_src = HttpsJwksSource::new("https://example.com/jwks.json", 1024)
        .unwrap_or_else(|e| panic!("{e}"));
    // Calling mismatched URI immediately rejects without contacting network
    assert_eq!(
        https_src
            .fetch_jwks("https://other.invalid/jwks.json")
            .await,
        Err(AuthenticationError::AuthProviderUnavailable)
    );

    // JWKS parser: missing kid, enc key_use skipped leaving empty -> error, alg filtering
    let no_kid = br#"{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}"#;
    assert!(parse_and_validate_jwks(
        no_kid,
        MAX_JWKS_BODY_BYTES,
        MAX_JWKS_KEYS,
        &[Algorithm::ES256]
    )
    .is_err());
    let enc_only = br#"{"keys":[{"kty":"EC","crv":"P-256","use":"enc","kid":"k1","alg":"ES256","x":"AA","y":"AA"}]}"#;
    assert!(parse_and_validate_jwks(
        enc_only,
        MAX_JWKS_BODY_BYTES,
        MAX_JWKS_KEYS,
        &[Algorithm::ES256]
    )
    .is_err());
    let unsupported_alg = br#"{"keys":[{"kty":"EC","crv":"P-256","use":"sig","kid":"k1","alg":"HS256","x":"AA","y":"AA"}]}"#;
    assert!(parse_and_validate_jwks(
        unsupported_alg,
        MAX_JWKS_BODY_BYTES,
        MAX_JWKS_KEYS,
        &[Algorithm::ES256]
    )
    .is_err());

    // Header bad UTF-8 / control / alg mismatch between JWKS key and JWT header
    assert_eq!(
        CognitoJwtVerifier::extract_bearer_token(&[&[0xffu8]]),
        Err(AuthenticationError::MalformedCredentials)
    );
    let key_es = EphemeralJwtKey::generate_p256("kid-es");
    let mock_jwks = Arc::new(MockJwksSource::with_keys(&[&key_es]));
    let mut cfg = common::default_test_cognito_config(None);
    cfg.allowed_algs = vec![Algorithm::RS256, Algorithm::ES256];
    let verifier = CognitoJwtVerifier::new(cfg, mock_jwks);
    // Token missing `kid` header
    let hdr_no_kid = jsonwebtoken::Header::new(Algorithm::ES256);
    let claims = TestCognitoClaims {
        iss: verifier.config().issuer.clone(),
        sub: "u-1".to_owned(),
        exp: now + 300,
        nbf: None,
        iat: None,
        token_use: "access".to_owned(),
        client_id: "client-app-001".to_owned(),
        scope: Some("openid profile".to_owned()),
        aud: None,
    };
    let tok_no_kid = jsonwebtoken::encode(&hdr_no_kid, &claims, &key_es.encoding_key)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        verifier.verify_access_token(&tok_no_kid, now).await,
        Err(AuthenticationError::InvalidToken)
    );
    // Unknown kid cooldown eviction loop (> 128 distinct kids bounded cleanly)
    let mut flood_cfg = common::default_test_cognito_config(None);
    flood_cfg.unknown_kid_refresh_cooldown = Duration::from_secs(60);
    let flood_src = Arc::new(MockJwksSource::with_keys(&[&key_es]));
    let flood_v = CognitoJwtVerifier::new(flood_cfg, flood_src);
    let ok_tok = key_es.sign_claims(&claims);
    assert!(flood_v.verify_access_token(&ok_tok, now).await.is_ok());
    for i in 0..135 {
        let mut h = jsonwebtoken::Header::new(Algorithm::ES256);
        h.kid = Some(format!("flood-{i}"));
        let t = jsonwebtoken::encode(&h, &claims, &key_es.encoding_key)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            flood_v.verify_access_token(&t, now).await,
            Err(AuthenticationError::InvalidToken)
        );
    }

    // CI & Runner authenticator failure / malformed branches
    let empty_repo = InMemoryAuthRepository::new();
    assert!(generate_ci_token(org.clone(), proj.clone(), vec![], now + 10).is_err());
    assert!(generate_runner_token(
        rid.clone(),
        org.clone(),
        proj.clone(),
        tgt.clone(),
        None,
        vec![]
    )
    .is_err());
    let ci_auth = CiTokenAuthenticator::default();
    assert_eq!(
        ci_auth.authenticate("vs_ci_bad", &empty_repo, now),
        Err(AuthenticationError::MalformedCredentials)
    );
    assert_eq!(
        ci_auth.authenticate("vs_ci_id.short", &empty_repo, now),
        Err(AuthenticationError::MalformedCredentials)
    );
    let (ci_iss, mut ci_rec) = generate_ci_token(
        org.clone(),
        proj.clone(),
        vec![CiOperationScope::ReadAuthorizedResults],
        now + 100,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    ci_rec.expires_at = now - 1;
    empty_repo.upsert_ci_token(ci_rec);
    assert_eq!(
        ci_auth.authenticate(ci_iss.expose_once(), &empty_repo, now),
        Err(AuthenticationError::InvalidToken)
    );

    assert_eq!(
        RunnerAuthenticator.authenticate("vs_run_noperiod", &empty_repo),
        Err(AuthenticationError::MalformedCredentials)
    );
    assert_eq!(
        RunnerAuthenticator.authenticate("vs_run_runner-x.short", &empty_repo),
        Err(AuthenticationError::MalformedCredentials)
    );
    assert_eq!(
        RunnerAuthenticator.authenticate(
            "vs_run_runner-missing.LongEnoughSecretMaterial",
            &empty_repo
        ),
        Err(AuthenticationError::InvalidToken)
    );
    let (run_iss, run_rec) = generate_runner_token(
        rid.clone(),
        org.clone(),
        proj.clone(),
        tgt.clone(),
        Some(att.clone()),
        vec![RunnerOperationScope::ClaimExecutionJobs],
    )
    .unwrap_or_else(|e| panic!("{e}"));
    empty_repo.upsert_runner(run_rec);
    assert_eq!(
        RunnerAuthenticator
            .authenticate("vs_run_runner-edge.WrongSecretMaterial12345", &empty_repo),
        Err(AuthenticationError::InvalidToken)
    );
    let runner_p = RunnerAuthenticator
        .authenticate(run_iss.expose_once(), &empty_repo)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(runner_p.runner_id(), &rid);

    // StartupConfig error paths
    assert!(ApiAppEnv::parse("staging").is_err());
    assert_eq!(
        ApiStartupConfig::from_lookup(|_| Err::<String, VarError>(VarError::NotUnicode(
            "x".into()
        )))
        .err(),
        Some(StartupConfigError::InvalidEnvUnicode("APP_ENV"))
    );
    assert_eq!(
        ApiStartupConfig::from_lookup(|k| match k {
            "APP_ENV" => Ok("local".to_owned()),
            "API_BIND" => Ok("127.0.0.1:8080".to_owned()),
            "INTERNAL_BIND" => Ok("127.0.0.1:8080".to_owned()),
            _ => Err(VarError::NotPresent),
        })
        .err(),
        Some(StartupConfigError::ListenerCollision)
    );
    assert_eq!(
        ApiStartupConfig::from_lookup(|k| match k {
            "APP_ENV" => Ok("local".to_owned()),
            "API_BIND" => Ok("0.0.0.0:8080".to_owned()),
            _ => Err(VarError::NotPresent),
        })
        .err(),
        Some(StartupConfigError::LocalBypassInHostedMode("non_loopback"))
    );
    assert_eq!(
        ApiStartupConfig::from_lookup(|k| match k {
            "APP_ENV" => Ok("demo".to_owned()),
            "COGNITO_ISSUER" => Ok("https://cognito-idp.us-east-1.amazonaws.com/pool".to_owned()),
            "COGNITO_CLIENT_ID" => Ok("cid".to_owned()),
            "RUNNER_AUTH_SECRET_REF" => Ok("local-dummy://bad".to_owned()),
            _ => Err(VarError::NotPresent),
        })
        .err(),
        Some(StartupConfigError::InvalidRunnerSecretRef)
    );
    assert!(ApiStartupConfig {
        app_env: ApiAppEnv::Demo,
        public_bind: "0.0.0.0:8080".parse().unwrap_or_else(|e| panic!("{e}")),
        internal_bind: "127.0.0.1:8082".parse().unwrap_or_else(|e| panic!("{e}")),
        local_auth_bypass_enabled: false,
        cognito_issuer: Some("https://cognito-idp.us-east-1.amazonaws.com/pool".to_owned()),
        cognito_client_id: Some("real-cid".to_owned()),
        runner_auth_secret_ref: Some(
            "arn:aws:secretsmanager:us-east-1:123456789012:secret:r".to_owned()
        ),
        persistence_mode: AuthPersistenceMode::PersistentDatabaseBacked,
    }
    .validate()
    .is_ok());

    // RBAC unavailable, expired target, revoked target, inactive user, CI wrong org/scope, runner wrong target/attempt
    let repo = Arc::new(InMemoryAuthRepository::new());
    repo.register_project(proj.clone(), org.clone());
    repo.upsert_user(UserRecord {
        user_id: "u-1".to_owned(),
        issuer: "iss".to_owned(),
        subject: "u-1".to_owned(),
        status: RecordStatus::Active,
    });
    repo.upsert_org_membership(OrgMembershipRecord {
        org_id: org.clone(),
        user_id: "u-1".to_owned(),
        status: RecordStatus::Active,
    });
    repo.upsert_project_membership(ProjectMembershipRecord {
        org_id: org.clone(),
        project_id: proj.clone(),
        user_id: "u-1".to_owned(),
        role: Role::Admin,
        status: RecordStatus::Active,
    });
    repo.upsert_target(TargetApprovalRecord {
        org_id: org.clone(),
        project_id: proj.clone(),
        target_id: tgt.clone(),
        expires_at: now + 3600,
        status: RecordStatus::Active,
    });
    repo.upsert_resource(ResourceOwnershipRecord {
        resource_id: "res-1".to_owned(),
        org_id: org.clone(),
        project_id: proj.clone(),
    });

    let human = AuthenticatedPrincipal::Human(
        vs_api::HumanPrincipal::new(
            "iss".to_owned(),
            "u-1".to_owned(),
            "cid".to_owned(),
            BTreeSet::new(),
            now + 300,
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    let auth = Authorizer::new(repo.as_ref());
    let base_ctx = ApprovalContext {
        org_id: org.clone(),
        project_id: proj.clone(),
        resource_id: Some("res-1".to_owned()),
        target_id: Some(tgt.clone()),
        attempt_id: Some(att.clone()),
        now_epoch_secs: now,
    };

    // Expired JWT timestamp inside ApprovalContext
    let mut expired_ctx = base_ctx.clone();
    expired_ctx.now_epoch_secs = now + 500;
    assert_eq!(
        auth.authorize(&human, Permission::ReadAuthorizedResults, &expired_ctx),
        Err(AuthorizationError::Forbidden)
    );

    // Revoked user
    repo.set_user_status("iss", "u-1", RecordStatus::Revoked);
    assert_eq!(
        auth.authorize(&human, Permission::ReadAuthorizedResults, &base_ctx),
        Err(AuthorizationError::MembershipRequired)
    );
    repo.set_user_status("iss", "u-1", RecordStatus::Active);

    // Revoked target
    repo.revoke_target(&tgt);
    assert_eq!(
        auth.authorize(&human, Permission::ApproveTarget, &base_ctx),
        Err(AuthorizationError::Forbidden)
    );
    repo.upsert_target(TargetApprovalRecord {
        org_id: org.clone(),
        project_id: proj.clone(),
        target_id: tgt.clone(),
        expires_at: now + 3600,
        status: RecordStatus::Active,
    });

    // CI & Runner cross-target / cross-attempt / insufficient scope denials
    let (_ci_iss2, ci_rec2) = generate_ci_token(
        org.clone(),
        proj.clone(),
        vec![CiOperationScope::ReadAuthorizedResults],
        now + 600,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let ci_id = ci_rec2.token_id.clone();
    repo.upsert_ci_token(ci_rec2);
    let ci_mismatch = AuthenticatedPrincipal::Ci(
        CiPrincipal::new(
            ci_id,
            org2.clone(),
            proj2.clone(),
            [CiOperationScope::TriggerVerification]
                .into_iter()
                .collect(),
            now + 600,
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    assert!(auth
        .authorize(&ci_mismatch, Permission::TriggerVerification, &base_ctx)
        .is_err());

    let (r_iss, r_rec) = generate_runner_token(
        rid.clone(),
        org.clone(),
        proj.clone(),
        tgt.clone(),
        Some(att.clone()),
        vec![RunnerOperationScope::ClaimExecutionJobs],
    )
    .unwrap_or_else(|e| panic!("{e}"));
    repo.upsert_runner(r_rec);
    let runner_wrong_att = AuthenticatedPrincipal::Runner(
        RunnerPrincipal::new(
            rid,
            org,
            proj,
            tgt2,
            Some(att2),
            [RunnerOperationScope::ClaimExecutionJobs]
                .into_iter()
                .collect(),
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    assert!(auth
        .authorize(&runner_wrong_att, Permission::ClaimExecutionJobs, &base_ctx)
        .is_err());

    // Repository unavailable returns RepositoryUnavailable (`503`)
    repo.set_unavailable(true);
    assert_eq!(
        auth.authorize(&human, Permission::ReadAuthorizedResults, &base_ctx),
        Err(AuthorizationError::RepositoryUnavailable)
    );
    repo.set_unavailable(false);

    // Axum healthz, readyz (true/false), authorized GET result, runner claim, bad request
    let mut state = build_test_api_state(
        Arc::new(MockJwksSource::with_keys(&[&key_es])),
        repo.clone(),
        now,
    );
    state.readiness_ready = false;
    let pub_not_ready = build_public_router(state.clone());
    let r503 = pub_not_ready
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r503.status(), StatusCode::SERVICE_UNAVAILABLE);

    state.readiness_ready = true;
    let pub_app = build_public_router(state.clone());
    let int_app = build_internal_router(state);
    assert_eq!(
        pub_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap_or_else(|e| panic!("{e}"))
            )
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        pub_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap_or_else(|e| panic!("{e}"))
            )
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .status(),
        StatusCode::OK
    );

    let bad_req = pub_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/projects/proj-1/results/res-1?org_id=bad/org")
                .header(AUTHORIZATION, format!("Bearer {ok_tok}"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(bad_req.status(), StatusCode::BAD_REQUEST);

    // Runner claim OK
    let claim_ok = int_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/v1/runner/claim")
                .header(AUTHORIZATION, format!("Bearer {}", r_iss.expose_once()))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"org_id":"org-1","project_id":"proj-1","target_id":"tgt-1","attempt_id":"att-1"}"#))
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(claim_ok.status(), StatusCode::OK);

    // ApiError IntoResponse codes verified cleanly
    use axum::response::IntoResponse;
    assert_eq!(
        ApiError::Unauthenticated(AuthenticationError::RateLimited)
            .into_response()
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        ApiError::Unauthenticated(AuthenticationError::AuthProviderUnavailable)
            .into_response()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        ApiError::BadRequest("bad").into_response().status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn cognito_bearer_and_token_boundary_assertions() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    assert_eq!(
        CognitoJwtVerifier::extract_bearer_token(&[b"Bearer "]),
        Err(AuthenticationError::MalformedCredentials)
    );
    assert_eq!(
        CognitoJwtVerifier::extract_bearer_token(&[b"Bearer alpha beta"]),
        Err(AuthenticationError::MalformedCredentials)
    );
    let exact_bearer = format!("Bearer {}", "a".repeat(vs_api::MAX_BEARER_TOKEN_BYTES));
    assert_eq!(
        CognitoJwtVerifier::extract_bearer_token(&[exact_bearer.as_bytes()]).map(|s| s.len()),
        Ok(vs_api::MAX_BEARER_TOKEN_BYTES)
    );
    let over_bearer = format!("Bearer {}", "a".repeat(vs_api::MAX_BEARER_TOKEN_BYTES + 1));
    assert_eq!(
        CognitoJwtVerifier::extract_bearer_token(&[over_bearer.as_bytes()]),
        Err(AuthenticationError::TokenTooLarge)
    );

    let key = EphemeralJwtKey::generate_p256("kid-bound");
    let mut cfg_exact = common::default_test_cognito_config(None);
    let claims = TestCognitoClaims {
        sub: "sub-bound".to_owned(),
        iss: cfg_exact.issuer.clone(),
        client_id: cfg_exact.client_id.clone(),
        token_use: "access".to_owned(),
        scope: Some("openid profile".to_owned()),
        exp: now + 300,
        iat: Some(now),
        nbf: None,
        aud: None,
    };
    let jwt = key.sign_claims(&claims);

    cfg_exact.max_token_bytes = jwt.len();
    let verifier_exact =
        CognitoJwtVerifier::new(cfg_exact, Arc::new(MockJwksSource::with_keys(&[&key])));
    assert!(verifier_exact.verify_access_token(&jwt, now).await.is_ok());

    let mut cfg_short = common::default_test_cognito_config(None);
    cfg_short.max_token_bytes = jwt.len().saturating_sub(1);
    let verifier_short =
        CognitoJwtVerifier::new(cfg_short, Arc::new(MockJwksSource::with_keys(&[&key])));
    assert_eq!(
        verifier_short.verify_access_token(&jwt, now).await,
        Err(AuthenticationError::InvalidToken)
    );

    // Header embedded `jwk` injection rejected even when signature/claims otherwise valid.
    let mut jwk_hdr = jsonwebtoken::Header::new(Algorithm::ES256);
    jwk_hdr.kid = Some(key.kid.clone());
    jwk_hdr.jwk = serde_json::from_value(key.jwk_json.clone()).ok();
    let jwk_injected = jsonwebtoken::encode(&jwk_hdr, &claims, &key.encoding_key)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        verifier_exact.verify_access_token(&jwk_injected, now).await,
        Err(AuthenticationError::InvalidToken)
    );

    // `nbf == now + leeway` exact boundary allowed; `nbf == now + leeway + 1` rejected.
    let cfg_nbf = common::default_test_cognito_config(None);
    let leeway = cfg_nbf.leeway_secs;
    let verifier_nbf = CognitoJwtVerifier::new(
        cfg_nbf.clone(),
        Arc::new(MockJwksSource::with_keys(&[&key])),
    );
    let claims_nbf_ok = TestCognitoClaims {
        sub: "sub-nbf-ok".to_owned(),
        iss: cfg_nbf.issuer.clone(),
        client_id: cfg_nbf.client_id.clone(),
        token_use: "access".to_owned(),
        scope: Some("openid profile".to_owned()),
        exp: now + 600,
        iat: Some(now),
        nbf: Some(now + leeway),
        aud: None,
    };
    let jwt_nbf_ok = key.sign_claims(&claims_nbf_ok);
    assert!(verifier_nbf
        .verify_access_token(&jwt_nbf_ok, now)
        .await
        .is_ok());

    let claims_nbf_early = TestCognitoClaims {
        nbf: Some(now + leeway + 1),
        ..claims_nbf_ok
    };
    let jwt_nbf_early = key.sign_claims(&claims_nbf_early);
    assert_eq!(
        verifier_nbf.verify_access_token(&jwt_nbf_early, now).await,
        Err(AuthenticationError::InvalidToken)
    );

    // `parse_and_validate_jwks` exact boundaries (empty, max_bytes exact vs +1, max_keys exact vs +1, kid rules).
    assert!(parse_and_validate_jwks(b"", 1024, 4, &[Algorithm::ES256]).is_err());
    let single_jwks = serde_json::json!({ "keys": [key.jwk_json] }).to_string();
    let single_bytes = single_jwks.as_bytes();
    assert!(
        parse_and_validate_jwks(single_bytes, single_bytes.len(), 1, &[Algorithm::ES256]).is_ok()
    );
    assert!(
        parse_and_validate_jwks(single_bytes, single_bytes.len() - 1, 1, &[Algorithm::ES256])
            .is_err()
    );
    let two_keys = serde_json::json!({
        "keys": [
            EphemeralJwtKey::generate_p256(&"k".repeat(128)).jwk_json,
            EphemeralJwtKey::generate_p256("k2").jwk_json
        ]
    })
    .to_string();
    assert!(parse_and_validate_jwks(
        two_keys.as_bytes(),
        MAX_JWKS_BODY_BYTES,
        1,
        &[Algorithm::ES256]
    )
    .is_err());
    assert!(parse_and_validate_jwks(
        two_keys.as_bytes(),
        MAX_JWKS_BODY_BYTES,
        2,
        &[Algorithm::ES256]
    )
    .is_ok());

    for bad_kid in ["", &"k".repeat(129), " kid", "kid\n"] {
        let bad_jwks = serde_json::json!({
            "keys": [EphemeralJwtKey::generate_p256(bad_kid).jwk_json]
        })
        .to_string();
        assert!(
            parse_and_validate_jwks(
                bad_jwks.as_bytes(),
                MAX_JWKS_BODY_BYTES,
                MAX_JWKS_KEYS,
                &[Algorithm::ES256]
            )
            .is_err(),
            "expected bad_kid={bad_kid:?} to fail"
        );
    }
}

#[test]
fn api_mutation_boundary_assertions() {
    let now = 2_000_000_000u64;
    let org1 = OrganizationScope::parse("org-1").unwrap_or_else(|e| panic!("{e}"));
    let org2 = OrganizationScope::parse("org-2").unwrap_or_else(|e| panic!("{e}"));
    let proj1 = ProjectScope::parse("proj-1").unwrap_or_else(|e| panic!("{e}"));
    let proj2 = ProjectScope::parse("proj-2").unwrap_or_else(|e| panic!("{e}"));
    let tgt1 = TargetId::parse("tgt-1").unwrap_or_else(|e| panic!("{e}"));
    let tgt2 = TargetId::parse("tgt-2").unwrap_or_else(|e| panic!("{e}"));
    let att1 = AttemptScope::parse("att-1").unwrap_or_else(|e| panic!("{e}"));
    let att2 = AttemptScope::parse("att-2").unwrap_or_else(|e| panic!("{e}"));
    let rid = RunnerId::parse("runner-m").unwrap_or_else(|e| panic!("{e}"));

    // 1. CI token exact boundaries: token_id len=64, secret_part len=16 vs 15, total len=512 vs 513
    let repo = InMemoryAuthRepository::default();
    let ci_auth = CiTokenAuthenticator::default();
    let id64 = format!("a-b_{}", "x".repeat(60));
    let exact_ci_16 = format!("vs_ci_{id64}.{}", "s".repeat(16));
    let ci_rec = vs_api::CiTokenAuthRecord {
        token_id: id64.clone(),
        org_id: org1.clone(),
        project_id: proj1.clone(),
        token_digest: vs_api::compute_ci_token_digest(&id64, &exact_ci_16),
        allowed_operations: vec![CiOperationScope::TriggerVerification],
        expires_at: now + 600,
        status: RecordStatus::Active,
    };
    repo.upsert_ci_token(ci_rec);
    assert!(ci_auth.authenticate(&exact_ci_16, &repo, now).is_ok());

    let short_ci_15 = format!("vs_ci_{id64}.{}", "s".repeat(15));
    assert_eq!(
        ci_auth.authenticate(&short_ci_15, &repo, now),
        Err(AuthenticationError::MalformedCredentials)
    );
    let id65 = "x".repeat(65);
    assert_eq!(
        ci_auth.authenticate(&format!("vs_ci_{id65}.{}", "s".repeat(16)), &repo, now),
        Err(AuthenticationError::MalformedCredentials)
    );
    let bad_id = format!("vs_ci_bad!id.{}", "s".repeat(16));
    assert_eq!(
        ci_auth.authenticate(&bad_id, &repo, now),
        Err(AuthenticationError::MalformedCredentials)
    );
    // Exact 512 bytes passes syntax/length check (hits InvalidToken instead of MalformedCredentials); 513 fails MalformedCredentials.
    let pad_512 = 512 - "vs_ci_tok1.".len();
    assert_eq!(
        ci_auth.authenticate(&format!("vs_ci_tok1.{}", "s".repeat(pad_512)), &repo, now),
        Err(AuthenticationError::InvalidToken)
    );
    assert_eq!(
        ci_auth.authenticate(
            &format!("vs_ci_tok1.{}", "s".repeat(pad_512 + 1)),
            &repo,
            now
        ),
        Err(AuthenticationError::MalformedCredentials)
    );

    // 2. Runner token exact boundaries: secret_part len=16 vs 15, total len=512 vs 513
    let r_auth = RunnerAuthenticator;
    let exact_r16 = format!("vs_run_runner-m.{}", "r".repeat(16));
    repo.upsert_runner(vs_api::RunnerAuthRecord {
        runner_id: rid.clone(),
        org_id: org1.clone(),
        assigned_project_id: proj1.clone(),
        assigned_target_id: tgt1.clone(),
        assigned_attempt_id: Some(att1.clone()),
        secret_digest: vs_api::compute_runner_token_digest("runner-m", &exact_r16),
        allowed_operations: vec![RunnerOperationScope::ClaimExecutionJobs],
        status: RecordStatus::Active,
    });
    assert!(r_auth.authenticate(&exact_r16, &repo).is_ok());
    assert_eq!(
        r_auth.authenticate(&format!("vs_run_runner-m.{}", "r".repeat(15)), &repo),
        Err(AuthenticationError::MalformedCredentials)
    );
    let r_pad_512 = 512 - "vs_run_runner-m.".len();
    assert_eq!(
        r_auth.authenticate(&format!("vs_run_runner-m.{}", "r".repeat(r_pad_512)), &repo),
        Err(AuthenticationError::InvalidToken)
    );
    assert_eq!(
        r_auth.authenticate(
            &format!("vs_run_runner-m.{}", "r".repeat(r_pad_512 + 1)),
            &repo
        ),
        Err(AuthenticationError::MalformedCredentials)
    );

    // 3. ApiStartupConfig single-condition edges
    let cfg_non_loopback_internal = ApiStartupConfig {
        app_env: ApiAppEnv::Local,
        public_bind: "127.0.0.1:4100".parse().unwrap_or_else(|e| panic!("{e}")),
        internal_bind: "0.0.0.0:4101".parse().unwrap_or_else(|e| panic!("{e}")),
        local_auth_bypass_enabled: true,
        cognito_issuer: None,
        cognito_client_id: None,
        runner_auth_secret_ref: None,
        persistence_mode: AuthPersistenceMode::InMemoryTestOnly,
    };
    assert_eq!(
        cfg_non_loopback_internal.validate(),
        Err(StartupConfigError::LocalBypassInHostedMode("non_loopback"))
    );
    let cfg_client_placeholder = ApiStartupConfig {
        app_env: ApiAppEnv::Demo,
        public_bind: "127.0.0.1:4100".parse().unwrap_or_else(|e| panic!("{e}")),
        internal_bind: "127.0.0.1:4101".parse().unwrap_or_else(|e| panic!("{e}")),
        local_auth_bypass_enabled: false,
        cognito_issuer: Some("https://cognito-idp.us-east-1.amazonaws.com/us-east-1_ok".to_owned()),
        cognito_client_id: Some("CLIENT_PLACEHOLDER".to_owned()),
        runner_auth_secret_ref: Some(
            "arn:aws:secretsmanager:us-east-1:123456789012:secret:r".to_owned(),
        ),
        persistence_mode: AuthPersistenceMode::PersistentDatabaseBacked,
    };
    assert_eq!(
        cfg_client_placeholder.validate(),
        Err(StartupConfigError::InvalidHostedCognitoConfig)
    );
    let cfg_client_empty = ApiStartupConfig {
        cognito_client_id: Some("   ".to_owned()),
        ..cfg_client_placeholder
    };
    assert_eq!(
        cfg_client_empty.validate(),
        Err(StartupConfigError::InvalidHostedCognitoConfig)
    );

    // 4. Authorizer defense-in-depth & same-org cross-project mismatch edges
    let r_repo = InMemoryAuthRepository::default();
    r_repo.register_project(proj1.clone(), org2.clone());
    r_repo.register_project(proj2.clone(), org1.clone());
    r_repo.upsert_user(UserRecord {
        user_id: "u1".to_owned(),
        issuer: "https://iss".to_owned(),
        subject: "sub1".to_owned(),
        status: RecordStatus::Active,
    });
    r_repo.upsert_org_membership(OrgMembershipRecord {
        org_id: org1.clone(),
        user_id: "u1".to_owned(),
        status: RecordStatus::Active,
    });
    // pm has proj1 under org1, while repo.projects maps proj1 -> org2!
    r_repo.upsert_project_membership(ProjectMembershipRecord {
        org_id: org1.clone(),
        project_id: proj1.clone(),
        user_id: "u1".to_owned(),
        role: Role::Admin,
        status: RecordStatus::Active,
    });
    let mut human_scopes = BTreeSet::new();
    human_scopes.insert("openid".to_owned());
    let human = vs_api::HumanPrincipal::new(
        "https://iss".to_owned(),
        "sub1".to_owned(),
        "cid".to_owned(),
        human_scopes,
        now + 600,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let h_prin = AuthenticatedPrincipal::Human(human);
    let authz = Authorizer::new(&r_repo);
    let ctx1 = ApprovalContext {
        org_id: org1.clone(),
        project_id: proj1.clone(),
        resource_id: None,
        target_id: None,
        attempt_id: None,
        now_epoch_secs: now,
    };
    // `perm != CreateProject` must catch project org mismatch with `ResourceNotFoundOrForbidden`.
    assert_eq!(
        authz.authorize(&h_prin, Permission::DraftRule, &ctx1),
        Err(AuthorizationError::ResourceNotFoundOrForbidden)
    );
    // Fix proj1 -> org1, test CreateProject with Revoked project membership (`553:25`).
    r_repo.register_project(proj1.clone(), org1.clone());
    r_repo.set_project_membership_role_and_status(&proj1, "u1", Role::Admin, RecordStatus::Revoked);
    assert_eq!(
        authz.authorize(&h_prin, Permission::CreateProject, &ctx1),
        Err(AuthorizationError::Forbidden)
    );
    r_repo.set_project_membership_role_and_status(&proj1, "u1", Role::Admin, RecordStatus::Active);

    // Same-project wrong-org resource (`506:47`) & same-org wrong-project target (`518:17`).
    r_repo.upsert_resource(ResourceOwnershipRecord {
        resource_id: "res-bad-org".to_owned(),
        org_id: org2.clone(),
        project_id: proj1.clone(),
    });
    assert_eq!(
        authz.authorize(
            &h_prin,
            Permission::ReadAuthorizedResults,
            &ApprovalContext {
                resource_id: Some("res-bad-org".to_owned()),
                ..ctx1.clone()
            },
        ),
        Err(AuthorizationError::ResourceNotFoundOrForbidden)
    );
    r_repo.upsert_target(TargetApprovalRecord {
        org_id: org1.clone(),
        project_id: proj2.clone(),
        target_id: tgt2.clone(),
        expires_at: now + 600,
        status: RecordStatus::Active,
    });
    assert_eq!(
        authz.authorize(
            &h_prin,
            Permission::TriggerVerification,
            &ApprovalContext {
                target_id: Some(tgt2.clone()),
                ..ctx1.clone()
            },
        ),
        Err(AuthorizationError::Forbidden)
    );

    // CI repo/principal divergence checks (`577:58`, `581:48`, `584:47`, `593:21`)
    let mut ci_ops = BTreeSet::new();
    ci_ops.insert(CiOperationScope::TriggerVerification);
    let ci_p1 = AuthenticatedPrincipal::Ci(
        CiPrincipal::new(
            "ci-div".to_owned(),
            org1.clone(),
            proj1.clone(),
            ci_ops.clone(),
            now + 600,
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    // Active repo record expired (`577:58`)
    r_repo.upsert_ci_token(vs_api::CiTokenAuthRecord {
        token_id: "ci-div".to_owned(),
        org_id: org1.clone(),
        project_id: proj1.clone(),
        token_digest: [1u8; 32],
        allowed_operations: vec![CiOperationScope::TriggerVerification],
        expires_at: now,
        status: RecordStatus::Active,
    });
    assert_eq!(
        authz.authorize(&ci_p1, Permission::TriggerVerification, &ctx1),
        Err(AuthorizationError::Forbidden)
    );
    // Active unexpired repo record in same org, wrong project (`581:48`)
    r_repo.upsert_ci_token(vs_api::CiTokenAuthRecord {
        token_id: "ci-div".to_owned(),
        org_id: org1.clone(),
        project_id: proj2.clone(),
        token_digest: [1u8; 32],
        allowed_operations: vec![CiOperationScope::TriggerVerification],
        expires_at: now + 600,
        status: RecordStatus::Active,
    });
    assert_eq!(
        authz.authorize(&ci_p1, Permission::TriggerVerification, &ctx1),
        Err(AuthorizationError::ResourceNotFoundOrForbidden)
    );
    // Match repo record to org1/proj1, use principal from org1/proj2 (`584:47`)
    r_repo.upsert_ci_token(vs_api::CiTokenAuthRecord {
        token_id: "ci-div".to_owned(),
        org_id: org1.clone(),
        project_id: proj1.clone(),
        token_digest: [1u8; 32],
        allowed_operations: vec![CiOperationScope::ReadAuthorizedResults],
        expires_at: now + 600,
        status: RecordStatus::Active,
    });
    let ci_p2 = AuthenticatedPrincipal::Ci(
        CiPrincipal::new(
            "ci-div".to_owned(),
            org1.clone(),
            proj2.clone(),
            ci_ops,
            now + 600,
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    assert_eq!(
        authz.authorize(&ci_p2, Permission::TriggerVerification, &ctx1),
        Err(AuthorizationError::ResourceNotFoundOrForbidden)
    );
    // Principal allows TriggerVerification, repo record narrowed to ReadAuthorizedResults (`593:21`)
    assert_eq!(
        authz.authorize(&ci_p1, Permission::TriggerVerification, &ctx1),
        Err(AuthorizationError::Forbidden)
    );

    // Runner repo/principal divergence checks (`607:45`, `610:51`, `616:25`, `623:25`, `637:21`)
    let mut r_ops = BTreeSet::new();
    r_ops.insert(RunnerOperationScope::ClaimExecutionJobs);
    let r_p1 = AuthenticatedPrincipal::Runner(
        RunnerPrincipal::new(
            rid.clone(),
            org1.clone(),
            proj1.clone(),
            tgt1.clone(),
            Some(att1.clone()),
            r_ops.clone(),
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    r_repo.upsert_target(TargetApprovalRecord {
        org_id: org1.clone(),
        project_id: proj1.clone(),
        target_id: tgt1.clone(),
        expires_at: now + 600,
        status: RecordStatus::Active,
    });
    // Repo runner assigned to org1/proj2 (`607:45`)
    r_repo.upsert_runner(vs_api::RunnerAuthRecord {
        runner_id: rid.clone(),
        org_id: org1.clone(),
        assigned_project_id: proj2.clone(),
        assigned_target_id: tgt1.clone(),
        assigned_attempt_id: Some(att1.clone()),
        secret_digest: [2u8; 32],
        allowed_operations: vec![RunnerOperationScope::ClaimExecutionJobs],
        status: RecordStatus::Active,
    });
    let r_ctx = ApprovalContext {
        target_id: Some(tgt1.clone()),
        attempt_id: Some(att1.clone()),
        ..ctx1.clone()
    };
    assert_eq!(
        authz.authorize(&r_p1, Permission::ClaimExecutionJobs, &r_ctx),
        Err(AuthorizationError::ResourceNotFoundOrForbidden)
    );
    // Repo runner matched to org1/proj1, principal in org1/proj2 (`610:51`)
    r_repo.upsert_runner(vs_api::RunnerAuthRecord {
        runner_id: rid.clone(),
        org_id: org1.clone(),
        assigned_project_id: proj1.clone(),
        assigned_target_id: tgt1.clone(),
        assigned_attempt_id: Some(att1.clone()),
        secret_digest: [2u8; 32],
        allowed_operations: vec![RunnerOperationScope::HeartbeatExecution],
        status: RecordStatus::Active,
    });
    let r_p_wrong_proj = AuthenticatedPrincipal::Runner(
        RunnerPrincipal::new(
            rid.clone(),
            org1.clone(),
            proj2,
            tgt1.clone(),
            Some(att1.clone()),
            r_ops.clone(),
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    assert_eq!(
        authz.authorize(&r_p_wrong_proj, Permission::ClaimExecutionJobs, &r_ctx),
        Err(AuthorizationError::ResourceNotFoundOrForbidden)
    );
    // Principal assigned_target_id=tgt2 while repo=tgt1 (`616:25`)
    let r_p_wrong_tgt = AuthenticatedPrincipal::Runner(
        RunnerPrincipal::new(
            rid.clone(),
            org1.clone(),
            proj1.clone(),
            tgt2,
            Some(att1.clone()),
            r_ops.clone(),
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    assert_eq!(
        authz.authorize(&r_p_wrong_tgt, Permission::ClaimExecutionJobs, &r_ctx),
        Err(AuthorizationError::Forbidden)
    );
    // Principal assigned_attempt_id=att2 while repo=att1 (`623:25`)
    let r_p_wrong_att = AuthenticatedPrincipal::Runner(
        RunnerPrincipal::new(rid, org1, proj1, tgt1, Some(att2), r_ops)
            .unwrap_or_else(|e| panic!("{e}")),
    );
    assert_eq!(
        authz.authorize(&r_p_wrong_att, Permission::ClaimExecutionJobs, &r_ctx),
        Err(AuthorizationError::Forbidden)
    );
    // Repo runner narrowed to HeartbeatExecution while r_p1 holds ClaimExecutionJobs (`637:21`)
    assert_eq!(
        authz.authorize(&r_p1, Permission::ClaimExecutionJobs, &r_ctx),
        Err(AuthorizationError::Forbidden)
    );
}

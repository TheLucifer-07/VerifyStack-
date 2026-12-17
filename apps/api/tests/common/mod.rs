#![allow(dead_code)]

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::Serialize;
use vs_api::{
    ApiAppState, AuthenticationError, CiTokenAuthenticator, CognitoAuthConfig, CognitoJwtVerifier,
    InMemoryAuthRepository, JwksBoxFuture, JwksSource, RunnerAuthenticator,
};

#[derive(Clone)]
pub struct EphemeralJwtKey {
    pub kid: String,
    pub encoding_key: EncodingKey,
    pub jwk_json: serde_json::Value,
    pub raw_pub_bytes: Vec<u8>,
}

impl EphemeralJwtKey {
    pub fn generate_p256(kid: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap_or_else(|e| panic!("failed to generate P-256 key: {e:?}"));
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .unwrap_or_else(|e| panic!("failed to parse P-256 pkcs8: {e:?}"));
        let pub_bytes = pair.public_key().as_ref().to_vec();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
        let jwk_json = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": kid,
            "x": x,
            "y": y
        });
        Self {
            kid: kid.to_owned(),
            encoding_key: EncodingKey::from_ec_der(pkcs8.as_ref()),
            jwk_json,
            raw_pub_bytes: pub_bytes,
        }
    }

    pub fn sign_claims<T: Serialize>(&self, claims: &T) -> String {
        let mut hdr = Header::new(Algorithm::ES256);
        hdr.kid = Some(self.kid.clone());
        encode(&hdr, claims, &self.encoding_key)
            .unwrap_or_else(|e| panic!("failed to sign test JWT: {e}"))
    }
}

#[derive(Debug, Default)]
pub struct MockJwksSource {
    responses: Mutex<VecDeque<Result<Vec<u8>, AuthenticationError>>>,
    sticky: Mutex<Option<Vec<u8>>>,
    calls: AtomicUsize,
}

impl MockJwksSource {
    pub fn with_keys(keys: &[&EphemeralJwtKey]) -> Self {
        let body = serde_json::json!({
            "keys": keys.iter().map(|k| k.jwk_json.clone()).collect::<Vec<_>>()
        });
        let src = Self::default();
        src.set_sticky_raw(body.to_string().into_bytes());
        src
    }

    pub fn set_sticky_keys(&self, keys: &[&EphemeralJwtKey]) {
        let body = serde_json::json!({
            "keys": keys.iter().map(|k| k.jwk_json.clone()).collect::<Vec<_>>()
        });
        self.set_sticky_raw(body.to_string().into_bytes());
    }

    pub fn set_sticky_raw(&self, raw: Vec<u8>) {
        *self
            .sticky
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(raw);
    }

    pub fn push_ok(&self, raw: Vec<u8>) {
        self.responses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back(Ok(raw));
    }

    pub fn push_err(&self, err: AuthenticationError) {
        self.responses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back(Err(err));
    }

    pub fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl JwksSource for MockJwksSource {
    fn fetch_jwks<'a>(
        &'a self,
        _jwks_uri: &'a str,
    ) -> JwksBoxFuture<'a, Result<Vec<u8>, AuthenticationError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let queued = self
                .responses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pop_front();
            if let Some(res) = queued {
                return res;
            }
            self.sticky
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
                .ok_or(AuthenticationError::AuthProviderUnavailable)
        })
    }
}

#[derive(Debug, Serialize)]
pub struct TestCognitoClaims {
    pub iss: String,
    pub sub: String,
    pub exp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<u64>,
    pub token_use: String,
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
}

pub fn default_test_cognito_config(expected_audience: Option<&str>) -> CognitoAuthConfig {
    let mut scopes = BTreeSet::new();
    scopes.insert("openid".to_owned());
    scopes.insert("profile".to_owned());
    let mut cfg = CognitoAuthConfig::new_https(
        "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_VerifyStack",
        "client-app-001",
        scopes,
        expected_audience.map(ToOwned::to_owned),
    )
    .unwrap_or_else(|e| panic!("valid config failed: {e}"));
    cfg.allowed_algs = vec![Algorithm::ES256];
    cfg.jwks_ttl = Duration::from_secs(60);
    cfg.unknown_kid_refresh_cooldown = Duration::from_secs(5);
    cfg
}

pub fn build_test_api_state(
    jwks_source: Arc<dyn JwksSource>,
    repo: Arc<InMemoryAuthRepository>,
    now_epoch_secs: u64,
) -> ApiAppState {
    let cfg = default_test_cognito_config(None);
    let cognito = Arc::new(CognitoJwtVerifier::new(cfg, jwks_source));
    ApiAppState {
        cognito,
        ci_auth: Arc::new(CiTokenAuthenticator::default()),
        runner_auth: Arc::new(RunnerAuthenticator),
        repo,
        now_epoch_fn: Arc::new(move || now_epoch_secs),
        readiness_ready: true,
    }
}

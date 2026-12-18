use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use tokio::sync::Mutex;
use url::Url;
use vs_core::parse_strict_json_value;

use crate::error::AuthenticationError;
use crate::principal::HumanPrincipal;

/// Boxed future type for `JwksSource` cleanly avoiding extra dependencies.
pub type JwksBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const MAX_BEARER_TOKEN_BYTES: usize = 8_192;
pub const MAX_JWKS_BODY_BYTES: usize = 65_536;
pub const MAX_JWKS_KEYS: usize = 32;
pub const MAX_UNKNOWN_KID_TRACKED: usize = 128;

/// Reviewed configuration for Amazon Cognito access-token verification (`W04.2`).
#[derive(Debug, Clone)]
pub struct CognitoAuthConfig {
    /// Exact configured Cognito issuer HTTPS URL (e.g., `https://cognito-idp.us-east-1.amazonaws.com/us-east-1_abc`).
    pub issuer: String,
    /// Exact JWKS endpoint derived strictly from `issuer` (never from JWT headers).
    pub jwks_uri: String,
    /// Expected Cognito app client ID (`client_id` claim in access tokens).
    pub client_id: String,
    /// Optional API resource audience (enforced ONLY when explicitly configured).
    pub expected_audience: Option<String>,
    /// Required OAuth scopes (space-delimited `scope` claim).
    pub required_scopes: BTreeSet<String>,
    /// Explicitly allowed JWT asymmetric signing algorithms (default `[RS256]`).
    pub allowed_algs: Vec<Algorithm>,
    /// Maximum accepted bearer JWT size (`<= 8192`).
    pub max_token_bytes: usize,
    /// Clock leeway seconds for `exp`/`nbf`/`iat`.
    pub leeway_secs: u64,
    /// Bounded JWKS cache TTL.
    pub jwks_ttl: Duration,
    /// Minimum cooldown between JWKS refreshes triggered by unknown `kid`s.
    pub unknown_kid_refresh_cooldown: Duration,
    /// Maximum accepted JWKS JSON response size.
    pub max_jwks_bytes: usize,
    /// Maximum keys accepted in one JWKS document.
    pub max_jwks_keys: usize,
}

impl CognitoAuthConfig {
    /// Builds and validates Cognito config from trusted configuration, deriving `jwks_uri`
    /// deterministically as `<issuer>/.well-known/jwks.json`.
    pub fn new_https(
        issuer: &str,
        client_id: &str,
        required_scopes: BTreeSet<String>,
        expected_audience: Option<String>,
    ) -> Result<Self, AuthenticationError> {
        let trimmed_issuer = issuer.trim_end_matches('/');
        if trimmed_issuer.is_empty()
            || trimmed_issuer != issuer.trim()
            || trimmed_issuer.chars().any(char::is_control)
        {
            return Err(AuthenticationError::InvalidToken);
        }
        let parsed = Url::parse(trimmed_issuer).map_err(|_| AuthenticationError::InvalidToken)?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(AuthenticationError::InvalidToken);
        }
        if client_id.is_empty()
            || client_id.trim() != client_id
            || client_id.chars().any(char::is_control)
        {
            return Err(AuthenticationError::InvalidToken);
        }
        if let Some(ref aud) = expected_audience {
            if aud.is_empty() || aud.trim() != aud || aud.chars().any(char::is_control) {
                return Err(AuthenticationError::InvalidToken);
            }
        }
        let jwks_uri = format!("{trimmed_issuer}/.well-known/jwks.json");
        Ok(Self {
            issuer: trimmed_issuer.to_owned(),
            jwks_uri,
            client_id: client_id.to_owned(),
            expected_audience,
            required_scopes,
            allowed_algs: vec![Algorithm::RS256],
            max_token_bytes: MAX_BEARER_TOKEN_BYTES,
            leeway_secs: 30,
            jwks_ttl: Duration::from_secs(300),
            unknown_kid_refresh_cooldown: Duration::from_secs(10),
            max_jwks_bytes: MAX_JWKS_BODY_BYTES,
            max_jwks_keys: MAX_JWKS_KEYS,
        })
    }
}

/// Abstract JWKS transport source separating network I/O from JWT verification.
pub trait JwksSource: Send + Sync + std::fmt::Debug {
    fn fetch_jwks<'a>(
        &'a self,
        jwks_uri: &'a str,
    ) -> JwksBoxFuture<'a, Result<Vec<u8>, AuthenticationError>>;
}

/// Hardened production HTTPS-only JWKS fetcher using dedicated `reqwest` `rustls` client.
///
/// Rejects plaintext HTTP, redirects, inherited system proxies, cookies, and oversized payloads.
#[derive(Debug, Clone)]
pub struct HttpsJwksSource {
    client: reqwest::Client,
    expected_jwks_uri: String,
    max_bytes: usize,
}

impl HttpsJwksSource {
    pub fn new(expected_jwks_uri: &str, max_bytes: usize) -> Result<Self, AuthenticationError> {
        let parsed =
            Url::parse(expected_jwks_uri).map_err(|_| AuthenticationError::InvalidToken)?;
        if parsed.scheme() != "https"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(AuthenticationError::InvalidToken);
        }
        let client = reqwest::Client::builder()
            .https_only(true)
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .tls_sni(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        Ok(Self {
            client,
            expected_jwks_uri: expected_jwks_uri.to_owned(),
            max_bytes: max_bytes.min(MAX_JWKS_BODY_BYTES),
        })
    }
}

impl JwksSource for HttpsJwksSource {
    fn fetch_jwks<'a>(
        &'a self,
        jwks_uri: &'a str,
    ) -> JwksBoxFuture<'a, Result<Vec<u8>, AuthenticationError>> {
        Box::pin(async move {
            if jwks_uri != self.expected_jwks_uri {
                return Err(AuthenticationError::AuthProviderUnavailable);
            }
            let mut resp = self
                .client
                .get(&self.expected_jwks_uri)
                .header(reqwest::header::ACCEPT, "application/json")
                .header(reqwest::header::ACCEPT_ENCODING, "identity")
                .send()
                .await
                .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
            if !resp.status().is_success() {
                return Err(AuthenticationError::AuthProviderUnavailable);
            }
            if let Some(len) = resp.content_length() {
                if len as usize > self.max_bytes {
                    return Err(AuthenticationError::AuthProviderUnavailable);
                }
            }
            let mut buf = Vec::with_capacity(
                resp.content_length()
                    .map(|l| (l as usize).min(self.max_bytes))
                    .unwrap_or(4096),
            );
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|_| AuthenticationError::AuthProviderUnavailable)?
            {
                if buf.len().saturating_add(chunk.len()) > self.max_bytes {
                    return Err(AuthenticationError::AuthProviderUnavailable);
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(buf)
        })
    }
}

#[derive(Debug, Clone)]
pub struct CachedKey {
    pub decoding_key: DecodingKey,
    pub alg: Option<Algorithm>,
}

#[derive(Debug)]
struct JwksCacheState {
    keys: BTreeMap<String, CachedKey>,
    fetched_at: Option<Instant>,
    last_unknown_refresh_at: Option<Instant>,
    recent_unknown_kids: VecDeque<(String, Instant)>,
}

impl JwksCacheState {
    fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
            fetched_at: None,
            last_unknown_refresh_at: None,
            recent_unknown_kids: VecDeque::new(),
        }
    }

    fn is_fresh(&self, now: Instant, ttl: Duration) -> bool {
        self.fetched_at
            .is_some_and(|t| now.saturating_duration_since(t) < ttl)
    }

    fn record_unknown_kid(&mut self, kid: &str, now: Instant, cooldown: Duration) {
        while let Some((_, ts)) = self.recent_unknown_kids.front() {
            if now.saturating_duration_since(*ts) >= cooldown {
                self.recent_unknown_kids.pop_front();
            } else {
                break;
            }
        }
        if !self.recent_unknown_kids.iter().any(|(k, _)| k == kid) {
            if self.recent_unknown_kids.len() >= MAX_UNKNOWN_KID_TRACKED {
                self.recent_unknown_kids.pop_front();
            }
            self.recent_unknown_kids.push_back((kid.to_owned(), now));
        }
    }
}

/// Verified Cognito access-token claims (never constructed before signature validation).
#[derive(Debug, Deserialize)]
struct CognitoAccessClaims {
    iss: String,
    sub: String,
    exp: u64,
    #[serde(default)]
    nbf: Option<u64>,
    #[serde(default)]
    iat: Option<u64>,
    token_use: String,
    client_id: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    aud: Option<serde_json::Value>,
}

/// Stateful Cognito JWT & JWKS verifier enforcing singleflight bounded key caching and
/// full signature + claim checks before returning `HumanPrincipal`.
#[derive(Debug)]
pub struct CognitoJwtVerifier {
    config: CognitoAuthConfig,
    jwks_source: Arc<dyn JwksSource>,
    cache: Mutex<JwksCacheState>,
}

impl CognitoJwtVerifier {
    pub fn new(config: CognitoAuthConfig, jwks_source: Arc<dyn JwksSource>) -> Self {
        Self {
            config,
            jwks_source,
            cache: Mutex::new(JwksCacheState::new()),
        }
    }

    pub fn config(&self) -> &CognitoAuthConfig {
        &self.config
    }

    /// Parses strict `Authorization: Bearer <token>` header slices cleanly, rejecting duplicates,
    /// non-Bearer schemes, trailing segments, control chars, and oversized credentials.
    pub fn extract_bearer_token<'a>(headers: &[&'a [u8]]) -> Result<&'a str, AuthenticationError> {
        if headers.len() != 1 {
            return Err(AuthenticationError::MissingOrAmbiguousHeader);
        }
        let raw_str = std::str::from_utf8(headers[0])
            .map_err(|_| AuthenticationError::MalformedCredentials)?;
        if raw_str.chars().any(char::is_control) {
            return Err(AuthenticationError::MalformedCredentials);
        }
        let Some(rest) = raw_str.strip_prefix("Bearer ") else {
            return Err(AuthenticationError::MalformedCredentials);
        };
        let token = rest.trim();
        if token.is_empty() || token != rest || token.contains(char::is_whitespace) {
            return Err(AuthenticationError::MalformedCredentials);
        }
        if token.len() > MAX_BEARER_TOKEN_BYTES {
            return Err(AuthenticationError::TokenTooLarge);
        }
        Ok(token)
    }

    /// Verifies an incoming Cognito access token against trusted configured issuer/JWKS.
    pub async fn verify_access_token(
        &self,
        token: &str,
        now_epoch_secs: u64,
    ) -> Result<HumanPrincipal, AuthenticationError> {
        if token.len() > self.config.max_token_bytes
            || token.trim() != token
            || token.chars().any(char::is_control)
            || token.split('.').count() != 3
        {
            return Err(AuthenticationError::InvalidToken);
        }

        // Inspect ONLY unverified JOSE header strictly to enforce allowed algorithm, forbid header key
        // injection (jku/x5u/jwk), and extract bounded `kid`. Payload is NEVER parsed here.
        let header = decode_header(token).map_err(|_| AuthenticationError::InvalidToken)?;
        if header.jku.is_some() || header.x5u.is_some() || header.jwk.is_some() {
            return Err(AuthenticationError::InvalidToken);
        }
        if !self.config.allowed_algs.contains(&header.alg) {
            return Err(AuthenticationError::InvalidToken);
        }
        let kid = header
            .kid
            .as_deref()
            .ok_or(AuthenticationError::InvalidToken)?;
        if kid.is_empty()
            || kid.len() > 128
            || kid.trim() != kid
            || kid.chars().any(char::is_control)
        {
            return Err(AuthenticationError::InvalidToken);
        }

        let cached_key = self.resolve_signing_key(kid).await?;
        if let Some(key_alg) = cached_key.alg {
            if key_alg != header.alg {
                return Err(AuthenticationError::InvalidToken);
            }
        }

        let mut validation = Validation::new(header.alg);
        validation.leeway = self.config.leeway_secs;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_required_spec_claims(&["exp", "iss", "sub"]);
        if let Some(ref aud) = self.config.expected_audience {
            validation.validate_aud = true;
            validation.set_audience(&[aud]);
        } else {
            validation.validate_aud = false;
        }

        // `jsonwebtoken::decode` verifies cryptographic signature BEFORE deserializing `CognitoAccessClaims`.
        let token_data =
            decode::<CognitoAccessClaims>(token, &cached_key.decoding_key, &validation)
                .map_err(|_| AuthenticationError::InvalidToken)?;
        let claims = token_data.claims;

        // Enforce Cognito access-token contract (`token_use = "access"`, exact `client_id`, valid `exp`/`nbf`/`iat`, scopes).
        if claims.token_use != "access" {
            return Err(AuthenticationError::WrongTokenPurpose);
        }
        if claims.client_id != self.config.client_id {
            return Err(AuthenticationError::InvalidToken);
        }
        if claims.iss != self.config.issuer {
            return Err(AuthenticationError::InvalidToken);
        }
        if claims.exp.saturating_add(self.config.leeway_secs) <= now_epoch_secs {
            return Err(AuthenticationError::InvalidToken);
        }
        if let Some(nbf) = claims.nbf {
            if now_epoch_secs.saturating_add(self.config.leeway_secs) < nbf {
                return Err(AuthenticationError::InvalidToken);
            }
        }
        if let Some(iat) = claims.iat {
            if now_epoch_secs.saturating_add(self.config.leeway_secs) < iat {
                return Err(AuthenticationError::InvalidToken);
            }
        }

        let present_scopes: BTreeSet<String> = claims
            .scope
            .unwrap_or_default()
            .split_whitespace()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        for req in &self.config.required_scopes {
            if !present_scopes.contains(req) {
                return Err(AuthenticationError::InsufficientScopes);
            }
        }

        HumanPrincipal::new(
            claims.iss,
            claims.sub,
            claims.client_id,
            present_scopes,
            claims.exp,
        )
    }

    async fn resolve_signing_key(&self, kid: &str) -> Result<CachedKey, AuthenticationError> {
        let now = Instant::now();
        let mut guard = self.cache.lock().await;

        if guard.is_fresh(now, self.config.jwks_ttl) {
            if let Some(k) = guard.keys.get(kid) {
                return Ok(k.clone());
            }
            // Key rotation case: unknown kid while cache is still within TTL -> rate-limited refresh.
            let within_cooldown = guard.last_unknown_refresh_at.is_some_and(|last| {
                now.saturating_duration_since(last) < self.config.unknown_kid_refresh_cooldown
            });
            if within_cooldown {
                guard.record_unknown_kid(kid, now, self.config.unknown_kid_refresh_cooldown);
                return Err(AuthenticationError::InvalidToken);
            }
            guard.last_unknown_refresh_at = Some(now);
            guard.record_unknown_kid(kid, now, self.config.unknown_kid_refresh_cooldown);
        }

        let raw_jwks = self.jwks_source.fetch_jwks(&self.config.jwks_uri).await?;
        let parsed_keys = parse_and_validate_jwks(
            &raw_jwks,
            self.config.max_jwks_bytes,
            self.config.max_jwks_keys,
            &self.config.allowed_algs,
        )?;
        guard.keys = parsed_keys;
        guard.fetched_at = Some(Instant::now());

        guard
            .keys
            .get(kid)
            .cloned()
            .ok_or(AuthenticationError::InvalidToken)
    }
}

/// Validates JWKS payload bytes, rejects duplicate keys, bounds key count, validates algorithms,
/// and rejects duplicate `kid` identifiers.
pub fn parse_and_validate_jwks(
    bytes: &[u8],
    max_bytes: usize,
    max_keys: usize,
    allowed_algs: &[Algorithm],
) -> Result<BTreeMap<String, CachedKey>, AuthenticationError> {
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(AuthenticationError::AuthProviderUnavailable);
    }
    parse_strict_json_value(bytes, max_bytes)
        .map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
    let jwks: JwkSet =
        serde_json::from_slice(bytes).map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
    if jwks.keys.is_empty() || jwks.keys.len() > max_keys {
        return Err(AuthenticationError::AuthProviderUnavailable);
    }

    let mut out = BTreeMap::new();
    for jwk in &jwks.keys {
        let Some(ref kid) = jwk.common.key_id else {
            return Err(AuthenticationError::AuthProviderUnavailable);
        };
        if kid.is_empty()
            || kid.len() > 128
            || kid.trim() != kid
            || kid.chars().any(char::is_control)
        {
            return Err(AuthenticationError::AuthProviderUnavailable);
        }
        // Reject ambiguous duplicate key identifiers inside the JWKS document.
        if out.contains_key(kid) {
            return Err(AuthenticationError::AuthProviderUnavailable);
        }
        let jwk_alg = match jwk.common.key_algorithm {
            Some(ka) => {
                let mapped = map_key_alg(ka).ok_or(AuthenticationError::AuthProviderUnavailable)?;
                if !allowed_algs.contains(&mapped) {
                    continue;
                }
                Some(mapped)
            }
            None => None,
        };
        if let Some(ref key_use) = jwk.common.public_key_use {
            if matches!(key_use, jsonwebtoken::jwk::PublicKeyUse::Encryption) {
                continue;
            }
        }
        let decoding_key =
            DecodingKey::from_jwk(jwk).map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
        out.insert(
            kid.clone(),
            CachedKey {
                decoding_key,
                alg: jwk_alg,
            },
        );
    }
    if out.is_empty() {
        return Err(AuthenticationError::AuthProviderUnavailable);
    }
    Ok(out)
}

fn map_key_alg(ka: jsonwebtoken::jwk::KeyAlgorithm) -> Option<Algorithm> {
    use jsonwebtoken::jwk::KeyAlgorithm as K;
    match ka {
        K::RS256 => Some(Algorithm::RS256),
        K::RS384 => Some(Algorithm::RS384),
        K::RS512 => Some(Algorithm::RS512),
        K::ES256 => Some(Algorithm::ES256),
        K::ES384 => Some(Algorithm::ES384),
        K::PS256 => Some(Algorithm::PS256),
        K::PS384 => Some(Algorithm::PS384),
        K::PS512 => Some(Algorithm::PS512),
        _ => None,
    }
}

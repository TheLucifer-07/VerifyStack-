use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::AuthenticationError;
use crate::principal::{CiOperationScope, CiPrincipal, OrganizationScope, ProjectScope};
use crate::rbac::{AuthorizationRepository, CiTokenAuthRecord, RecordStatus};

pub const CI_TOKEN_PREFIX: &str = "vs_ci_";
const CI_DIGEST_DOMAIN: &[u8] = b"verifystack:ci-token:v1:";
const MAX_CI_TOKEN_BYTES: usize = 512;
const MAX_TRACKED_RATE_ENTRIES: usize = 256;

/// Opaque plaintext CI credential returned ONCE upon issuance (`ZeroizeOnDrop`, redacted `Debug`).
///
/// Server-side storage retains ONLY `token_id` and `token_digest` (`SHA-256`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IssuedCiToken {
    raw_token: String,
    #[zeroize(skip)]
    token_id: String,
    #[zeroize(skip)]
    token_digest: [u8; 32],
}

impl std::fmt::Debug for IssuedCiToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedCiToken")
            .field("token_id", &self.token_id)
            .field("raw_token", &"[REDACTED]")
            .finish()
    }
}

impl IssuedCiToken {
    pub fn expose_once(&self) -> &str {
        &self.raw_token
    }

    pub fn token_id(&self) -> &str {
        &self.token_id
    }

    pub fn token_digest(&self) -> [u8; 32] {
        self.token_digest
    }
}

/// Generates a high-entropy CI credential (`>= 256` bits secret entropy) using OS CSPRNG (`getrandom`).
pub fn generate_ci_token(
    org_id: OrganizationScope,
    project_id: ProjectScope,
    allowed_operations: Vec<CiOperationScope>,
    expires_at: u64,
) -> Result<(IssuedCiToken, CiTokenAuthRecord), AuthenticationError> {
    if allowed_operations.is_empty() {
        return Err(AuthenticationError::InsufficientScopes);
    }
    let mut id_bytes = [0u8; 12];
    let mut secret_bytes = [0u8; 32];
    getrandom::fill(&mut id_bytes).map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
    getrandom::fill(&mut secret_bytes).map_err(|_| AuthenticationError::AuthProviderUnavailable)?;

    let token_id = hex::encode(id_bytes);
    let mut secret_b64 = URL_SAFE_NO_PAD.encode(secret_bytes);
    secret_bytes.zeroize();

    let raw_token = format!("{CI_TOKEN_PREFIX}{token_id}.{secret_b64}");
    secret_b64.zeroize();

    let token_digest = compute_ci_token_digest(&token_id, &raw_token);
    let record = CiTokenAuthRecord {
        token_id: token_id.clone(),
        org_id,
        project_id,
        token_digest,
        allowed_operations,
        expires_at,
        status: RecordStatus::Active,
    };
    let issued = IssuedCiToken {
        raw_token,
        token_id,
        token_digest,
    };
    Ok((issued, record))
}

/// Computes domain-separated SHA-256 digest binding both `token_id` and raw credential.
pub fn compute_ci_token_digest(token_id: &str, raw_token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CI_DIGEST_DOMAIN);
    hasher.update(token_id.as_bytes());
    hasher.update(b":");
    hasher.update(raw_token.as_bytes());
    hasher.finalize().into()
}

/// Rotates an existing CI credential: revokes old token ID and issues a fresh distinct credential.
pub fn rotate_ci_token(
    repo: &crate::rbac::InMemoryAuthRepository,
    old_token_id: &str,
    org_id: OrganizationScope,
    project_id: ProjectScope,
    allowed_operations: Vec<CiOperationScope>,
    expires_at: u64,
) -> Result<IssuedCiToken, AuthenticationError> {
    let (issued, new_record) =
        generate_ci_token(org_id, project_id, allowed_operations, expires_at)?;
    repo.revoke_ci_token(old_token_id);
    repo.upsert_ci_token(new_record);
    Ok(issued)
}

#[derive(Debug, Clone)]
struct AttemptWindow {
    failures: u32,
    window_start: Instant,
}

/// Stateful CI token authenticator with constant-time digest verification and bounded
/// per-token-id failure rate limiting.
#[derive(Debug)]
pub struct CiTokenAuthenticator {
    max_failures_per_window: u32,
    window_duration: Duration,
    failures: Mutex<BTreeMap<String, AttemptWindow>>,
}

impl Default for CiTokenAuthenticator {
    fn default() -> Self {
        Self::new(5, Duration::from_secs(60))
    }
}

impl CiTokenAuthenticator {
    pub fn new(max_failures_per_window: u32, window_duration: Duration) -> Self {
        Self {
            max_failures_per_window: max_failures_per_window.max(1),
            window_duration,
            failures: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn extract_and_check_rate_limit(
        &self,
        raw_token: &str,
    ) -> Result<String, AuthenticationError> {
        if raw_token.len() > MAX_CI_TOKEN_BYTES
            || raw_token.trim() != raw_token
            || raw_token.chars().any(char::is_control)
        {
            return Err(AuthenticationError::MalformedCredentials);
        }
        let Some(rest) = raw_token.strip_prefix(CI_TOKEN_PREFIX) else {
            return Err(AuthenticationError::WrongTokenPurpose);
        };
        let Some((token_id, secret_part)) = rest.split_once('.') else {
            return Err(AuthenticationError::MalformedCredentials);
        };
        if token_id.is_empty()
            || token_id.len() > 64
            || !token_id.bytes().all(|b| {
                b.is_ascii_hexdigit() || b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
            })
            || secret_part.len() < 16
        {
            return Err(AuthenticationError::MalformedCredentials);
        }
        self.check_rate_limit(token_id)?;
        Ok(token_id.to_owned())
    }

    pub(crate) fn note_failure(&self, token_id: &str) {
        self.record_failure(token_id);
    }

    pub fn authenticate(
        &self,
        raw_token: &str,
        repo: &dyn AuthorizationRepository,
        now_epoch_secs: u64,
    ) -> Result<CiPrincipal, AuthenticationError> {
        if raw_token.len() > MAX_CI_TOKEN_BYTES
            || raw_token.trim() != raw_token
            || raw_token.chars().any(char::is_control)
        {
            return Err(AuthenticationError::MalformedCredentials);
        }
        let Some(rest) = raw_token.strip_prefix(CI_TOKEN_PREFIX) else {
            return Err(AuthenticationError::WrongTokenPurpose);
        };
        let Some((token_id, secret_part)) = rest.split_once('.') else {
            return Err(AuthenticationError::MalformedCredentials);
        };
        if token_id.is_empty()
            || token_id.len() > 64
            || !token_id.bytes().all(|b| {
                b.is_ascii_hexdigit() || b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
            })
            || secret_part.len() < 16
        {
            return Err(AuthenticationError::MalformedCredentials);
        }

        self.check_rate_limit(token_id)?;

        let rec = repo
            .find_ci_token(token_id)
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?
            .ok_or_else(|| {
                self.record_failure(token_id);
                AuthenticationError::InvalidToken
            })?;

        let candidate_digest = compute_ci_token_digest(token_id, raw_token);
        let matches: bool = candidate_digest.ct_eq(&rec.token_digest).into();
        if !matches {
            self.record_failure(token_id);
            return Err(AuthenticationError::InvalidToken);
        }
        if rec.status != RecordStatus::Active {
            return Err(AuthenticationError::PrincipalRevoked);
        }
        if now_epoch_secs >= rec.expires_at {
            return Err(AuthenticationError::InvalidToken);
        }

        self.clear_failures(token_id);
        let ops: BTreeSet<CiOperationScope> = rec.allowed_operations.into_iter().collect();
        CiPrincipal::new(
            rec.token_id,
            rec.org_id,
            rec.project_id,
            ops,
            rec.expires_at,
        )
    }

    fn check_rate_limit(&self, token_id: &str) -> Result<(), AuthenticationError> {
        let now = Instant::now();
        let mut guard = self
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(win) = guard.get(token_id) {
            if now.saturating_duration_since(win.window_start) < self.window_duration
                && win.failures >= self.max_failures_per_window
            {
                return Err(AuthenticationError::RateLimited);
            }
        }
        guard.retain(|_, w| now.saturating_duration_since(w.window_start) < self.window_duration);
        Ok(())
    }

    fn record_failure(&self, token_id: &str) {
        let now = Instant::now();
        let mut guard = self
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_TRACKED_RATE_ENTRIES && !guard.contains_key(token_id) {
            if let Some(first_key) = guard.keys().next().cloned() {
                guard.remove(&first_key);
            }
        }
        match guard.get_mut(token_id) {
            Some(win) if now.saturating_duration_since(win.window_start) < self.window_duration => {
                win.failures = win.failures.saturating_add(1);
            }
            Some(win) => {
                win.failures = 1;
                win.window_start = now;
            }
            None => {
                guard.insert(
                    token_id.to_owned(),
                    AttemptWindow {
                        failures: 1,
                        window_start: now,
                    },
                );
            }
        }
    }

    fn clear_failures(&self, token_id: &str) {
        self.failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(token_id);
    }
}

use std::collections::BTreeSet;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::AuthenticationError;
use crate::principal::{
    AttemptScope, OrganizationScope, ProjectScope, RunnerId, RunnerOperationScope, RunnerPrincipal,
    TargetId,
};
use crate::rbac::{AuthorizationRepository, RecordStatus, RunnerAuthRecord};

pub const RUNNER_TOKEN_PREFIX: &str = "vs_run_";
const RUNNER_DIGEST_DOMAIN: &[u8] = b"verifystack:runner-token:v1:";
const MAX_RUNNER_TOKEN_BYTES: usize = 512;

/// Issued high-entropy per-runner internal secret (`ZeroizeOnDrop`, redacted `Debug`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IssuedRunnerToken {
    raw_token: String,
    #[zeroize(skip)]
    runner_id: RunnerId,
    #[zeroize(skip)]
    secret_digest: [u8; 32],
}

impl std::fmt::Debug for IssuedRunnerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedRunnerToken")
            .field("runner_id", &self.runner_id)
            .field("raw_token", &"[REDACTED]")
            .finish()
    }
}

impl IssuedRunnerToken {
    pub fn expose_once(&self) -> &str {
        &self.raw_token
    }

    pub fn runner_id(&self) -> &RunnerId {
        &self.runner_id
    }

    pub fn secret_digest(&self) -> [u8; 32] {
        self.secret_digest
    }
}

/// Generates a scoped internal runner secret (`>= 256` bits CSPRNG entropy) bound to one
/// approved project, target, and optional attempt assignment.
pub fn generate_runner_token(
    runner_id: RunnerId,
    org_id: OrganizationScope,
    assigned_project_id: ProjectScope,
    assigned_target_id: TargetId,
    assigned_attempt_id: Option<AttemptScope>,
    allowed_operations: Vec<RunnerOperationScope>,
) -> Result<(IssuedRunnerToken, RunnerAuthRecord), AuthenticationError> {
    if allowed_operations.is_empty() {
        return Err(AuthenticationError::InsufficientScopes);
    }
    let mut secret_bytes = [0u8; 32];
    getrandom::fill(&mut secret_bytes).map_err(|_| AuthenticationError::AuthProviderUnavailable)?;
    let mut secret_b64 = URL_SAFE_NO_PAD.encode(secret_bytes);
    secret_bytes.zeroize();

    let raw_token = format!("{RUNNER_TOKEN_PREFIX}{}.{secret_b64}", runner_id.as_str());
    secret_b64.zeroize();

    let secret_digest = compute_runner_token_digest(runner_id.as_str(), &raw_token);
    let record = RunnerAuthRecord {
        runner_id: runner_id.clone(),
        org_id,
        assigned_project_id,
        assigned_target_id,
        assigned_attempt_id,
        secret_digest,
        allowed_operations,
        status: RecordStatus::Active,
    };
    let issued = IssuedRunnerToken {
        raw_token,
        runner_id,
        secret_digest,
    };
    Ok((issued, record))
}

pub fn compute_runner_token_digest(runner_id: &str, raw_token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(RUNNER_DIGEST_DOMAIN);
    hasher.update(runner_id.as_bytes());
    hasher.update(b":");
    hasher.update(raw_token.as_bytes());
    hasher.finalize().into()
}

/// Verifies an internal runner credential exclusively for `/internal/v1/*` routes using
/// constant-time digest comparison and active repository state lookup.
#[derive(Debug, Default)]
pub struct RunnerAuthenticator;

impl RunnerAuthenticator {
    pub(crate) fn parse_runner_id(raw_token: &str) -> Result<RunnerId, AuthenticationError> {
        if raw_token.len() > MAX_RUNNER_TOKEN_BYTES
            || raw_token.trim() != raw_token
            || raw_token.chars().any(char::is_control)
        {
            return Err(AuthenticationError::MalformedCredentials);
        }
        let Some(rest) = raw_token.strip_prefix(RUNNER_TOKEN_PREFIX) else {
            return Err(AuthenticationError::WrongTokenPurpose);
        };
        let Some((runner_id_raw, secret_part)) = rest.split_once('.') else {
            return Err(AuthenticationError::MalformedCredentials);
        };
        if secret_part.len() < 16 {
            return Err(AuthenticationError::MalformedCredentials);
        }
        RunnerId::parse(runner_id_raw)
    }

    pub fn authenticate(
        &self,
        raw_token: &str,
        repo: &dyn AuthorizationRepository,
    ) -> Result<RunnerPrincipal, AuthenticationError> {
        if raw_token.len() > MAX_RUNNER_TOKEN_BYTES
            || raw_token.trim() != raw_token
            || raw_token.chars().any(char::is_control)
        {
            return Err(AuthenticationError::MalformedCredentials);
        }
        let Some(rest) = raw_token.strip_prefix(RUNNER_TOKEN_PREFIX) else {
            return Err(AuthenticationError::WrongTokenPurpose);
        };
        let Some((runner_id_raw, secret_part)) = rest.split_once('.') else {
            return Err(AuthenticationError::MalformedCredentials);
        };
        if secret_part.len() < 16 {
            return Err(AuthenticationError::MalformedCredentials);
        }
        let runner_id = RunnerId::parse(runner_id_raw)?;
        let rec = repo
            .find_runner(runner_id.as_str())
            .map_err(|_| AuthenticationError::AuthProviderUnavailable)?
            .ok_or(AuthenticationError::InvalidToken)?;

        let candidate_digest = compute_runner_token_digest(runner_id.as_str(), raw_token);
        let matches: bool = candidate_digest.ct_eq(&rec.secret_digest).into();
        if !matches {
            return Err(AuthenticationError::InvalidToken);
        }
        if rec.status != RecordStatus::Active {
            return Err(AuthenticationError::PrincipalRevoked);
        }
        let ops: BTreeSet<RunnerOperationScope> = rec.allowed_operations.into_iter().collect();
        RunnerPrincipal::new(
            rec.runner_id,
            rec.org_id,
            rec.assigned_project_id,
            rec.assigned_target_id,
            rec.assigned_attempt_id,
            ops,
        )
    }
}

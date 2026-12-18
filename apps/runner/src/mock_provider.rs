use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use vs_transport::CancellationToken;

use crate::aws_sm_provider::RawSecretResponse;
use crate::aws_sm_provider::SecretsManagerBackend;
use crate::credentials::{
    ActorCredentialSnapshot, BoxFuture, CredentialBinding, CredentialProvider, ProviderKind,
    ProviderVersionId,
};
use crate::error::{CredentialProviderError, SecretValue};

/// Deterministic scripted action for controlled mock AWS Secrets Manager and credential provider tests.
#[derive(Debug, Clone)]
pub enum MockSecretOutcome {
    Return(RawSecretResponse),
    DelayThenReturn {
        delay_ms: u64,
        response: RawSecretResponse,
    },
    Error(CredentialProviderError),
}

/// Thread-safe scripted `SecretsManagerBackend` for automated verification of rotation, expiry,
/// malformed payloads, oversized responses, stale versions, access denial, timeouts, and cancellation.
#[derive(Debug, Default)]
pub struct MockSecretsManagerBackend {
    scripts: Mutex<BTreeMap<String, VecDeque<MockSecretOutcome>>>,
    call_count: Mutex<usize>,
}

impl MockSecretsManagerBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a scripted sequence of responses for a specific secret ARN.
    pub fn push_script(&self, arn: &str, outcome: MockSecretOutcome) {
        let mut guard = self
            .scripts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entry(arn.to_owned()).or_default().push_back(outcome);
    }

    pub fn call_count(&self) -> usize {
        *self
            .call_count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl SecretsManagerBackend for MockSecretsManagerBackend {
    fn get_secret_value<'a>(
        &'a self,
        secret_id: &'a str,
        _version_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<RawSecretResponse, CredentialProviderError>> {
        Box::pin(async move {
            {
                let mut cnt = self
                    .call_count
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *cnt += 1;
            }
            let next = {
                let mut guard = self
                    .scripts
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.get_mut(secret_id).and_then(VecDeque::pop_front)
            };
            match next {
                Some(MockSecretOutcome::Return(r)) => Ok(r),
                Some(MockSecretOutcome::DelayThenReturn { delay_ms, response }) => {
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    Ok(response)
                }
                Some(MockSecretOutcome::Error(e)) => Err(e),
                None => Err(CredentialProviderError::ProviderNotFound),
            }
        })
    }
}

/// Scripted entry for `ControlledMockCredentialProvider`.
#[derive(Debug, Clone)]
pub struct MockActorEntry {
    pub secret: String,
    pub provider_version: String,
    pub expires_at: Option<u64>,
    pub revoked: bool,
}

/// Controlled mock `CredentialProvider` supporting direct deterministic state transitions
/// (rotation, revocation, expiry, and provider errors) in unit and failure-injection tests.
#[derive(Debug, Default)]
pub struct ControlledMockCredentialProvider {
    entries: Mutex<BTreeMap<String, MockActorEntry>>,
    resolve_error: Mutex<Option<CredentialProviderError>>,
    revalidate_error: Mutex<Option<CredentialProviderError>>,
}

impl ControlledMockCredentialProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_actor_entry(&self, alias: &str, entry: MockActorEntry) {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(alias.to_owned(), entry);
    }

    pub fn rotate_version(&self, alias: &str, new_secret: &str, new_version: &str) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(alias) {
            entry.secret = new_secret.to_owned();
            entry.provider_version = new_version.to_owned();
        }
    }

    pub fn revoke_actor(&self, alias: &str) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(alias) {
            entry.revoked = true;
        }
    }

    pub fn set_resolve_error(&self, err: Option<CredentialProviderError>) {
        *self
            .resolve_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = err;
    }

    pub fn set_revalidate_error(&self, err: Option<CredentialProviderError>) {
        *self
            .revalidate_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = err;
    }
}

impl CredentialProvider for ControlledMockCredentialProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::ControlledMock
    }

    fn resolve_actor_credential<'a>(
        &'a self,
        binding: &'a CredentialBinding,
        now_epoch_secs: u64,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<ActorCredentialSnapshot, CredentialProviderError>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CredentialProviderError::Cancelled);
            }
            binding.validate()?;
            if let Some(err) = self
                .resolve_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
            {
                return Err(err);
            }
            let entry = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(binding.actor_alias.as_str())
                .cloned()
                .ok_or(CredentialProviderError::ProviderNotFound)?;

            if entry.revoked {
                return Err(CredentialProviderError::CredentialRevoked);
            }
            if let Some(exp) = entry.expires_at {
                if now_epoch_secs >= exp {
                    return Err(CredentialProviderError::CredentialExpired);
                }
            }

            ActorCredentialSnapshot::new(
                SecretValue::new(entry.secret)?,
                binding.clone(),
                ProviderKind::ControlledMock,
                ProviderVersionId::parse(&entry.provider_version)?,
                entry.expires_at,
                now_epoch_secs,
            )
        })
    }

    fn revalidate_snapshot<'a>(
        &'a self,
        snapshot: &'a ActorCredentialSnapshot,
        now_epoch_secs: u64,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<(), CredentialProviderError>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CredentialProviderError::Cancelled);
            }
            if snapshot.is_expired(now_epoch_secs) {
                return Err(CredentialProviderError::CredentialExpired);
            }
            if let Some(err) = self
                .revalidate_error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
            {
                return Err(err);
            }
            let entry = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(snapshot.binding().actor_alias.as_str())
                .cloned()
                .ok_or(CredentialProviderError::ProviderNotFound)?;
            if entry.revoked {
                return Err(CredentialProviderError::CredentialRevoked);
            }
            if let Some(exp) = entry.expires_at {
                if now_epoch_secs >= exp {
                    return Err(CredentialProviderError::CredentialExpired);
                }
            }
            let current_ver = ProviderVersionId::parse(&entry.provider_version)?;
            if current_ver != snapshot.metadata().provider_version_id {
                return Err(CredentialProviderError::RotationInvalidatedSnapshot);
            }
            Ok(())
        })
    }
}

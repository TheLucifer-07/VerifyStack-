use std::collections::BTreeMap;
use std::env::VarError;

use vs_transport::{AppEnvironment, CancellationToken, ExecutionProfile};

use crate::credentials::{
    ActorCredentialSnapshot, BoxFuture, CredentialBinding, CredentialProvider, CredentialReference,
    ProviderKind, ProviderVersionId,
};
use crate::error::{CredentialProviderError, SecretValue};

/// Synthetic placeholder defaults preserved strictly for `APP_ENV=local` compatibility.
pub const LOCAL_SYNTHETIC_OWNER_PLACEHOLDER: &str = "synthetic-local-owner-placeholder";
pub const LOCAL_SYNTHETIC_CHALLENGER_PLACEHOLDER: &str = "synthetic-local-challenger-placeholder";

/// Credential provider restricted strictly to local synthetic development (`APP_ENV=local`).
///
/// Fails closed if invoked under `AppEnvironment::Demo | Pilot` or any non-`Local` execution profile.
#[derive(Debug, Clone)]
pub struct LocalSyntheticCredentialProvider {
    app_env: AppEnvironment,
    env_override: Option<BTreeMap<String, String>>,
    allow_synthetic_placeholders: bool,
}

impl LocalSyntheticCredentialProvider {
    /// Constructs a local provider reading process environment variables, rejecting hosted `APP_ENV`.
    pub fn from_env(app_env: AppEnvironment) -> Result<Self, CredentialProviderError> {
        if app_env != AppEnvironment::Local {
            return Err(CredentialProviderError::LocalProviderDisabledInHostedMode);
        }
        Ok(Self {
            app_env,
            env_override: None,
            allow_synthetic_placeholders: true,
        })
    }

    /// Constructs a deterministic test instance with injected environment variables.
    pub fn with_env_map(
        app_env: AppEnvironment,
        env_map: BTreeMap<String, String>,
        allow_synthetic_placeholders: bool,
    ) -> Result<Self, CredentialProviderError> {
        if app_env != AppEnvironment::Local {
            return Err(CredentialProviderError::LocalProviderDisabledInHostedMode);
        }
        Ok(Self {
            app_env,
            env_override: Some(env_map),
            allow_synthetic_placeholders,
        })
    }

    fn lookup_var(&self, key: &str) -> Result<Option<String>, CredentialProviderError> {
        if let Some(map) = &self.env_override {
            return Ok(map.get(key).cloned());
        }
        match std::env::var(key) {
            Ok(v) => Ok(Some(v)),
            Err(VarError::NotPresent) => Ok(None),
            Err(VarError::NotUnicode(_)) => Err(match key {
                "VERIFYSTACK_LOCAL_OWNER_TOKEN" => {
                    CredentialProviderError::InvalidEnvUnicode("VERIFYSTACK_LOCAL_OWNER_TOKEN")
                }
                "DEMO_API_OWNER_TOKEN" => {
                    CredentialProviderError::InvalidEnvUnicode("DEMO_API_OWNER_TOKEN")
                }
                "FIXTURE_OWNER_ACTOR_SECRET" => {
                    CredentialProviderError::InvalidEnvUnicode("FIXTURE_OWNER_ACTOR_SECRET")
                }
                "VERIFYSTACK_LOCAL_CHALLENGER_TOKEN" => {
                    CredentialProviderError::InvalidEnvUnicode("VERIFYSTACK_LOCAL_CHALLENGER_TOKEN")
                }
                "DEMO_API_CHALLENGER_TOKEN" => {
                    CredentialProviderError::InvalidEnvUnicode("DEMO_API_CHALLENGER_TOKEN")
                }
                _ => CredentialProviderError::InvalidEnvUnicode("FIXTURE_CHALLENGER_ACTOR_SECRET"),
            }),
        }
    }

    fn read_slot_secret(
        &self,
        slot: crate::credentials::ApprovedLocalEnvSlot,
    ) -> Result<(SecretValue, ProviderVersionId), CredentialProviderError> {
        if self.app_env != AppEnvironment::Local {
            return Err(CredentialProviderError::LocalProviderDisabledInHostedMode);
        }

        for &var_name in slot.compat_vars() {
            if let Some(raw) = self.lookup_var(var_name)? {
                let secret = SecretValue::new(raw)?;
                let version = compute_local_version_id(slot, secret.expose_secret());
                return Ok((secret, version));
            }
        }

        if self.allow_synthetic_placeholders && self.env_override.is_none() {
            let fallback = match slot {
                crate::credentials::ApprovedLocalEnvSlot::OwnerActor => {
                    LOCAL_SYNTHETIC_OWNER_PLACEHOLDER
                }
                crate::credentials::ApprovedLocalEnvSlot::ChallengerActor => {
                    LOCAL_SYNTHETIC_CHALLENGER_PLACEHOLDER
                }
            };
            let secret = SecretValue::new(fallback.to_owned())?;
            let version = compute_local_version_id(slot, secret.expose_secret());
            return Ok((secret, version));
        }

        Err(CredentialProviderError::MissingLocalCredential(
            slot.primary_var(),
        ))
    }
}

/// Computes a non-reversible deterministic snapshot version tag using FNV-1a/length mix strictly
/// as a local change-detector label (never reversible back to the secret).
fn compute_local_version_id(
    slot: crate::credentials::ApprovedLocalEnvSlot,
    secret: &str,
) -> ProviderVersionId {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let tag = match slot {
        crate::credentials::ApprovedLocalEnvSlot::OwnerActor => b"owner:",
        crate::credentials::ApprovedLocalEnvSlot::ChallengerActor => b"chall:",
    };
    for &b in tag.iter().chain(secret.as_bytes().iter()) {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    ProviderVersionId::parse(&format!("local-{hash:016x}"))
        .unwrap_or_else(|_| unreachable!("hex format is always valid ProviderVersionId"))
}

impl CredentialProvider for LocalSyntheticCredentialProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::LocalSynthetic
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
            if self.app_env != AppEnvironment::Local || binding.profile != ExecutionProfile::Local {
                return Err(CredentialProviderError::LocalProviderDisabledInHostedMode);
            }
            binding.validate()?;

            let slot = match binding.credential_ref {
                CredentialReference::LocalSynthetic { slot, .. } => slot,
                CredentialReference::AwsSecretsManager { .. } => {
                    return Err(CredentialProviderError::InvalidBinding(
                        "local provider cannot resolve AWS Secrets Manager references",
                    ));
                }
            };

            let (secret, version) = self.read_slot_secret(slot)?;
            ActorCredentialSnapshot::new(
                secret,
                binding.clone(),
                ProviderKind::LocalSynthetic,
                version,
                None,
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
            if self.app_env != AppEnvironment::Local {
                return Err(CredentialProviderError::LocalProviderDisabledInHostedMode);
            }
            if snapshot.is_expired(now_epoch_secs) {
                return Err(CredentialProviderError::CredentialExpired);
            }
            let CredentialReference::LocalSynthetic { slot, .. } =
                snapshot.binding().credential_ref
            else {
                return Err(CredentialProviderError::InvalidBinding(
                    "non-local reference in local snapshot",
                ));
            };
            let (_secret, current_version) = self.read_slot_secret(slot)?;
            if current_version != snapshot.metadata().provider_version_id {
                return Err(CredentialProviderError::RotationInvalidatedSnapshot);
            }
            Ok(())
        })
    }
}

use std::sync::Arc;
use std::time::Duration;

use aws_config::BehaviorVersion;
use aws_sdk_secretsmanager::error::SdkError;
use aws_sdk_secretsmanager::operation::get_secret_value::GetSecretValueError;
use serde::Deserialize;
use vs_core::parse_strict_json_value;
use vs_transport::CancellationToken;
use zeroize::Zeroize;

use crate::credentials::{
    validate_aws_sm_arn, ActorCredentialSnapshot, BoxFuture, CredentialBinding, CredentialProvider,
    CredentialReference, ProviderKind, ProviderVersionId, MAX_SECRET_PAYLOAD_BYTES,
};
use crate::error::{CredentialProviderError, SecretValue};

/// Default timeout for a single AWS Secrets Manager fetch/revalidation operation.
pub const DEFAULT_AWS_SM_TIMEOUT: Duration = Duration::from_secs(5);

/// Normalized secret value response produced by either the live AWS SDK or controlled mock backend.
#[derive(Clone)]
pub struct RawSecretResponse {
    pub version_id: Option<String>,
    pub version_stages: Vec<String>,
    pub secret_string: Option<String>,
}

impl std::fmt::Debug for RawSecretResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawSecretResponse")
            .field("version_id", &self.version_id)
            .field("version_stages", &self.version_stages)
            .field(
                "secret_string",
                &self.secret_string.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Narrow async backend abstraction enabling deterministic mocked AWS Secrets Manager tests
/// without network calls or cloud expenditure.
pub trait SecretsManagerBackend: Send + Sync + std::fmt::Debug {
    fn get_secret_value<'a>(
        &'a self,
        secret_id: &'a str,
        version_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<RawSecretResponse, CredentialProviderError>>;
}

/// Live AWS SDK for Rust Secrets Manager backend backed by standard workload/task credentials
/// (`ECS` task role / `IAM`).
#[derive(Debug, Clone)]
pub struct AwsSdkSecretsManagerBackend {
    client: aws_sdk_secretsmanager::Client,
}

impl AwsSdkSecretsManagerBackend {
    /// Loads default AWS SDK configuration from the runtime environment/workload identity
    /// without static embedded keys or arbitrary caller-supplied endpoints.
    pub async fn from_workload_identity(
        expected_region: &str,
    ) -> Result<Self, CredentialProviderError> {
        if expected_region.trim().is_empty()
            || expected_region.trim() != expected_region
            || expected_region.chars().any(char::is_control)
        {
            return Err(CredentialProviderError::InvalidBinding(
                "invalid expected AWS region",
            ));
        }
        let region = aws_config::Region::new(expected_region.to_owned());
        let shared = aws_config::defaults(BehaviorVersion::latest())
            .region(region)
            .load()
            .await;
        Ok(Self {
            client: aws_sdk_secretsmanager::Client::new(&shared),
        })
    }

    /// Constructs directly from a pre-configured SDK client (e.g., isolated test config).
    pub fn from_client(client: aws_sdk_secretsmanager::Client) -> Self {
        Self { client }
    }
}

impl SecretsManagerBackend for AwsSdkSecretsManagerBackend {
    fn get_secret_value<'a>(
        &'a self,
        secret_id: &'a str,
        version_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<RawSecretResponse, CredentialProviderError>> {
        Box::pin(async move {
            let mut req = self.client.get_secret_value().secret_id(secret_id);
            if let Some(vid) = version_id {
                req = req.version_id(vid);
            } else {
                // Explicitly request only AWSCURRENT; never allow fallback to AWSPREVIOUS.
                req = req.version_stage("AWSCURRENT");
            }
            let out = req.send().await.map_err(map_sdk_error)?;
            Ok(RawSecretResponse {
                version_id: out.version_id().map(ToOwned::to_owned),
                version_stages: out.version_stages().to_vec(),
                secret_string: out.secret_string().map(ToOwned::to_owned),
            })
        })
    }
}

fn map_sdk_error(err: SdkError<GetSecretValueError>) -> CredentialProviderError {
    match err {
        SdkError::TimeoutError(_) => CredentialProviderError::ProviderTimeout,
        SdkError::ServiceError(ctx) => match ctx.err() {
            GetSecretValueError::ResourceNotFoundException(_) => {
                CredentialProviderError::ProviderNotFound
            }
            GetSecretValueError::DecryptionFailure(_)
            | GetSecretValueError::InvalidParameterException(_)
            | GetSecretValueError::InvalidRequestException(_) => {
                CredentialProviderError::InvalidBinding("AWS secret request or decryption failed")
            }
            _ => {
                let code = ctx.err().meta().code().unwrap_or("");
                if code.eq_ignore_ascii_case("AccessDeniedException")
                    || code.eq_ignore_ascii_case("AccessDenied")
                {
                    CredentialProviderError::ProviderAccessDenied
                } else {
                    CredentialProviderError::ProviderUnavailable
                }
            }
        },
        _ => CredentialProviderError::ProviderUnavailable,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AwsActorSecretPayload {
    bearer_token: String,
    subject: String,
    tenant_id: String,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default = "default_active")]
    active: bool,
}

fn default_active() -> bool {
    true
}

impl Drop for AwsActorSecretPayload {
    fn drop(&mut self) {
        self.bearer_token.zeroize();
    }
}

/// Reviewed AWS Secrets Manager credential provider with strict scope, version, size, timeout,
/// cancellation, and identity-binding verification.
#[derive(Debug, Clone)]
pub struct AwsSecretsManagerCredentialProvider {
    backend: Arc<dyn SecretsManagerBackend>,
    allowed_account: String,
    allowed_region: String,
    op_timeout: Duration,
}

impl AwsSecretsManagerCredentialProvider {
    pub fn new(
        backend: Arc<dyn SecretsManagerBackend>,
        allowed_account: &str,
        allowed_region: &str,
        op_timeout: Duration,
    ) -> Result<Self, CredentialProviderError> {
        if allowed_account.len() != 12 || !allowed_account.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CredentialProviderError::UnauthorizedSecretReference(
                "allowed AWS account must be 12 ASCII digits",
            ));
        }
        if allowed_region.is_empty()
            || allowed_region.len() > 32
            || !allowed_region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(CredentialProviderError::UnauthorizedSecretReference(
                "invalid allowed AWS region",
            ));
        }
        if op_timeout.is_zero() || op_timeout > Duration::from_secs(30) {
            return Err(CredentialProviderError::InvalidBinding(
                "AWS secret provider timeout must be within (0s, 30s]",
            ));
        }
        Ok(Self {
            backend,
            allowed_account: allowed_account.to_owned(),
            allowed_region: allowed_region.to_owned(),
            op_timeout,
        })
    }

    async fn fetch_bounded(
        &self,
        arn: &str,
        pinned_version_id: Option<&str>,
        cancel: &CancellationToken,
    ) -> Result<RawSecretResponse, CredentialProviderError> {
        if cancel.is_cancelled() {
            return Err(CredentialProviderError::Cancelled);
        }
        let backend = Arc::clone(&self.backend);
        let fut = async move {
            tokio::time::timeout(
                self.op_timeout,
                backend.get_secret_value(arn, pinned_version_id),
            )
            .await
            .map_err(|_| CredentialProviderError::ProviderTimeout)?
        };
        cancel
            .run_cancellable(fut)
            .await
            .map_err(|_| CredentialProviderError::Cancelled)?
    }

    fn validate_reference<'a>(
        &self,
        binding: &'a CredentialBinding,
    ) -> Result<(&'a str, Option<&'a ProviderVersionId>), CredentialProviderError> {
        binding.validate()?;
        match &binding.credential_ref {
            CredentialReference::AwsSecretsManager {
                arn,
                expected_account,
                expected_region,
                required_name_prefix,
                pinned_version_id,
            } => {
                if expected_account != &self.allowed_account
                    || expected_region != &self.allowed_region
                {
                    return Err(CredentialProviderError::UnauthorizedSecretReference(
                        "secret reference account or region outside provider scope",
                    ));
                }
                validate_aws_sm_arn(
                    arn,
                    &self.allowed_account,
                    &self.allowed_region,
                    required_name_prefix,
                )?;
                Ok((arn.as_str(), pinned_version_id.as_ref()))
            }
            CredentialReference::LocalSynthetic { .. } => {
                Err(CredentialProviderError::InvalidBinding(
                    "AWS provider requires AwsSecretsManager ref",
                ))
            }
        }
    }
}

fn parse_and_verify_secret_response(
    resp: &RawSecretResponse,
    binding: &CredentialBinding,
    expected_version_id: Option<&ProviderVersionId>,
    now_epoch_secs: u64,
) -> Result<(SecretValue, ProviderVersionId, Option<u64>), CredentialProviderError> {
    if resp.version_stages.iter().any(|s| s == "AWSPREVIOUS")
        && !resp.version_stages.iter().any(|s| s == "AWSCURRENT")
    {
        return Err(CredentialProviderError::StaleVersionFallbackDisallowed);
    }

    let raw_version = resp
        .version_id
        .as_deref()
        .ok_or(CredentialProviderError::VersionMismatch)?;
    let observed_version = ProviderVersionId::parse(raw_version)?;
    if let Some(expected) = expected_version_id {
        if &observed_version != expected {
            return Err(CredentialProviderError::VersionMismatch);
        }
    }

    let raw_secret = resp
        .secret_string
        .as_deref()
        .ok_or(CredentialProviderError::MalformedSecretPayload)?;
    if raw_secret.len() > MAX_SECRET_PAYLOAD_BYTES {
        return Err(CredentialProviderError::OversizedSecret);
    }

    // Strict JSON parse (rejects duplicate JSON keys and >32 nesting depth).
    parse_strict_json_value(raw_secret.as_bytes(), MAX_SECRET_PAYLOAD_BYTES)
        .map_err(|_| CredentialProviderError::MalformedSecretPayload)?;
    let payload: AwsActorSecretPayload = serde_json::from_str(raw_secret)
        .map_err(|_| CredentialProviderError::MalformedSecretPayload)?;

    if !payload.active {
        return Err(CredentialProviderError::CredentialRevoked);
    }
    if let Some(exp) = payload.expires_at {
        if now_epoch_secs >= exp {
            return Err(CredentialProviderError::CredentialExpired);
        }
    }
    if payload.subject != binding.expected_subject || payload.tenant_id != binding.expected_tenant {
        return Err(CredentialProviderError::IdentityMismatch);
    }

    let secret = SecretValue::new(payload.bearer_token.clone())?;
    Ok((secret, observed_version, payload.expires_at))
}

impl CredentialProvider for AwsSecretsManagerCredentialProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::AwsSecretsManager
    }

    fn resolve_actor_credential<'a>(
        &'a self,
        binding: &'a CredentialBinding,
        now_epoch_secs: u64,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<ActorCredentialSnapshot, CredentialProviderError>> {
        Box::pin(async move {
            let (arn, pinned_version) = self.validate_reference(binding)?;
            let resp = self
                .fetch_bounded(arn, pinned_version.map(ProviderVersionId::as_str), cancel)
                .await?;
            let (secret, version_id, expires_at) =
                parse_and_verify_secret_response(&resp, binding, pinned_version, now_epoch_secs)?;
            ActorCredentialSnapshot::new(
                secret,
                binding.clone(),
                ProviderKind::AwsSecretsManager,
                version_id,
                expires_at,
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
            if snapshot.is_expired(now_epoch_secs) {
                return Err(CredentialProviderError::CredentialExpired);
            }
            let (arn, _) = self.validate_reference(snapshot.binding())?;
            // Fetch AWSCURRENT (version_id = None) to detect rotation or revocation cleanly without
            // silently swapping in a new credential mid-run.
            let resp = self.fetch_bounded(arn, None, cancel).await?;
            let (_secret, current_version, expires_at) =
                parse_and_verify_secret_response(&resp, snapshot.binding(), None, now_epoch_secs)?;
            if current_version != snapshot.metadata().provider_version_id {
                return Err(CredentialProviderError::RotationInvalidatedSnapshot);
            }
            if let Some(exp) = expires_at {
                if now_epoch_secs >= exp {
                    return Err(CredentialProviderError::CredentialExpired);
                }
            }
            Ok(())
        })
    }
}

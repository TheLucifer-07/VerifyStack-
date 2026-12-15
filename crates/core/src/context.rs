use serde::{Deserialize, Serialize};

use crate::domain::{ActorAlias, ContextContract};
use crate::observation::TransportFailureKind;
use crate::plan::ExecutionPlan;

/// Observed identity and revision attributes for a single synthetic actor from a context oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorIdentityObservation {
    pub alias: ActorAlias,
    pub subject: String,
    pub tenant_id: String,
    pub active: bool,
    pub expired: bool,
    pub fixture_revision: String,
    pub deployment_revision: String,
}

/// Paired identity context snapshot validated before or after probe execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextSnapshot {
    pub expected_contract: ContextContract,
    pub verified_trusted_source: bool,
    pub owner: ActorIdentityObservation,
    pub challenger: ActorIdentityObservation,
}

impl ContextSnapshot {
    /// Checks whether both actors are active, unexpired, from a trusted source,
    /// bound to distinct subjects and distinct tenants, and agree on revisions.
    pub fn is_valid_for(&self, plan: &ExecutionPlan) -> bool {
        self.verified_trusted_source
            && self.expected_contract == plan.context_contract
            && self.owner.alias == plan.owner_actor
            && self.challenger.alias == plan.challenger_actor
            && self.owner.active
            && !self.owner.expired
            && self.challenger.active
            && !self.challenger.expired
            && are_clean_distinct(&self.owner.subject, &self.challenger.subject)
            && self.has_distinct_tenants()
            && are_clean_equal(
                &self.owner.fixture_revision,
                &self.challenger.fixture_revision,
            )
            && are_clean_equal(
                &self.owner.deployment_revision,
                &self.challenger.deployment_revision,
            )
    }

    /// Returns `true` when both actors have clean, non-empty, distinct tenant identifiers.
    pub fn has_distinct_tenants(&self) -> bool {
        are_clean_distinct(&self.owner.tenant_id, &self.challenger.tenant_id)
    }
}

/// Pre-probe and post-probe context observations attached to a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextObservation {
    pub pre: Option<ContextSnapshot>,
    pub post: Option<ContextSnapshot>,
    pub pre_error: Option<TransportFailureKind>,
    pub post_error: Option<TransportFailureKind>,
}

impl ContextObservation {
    /// Returns `true` if both `pre` and `post` exist and share identical non-empty fixture/deployment revisions.
    pub fn revisions_match(&self) -> bool {
        match (&self.pre, &self.post) {
            (Some(pre), Some(post)) => {
                are_clean_equal(
                    &pre.owner.fixture_revision,
                    &pre.challenger.fixture_revision,
                ) && are_clean_equal(&pre.owner.fixture_revision, &post.owner.fixture_revision)
                    && are_clean_equal(
                        &post.owner.fixture_revision,
                        &post.challenger.fixture_revision,
                    )
                    && are_clean_equal(
                        &pre.owner.deployment_revision,
                        &pre.challenger.deployment_revision,
                    )
                    && are_clean_equal(
                        &pre.owner.deployment_revision,
                        &post.owner.deployment_revision,
                    )
                    && are_clean_equal(
                        &post.owner.deployment_revision,
                        &post.challenger.deployment_revision,
                    )
            }
            _ => false,
        }
    }

    /// Returns `true` if `pre` and `post` both exist and differ in fixture or deployment revision.
    pub fn revision_changed(&self) -> bool {
        match (&self.pre, &self.post) {
            (Some(_), Some(_)) => !self.revisions_match(),
            _ => false,
        }
    }
}

fn is_clean_non_empty(value: &str) -> bool {
    !value.is_empty() && value.trim() == value && !value.bytes().any(|b| b.is_ascii_control())
}

fn are_clean_distinct(lhs: &str, rhs: &str) -> bool {
    is_clean_non_empty(lhs) && is_clean_non_empty(rhs) && lhs != rhs
}

fn are_clean_equal(lhs: &str, rhs: &str) -> bool {
    is_clean_non_empty(lhs) && lhs == rhs
}

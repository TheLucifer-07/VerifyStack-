use std::collections::BTreeMap;

use crate::models::{Invoice, Principal};

/// Canonical alias for the owner actor (`TENANT_B`, SDE Section 5.1).
pub const OWNER_ALIAS: &str = "TENANT_B";

/// Canonical alias for the challenger actor (`TENANT_A`, SDE Section 5.1).
pub const CHALLENGER_ALIAS: &str = "TENANT_A";

/// Synthetic tenant identifier for `TENANT_B`.
pub const OWNER_TENANT_ID: &str = "tenant_b";

/// Synthetic tenant identifier for `TENANT_A`.
pub const CHALLENGER_TENANT_ID: &str = "tenant_a";

/// Synthetic subject identifier for `TENANT_B`.
pub const OWNER_SUBJECT: &str = "sub_tenant_b_001";

/// Synthetic subject identifier for `TENANT_A`.
pub const CHALLENGER_SUBJECT: &str = "sub_tenant_a_001";

/// Seeded invoice ID belonging to `TENANT_B` (SDE Section 5.1).
pub const OWNER_INVOICE_ID: &str = "inv_b_001";

/// Seeded invoice ID belonging to `TENANT_A` (SDE Section 5.1).
pub const CHALLENGER_INVOICE_ID: &str = "inv_a_001";

/// Unique synthetic canary marker embedded only in `inv_b_001` (SDE Section 5.1).
pub const OWNER_PROTECTED_MARKER: &str = "synthetic-b-canary-001";

/// Unique synthetic canary marker embedded only in `inv_a_001`.
pub const CHALLENGER_PROTECTED_MARKER: &str = "synthetic-a-canary-001";

/// Deterministic, immutable in-memory fixture store (no database required).
#[derive(Debug, Clone)]
pub struct SeededFixtures {
    invoices: BTreeMap<&'static str, Invoice>,
    principals: Vec<Principal>,
}

impl SeededFixtures {
    /// Constructs the deterministic A/B synthetic tenant and invoice dataset.
    pub fn seeded() -> Self {
        let owner_principal = Principal {
            alias: OWNER_ALIAS.to_owned(),
            subject: OWNER_SUBJECT.to_owned(),
            tenant_id: OWNER_TENANT_ID.to_owned(),
            active: true,
        };
        let challenger_principal = Principal {
            alias: CHALLENGER_ALIAS.to_owned(),
            subject: CHALLENGER_SUBJECT.to_owned(),
            tenant_id: CHALLENGER_TENANT_ID.to_owned(),
            active: true,
        };

        let mut invoices = BTreeMap::new();
        invoices.insert(
            CHALLENGER_INVOICE_ID,
            Invoice {
                id: CHALLENGER_INVOICE_ID.to_owned(),
                tenant_id: CHALLENGER_TENANT_ID.to_owned(),
                owner_subject: CHALLENGER_SUBJECT.to_owned(),
                amount_cents: 18_500,
                currency: "USD".to_owned(),
                status: "ISSUED".to_owned(),
                protected_marker: CHALLENGER_PROTECTED_MARKER.to_owned(),
            },
        );
        invoices.insert(
            OWNER_INVOICE_ID,
            Invoice {
                id: OWNER_INVOICE_ID.to_owned(),
                tenant_id: OWNER_TENANT_ID.to_owned(),
                owner_subject: OWNER_SUBJECT.to_owned(),
                amount_cents: 42_000,
                currency: "USD".to_owned(),
                status: "ISSUED".to_owned(),
                protected_marker: OWNER_PROTECTED_MARKER.to_owned(),
            },
        );

        Self {
            invoices,
            principals: vec![challenger_principal, owner_principal],
        }
    }

    /// Returns the seeded owner principal (`TENANT_B`).
    pub fn owner_principal(&self) -> Principal {
        self.principals[1].clone()
    }

    /// Returns the seeded challenger principal (`TENANT_A`).
    pub fn challenger_principal(&self) -> Principal {
        self.principals[0].clone()
    }

    /// Looks up a synthetic invoice by exact ID.
    pub fn get_invoice(&self, id: &str) -> Option<Invoice> {
        self.invoices.get(id).cloned()
    }

    /// Lists seeded synthetic tenant IDs in deterministic sorted order.
    pub fn seeded_tenant_ids(&self) -> Vec<String> {
        self.principals
            .iter()
            .map(|p| p.tenant_id.clone())
            .collect()
    }

    /// Lists seeded synthetic invoice IDs in deterministic sorted order.
    pub fn seeded_invoice_ids(&self) -> Vec<String> {
        self.invoices.keys().map(|id| (*id).to_owned()).collect()
    }
}

impl Default for SeededFixtures {
    fn default() -> Self {
        Self::seeded()
    }
}

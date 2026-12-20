use std::collections::BTreeMap;

use crate::models::{Invoice, Principal, WinterReliefAllocation};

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

/// Seeded Winter Relief allocation ID belonging to `TENANT_B`.
pub const OWNER_WR_ALLOCATION_ID: &str = "wr_b_001";

/// Seeded Winter Relief allocation ID belonging to `TENANT_A`.
pub const CHALLENGER_WR_ALLOCATION_ID: &str = "wr_a_001";

/// Synthetic Winter Relief program identifier.
pub const WINTER_RELIEF_PROGRAM: &str = "WinterRelief-2026";

/// Unique synthetic canary marker embedded only in `wr_b_001`.
pub const OWNER_WR_PROTECTED_MARKER: &str = "synthetic-wr-b-canary-001";

/// Unique synthetic canary marker embedded only in `wr_a_001`.
pub const CHALLENGER_WR_PROTECTED_MARKER: &str = "synthetic-wr-a-canary-001";

/// Deterministic, immutable in-memory fixture store (no database required).
#[derive(Debug, Clone)]
pub struct SeededFixtures {
    invoices: BTreeMap<&'static str, Invoice>,
    winter_relief_allocations: BTreeMap<&'static str, WinterReliefAllocation>,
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

        let mut winter_relief_allocations = BTreeMap::new();
        winter_relief_allocations.insert(
            CHALLENGER_WR_ALLOCATION_ID,
            WinterReliefAllocation {
                id: CHALLENGER_WR_ALLOCATION_ID.to_owned(),
                tenant_id: CHALLENGER_TENANT_ID.to_owned(),
                owner_subject: CHALLENGER_SUBJECT.to_owned(),
                program: WINTER_RELIEF_PROGRAM.to_owned(),
                allocation_usd_cents: 45_000,
                household_ref: "hh_south_a_01".to_owned(),
                status: "APPROVED".to_owned(),
                protected_marker: CHALLENGER_WR_PROTECTED_MARKER.to_owned(),
            },
        );
        winter_relief_allocations.insert(
            OWNER_WR_ALLOCATION_ID,
            WinterReliefAllocation {
                id: OWNER_WR_ALLOCATION_ID.to_owned(),
                tenant_id: OWNER_TENANT_ID.to_owned(),
                owner_subject: OWNER_SUBJECT.to_owned(),
                program: WINTER_RELIEF_PROGRAM.to_owned(),
                allocation_usd_cents: 65_000,
                household_ref: "hh_north_b_01".to_owned(),
                status: "APPROVED".to_owned(),
                protected_marker: OWNER_WR_PROTECTED_MARKER.to_owned(),
            },
        );

        Self {
            invoices,
            winter_relief_allocations,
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

    /// Looks up a synthetic Winter Relief heating allocation by exact ID.
    pub fn get_winter_relief_allocation(&self, id: &str) -> Option<WinterReliefAllocation> {
        self.winter_relief_allocations.get(id).cloned()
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

    /// Lists seeded synthetic Winter Relief allocation IDs in deterministic sorted order.
    pub fn seeded_winter_relief_ids(&self) -> Vec<String> {
        self.winter_relief_allocations
            .keys()
            .map(|id| (*id).to_owned())
            .collect()
    }
}

impl Default for SeededFixtures {
    fn default() -> Self {
        Self::seeded()
    }
}

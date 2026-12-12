use axum::extract::FromRequestParts;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;

use crate::error::FixtureError;
use crate::models::Principal;
use crate::AppState;

/// Authenticated synthetic principal extracted from `Authorization: Bearer <token>`.
#[derive(Debug, Clone)]
pub struct AuthenticatedPrincipal(pub Principal);

impl FromRequestParts<AppState> for AuthenticatedPrincipal {
    type Rejection = FixtureError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let auth_header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .ok_or(FixtureError::Unauthorized)?;

        let presented = parse_bearer_token(auth_header).ok_or(FixtureError::Unauthorized)?;
        let presented_bytes = presented.as_bytes();

        let matches_owner = constant_time_eq(presented_bytes, state.config.owner_token.as_bytes());
        let matches_challenger =
            constant_time_eq(presented_bytes, state.config.challenger_token.as_bytes());

        if matches_owner {
            Ok(Self(state.fixtures.owner_principal()))
        } else if matches_challenger {
            Ok(Self(state.fixtures.challenger_principal()))
        } else {
            Err(FixtureError::Unauthorized)
        }
    }
}

fn parse_bearer_token(header: &str) -> Option<&str> {
    let mut parts = header.splitn(2, ' ');
    let scheme = parts.next()?;
    let token = parts.next()?.trim();
    if scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty() {
        Some(token)
    } else {
        None
    }
}

/// Constant-time byte-slice equality check without `unsafe` code.
fn constant_time_eq(lhs: &[u8], rhs: &[u8]) -> bool {
    let max_len = lhs.len().max(rhs.len());
    let mut diff = lhs.len() ^ rhs.len();
    for idx in 0..max_len {
        let a = lhs.get(idx).copied().unwrap_or(0);
        let b = rhs.get(idx).copied().unwrap_or(0);
        diff |= usize::from(a ^ b);
    }
    std::hint::black_box(diff) == 0
}

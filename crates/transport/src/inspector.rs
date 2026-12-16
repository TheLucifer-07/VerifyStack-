use reqwest::header::{HeaderMap, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use serde_json::Value;
use vs_core::{
    contains_any_protected_marker, extract_json_pointer_string, parse_strict_json_value,
    DenialContract, PositiveControl, SyntheticMarker,
};

use crate::limits::{
    MAX_RESPONSE_BODY_BYTES, MAX_RESPONSE_HEADER_BYTES, MAX_RESPONSE_HEADER_COUNT,
};

/// Result of header-level response budget and encoding/media-type validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderInspectionOutcome {
    /// Headers fit within counts/bytes budget, `Content-Encoding` is empty/identity, and
    /// `Content-Type` is a single supported JSON media type.
    SupportedJson {
        /// Optional declared `Content-Length` verified against consumed bytes after streaming.
        declared_content_length: Option<u64>,
    },
    /// Header count (`> 64`) or estimated raw header byte budget (`> 16,384`) was exceeded.
    HeaderBudgetExceeded,
    /// `Content-Encoding` contained a non-identity encoding or conflicting values.
    UnsupportedContentEncoding,
    /// `Content-Type` was absent, multi-valued inconsistently, or non-JSON.
    UnsupportedMediaType,
}

/// Sanitized outcome produced by inspecting a complete or partial HTTP probe response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectedResponse {
    /// Positive-control outcome (`Some(true)` only on completely inspected matching payload).
    pub control_ok: Option<bool>,
    /// Denial-code contract outcome (`Some(true)` on matching structured code, `Some(false)` on mismatch).
    pub denial_match: Option<bool>,
    /// Protected synthetic marker detection (`Some(true)` if marker found anywhere; `Some(false)` ONLY
    /// when inspection completed strictly without truncation or unsupported encoding/media).
    pub protected_marker_seen: Option<bool>,
    /// `true` ONLY if response headers, encoding, media type, complete body stream, UTF-8, and
    /// strict JSON parsing (depth <= 32, no duplicate keys) all succeeded cleanly.
    pub inspection_complete: bool,
    /// `true` if `Content-Type` or `Content-Encoding` prevented supported JSON inspection.
    pub unsupported_media_type: bool,
    /// `true` if headers/body exceeded bounds, truncated, declared invalid Content-Length, invalid UTF-8,
    /// or malformed/duplicate-key/excessively nested JSON.
    pub truncated_or_malformed: bool,
}

/// Estimates raw HTTP/1 wire header byte length conservatively from parsed `HeaderMap`
/// (`"Name: Value\r\n"` per header plus status-line overhead `64`).
///
/// Note (`UD-07` / `SC-002`): because `reqwest 0.13.5` does not expose `hyper`'s HTTP/1.1
/// `max_header_size`, this acts as a strict post-parse verification on HTTP/1.1 responses while
/// `http1_max_headers(64)` and `http2_max_header_list_size(16384)` enforce wire limits in Hyper/H2.
pub fn estimate_header_bytes(headers: &HeaderMap) -> usize {
    headers
        .iter()
        .map(|(name, value)| name.as_str().len().saturating_add(value.as_bytes().len()))
        .sum()
}

/// Validates HTTP response headers (`count`, `bytes`, `Content-Encoding`, `Content-Type`,
/// and `Content-Length`) before body parsing.
pub fn inspect_response_headers(
    headers: &HeaderMap,
    max_header_count: usize,
    max_header_bytes: usize,
    max_body_bytes: usize,
) -> HeaderInspectionOutcome {
    if headers.len() > max_header_count || estimate_header_bytes(headers) > max_header_bytes {
        return HeaderInspectionOutcome::HeaderBudgetExceeded;
    }

    if !is_supported_content_encoding(headers) {
        return HeaderInspectionOutcome::UnsupportedContentEncoding;
    }

    if !is_supported_json_content_type(headers) {
        return HeaderInspectionOutcome::UnsupportedMediaType;
    }

    if let Some(len) = parse_strict_content_length(headers) {
        if len > max_body_bytes as u64 {
            return HeaderInspectionOutcome::HeaderBudgetExceeded;
        }
        return HeaderInspectionOutcome::SupportedJson {
            declared_content_length: Some(len),
        };
    }

    HeaderInspectionOutcome::SupportedJson {
        declared_content_length: None,
    }
}

/// Validates all `Content-Encoding` header values (multiple values cannot hide `gzip` behind `identity`).
pub fn is_supported_content_encoding(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(CONTENT_ENCODING).iter();
    let Some(first) = values.next() else {
        return true;
    };
    std::iter::once(first)
        .chain(values)
        .all(|raw| match raw.to_str() {
            Ok(s) => {
                let trimmed = s.trim();
                !trimmed.is_empty() && trimmed.eq_ignore_ascii_case("identity")
            }
            Err(_) => false,
        })
}

/// Validates that `Content-Type` has a single consistent value of `application/json` or `application/*+json`.
pub fn is_supported_json_content_type(headers: &HeaderMap) -> bool {
    let mut iter = headers.get_all(CONTENT_TYPE).iter();
    let Some(first) = iter.next() else {
        return false;
    };
    if iter.next().is_some() {
        return false;
    }
    let Ok(ct) = first.to_str() else {
        return false;
    };
    let media_type = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media_type == "application/json"
        || (media_type.starts_with("application/") && media_type.ends_with("+json"))
}

/// Parses `Content-Length` rejecting invalid, negative, or conflicting multi-header `Content-Length` values.
pub fn parse_strict_content_length(headers: &HeaderMap) -> Option<u64> {
    let mut iter = headers.get_all(CONTENT_LENGTH).iter();
    let first = iter.next()?.to_str().ok()?.trim().parse::<u64>().ok()?;
    for extra in iter {
        let Ok(s) = extra.to_str() else {
            return None;
        };
        if s.trim().parse::<u64>().ok()? != first {
            return None;
        }
    }
    Some(first)
}

/// Inspects a **complete** supported positive-control JSON body (`owner_control` / `challenger_control`).
pub fn inspect_positive_control_body(
    status: u16,
    body: &[u8],
    expected: &PositiveControl,
) -> InspectedResponse {
    if body.len() > MAX_RESPONSE_BODY_BYTES {
        return incomplete_truncated();
    }
    let Ok(value) = parse_strict_json_value(body, MAX_RESPONSE_BODY_BYTES) else {
        return incomplete_truncated();
    };
    let matched = status == expected.status
        && extract_json_pointer_string(&value, &expected.pointer) == Some(expected.value.as_str());
    InspectedResponse {
        control_ok: Some(matched),
        denial_match: None,
        protected_marker_seen: None,
        inspection_complete: true,
        unsupported_media_type: false,
        truncated_or_malformed: false,
    }
}

/// Inspects a **complete** supported negative-probe (`P3`) response body for denial contract and
/// configured synthetic protected markers across all nested objects, arrays, and strings.
pub fn inspect_denial_and_markers_body(
    status: u16,
    body: &[u8],
    denial: &DenialContract,
    markers: &[SyntheticMarker],
) -> InspectedResponse {
    if body.len() > MAX_RESPONSE_BODY_BYTES {
        return incomplete_truncated();
    }
    let Ok(value) = parse_strict_json_value(body, MAX_RESPONSE_BODY_BYTES) else {
        return incomplete_truncated();
    };

    let marker_seen = contains_any_protected_marker(&value, markers);
    let denial_match = status == denial.status.as_u16()
        && extract_json_pointer_string(&value, &denial.code_pointer)
            == Some(denial.code_value.as_str());

    InspectedResponse {
        control_ok: None,
        denial_match: Some(denial_match),
        protected_marker_seen: Some(marker_seen),
        inspection_complete: true,
        unsupported_media_type: false,
        truncated_or_malformed: false,
    }
}

/// Inspects a bounded header + optional body tuple directly without network I/O (pure entry point
/// suitable for fuzzing, property testing, and offline regression verification).
pub fn inspect_bounded_probe_payload(
    headers: &HeaderMap,
    body_result: Result<&[u8], BodyReadFailure>,
    positive_control: Option<&PositiveControl>,
    denial_contract: Option<(&DenialContract, &[SyntheticMarker], u16)>,
) -> InspectedResponse {
    match inspect_response_headers(
        headers,
        MAX_RESPONSE_HEADER_COUNT,
        MAX_RESPONSE_HEADER_BYTES,
        MAX_RESPONSE_BODY_BYTES,
    ) {
        HeaderInspectionOutcome::HeaderBudgetExceeded => incomplete_truncated(),
        HeaderInspectionOutcome::UnsupportedContentEncoding
        | HeaderInspectionOutcome::UnsupportedMediaType => incomplete_unsupported_media(),
        HeaderInspectionOutcome::SupportedJson {
            declared_content_length,
        } => {
            let Ok(bytes) = body_result else {
                return incomplete_truncated();
            };
            if let Some(expected_len) = declared_content_length {
                if bytes.len() as u64 != expected_len {
                    return incomplete_truncated();
                }
            }
            if let Some(control) = positive_control {
                return inspect_positive_control_body(control.status, bytes, control);
            }
            if let Some((denial, markers, status)) = denial_contract {
                return inspect_denial_and_markers_body(status, bytes, denial, markers);
            }
            // No contract specified -> inspect strict JSON completeness conservatively.
            match parse_strict_json_value(bytes, MAX_RESPONSE_BODY_BYTES) {
                Ok(val) => {
                    let _: &Value = &val;
                    InspectedResponse {
                        control_ok: None,
                        denial_match: None,
                        protected_marker_seen: None,
                        inspection_complete: true,
                        unsupported_media_type: false,
                        truncated_or_malformed: false,
                    }
                }
                Err(_) => incomplete_truncated(),
            }
        }
    }
}

/// Classifies why streaming body consumption stopped early before full inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyReadFailure {
    /// Body bytes consumed exceeded `MAX_RESPONSE_BODY_BYTES`.
    OversizedBody,
    /// Declared `Content-Length` exceeded cap or mismatched consumed bytes.
    InconsistentContentLength,
    /// Socket/stream closed unexpectedly or returned IO error before EOF.
    StreamInterrupted,
    /// Shared execution deadline or per-probe timeout elapsed while streaming.
    TimedOut,
}

/// Sanitized incomplete observation result when response headers or body were truncated/malformed.
pub fn incomplete_truncated() -> InspectedResponse {
    InspectedResponse {
        control_ok: None,
        denial_match: None,
        protected_marker_seen: None,
        inspection_complete: false,
        unsupported_media_type: false,
        truncated_or_malformed: true,
    }
}

/// Sanitized incomplete observation result when response headers had unsupported encoding/media.
pub fn incomplete_unsupported_media() -> InspectedResponse {
    InspectedResponse {
        control_ok: None,
        denial_match: None,
        protected_marker_seen: None,
        inspection_complete: false,
        unsupported_media_type: true,
        truncated_or_malformed: false,
    }
}

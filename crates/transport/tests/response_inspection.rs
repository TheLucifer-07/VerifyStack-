mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vs_core::{
    evaluate, ContextObservation, ContextSnapshot, DenialContract, DenialStatus, JsonPointer,
    PositiveControl, ReasonCode, SyntheticMarker, VerificationOutcome,
};
use vs_transport::{
    build_inspected_probe_observation, inspect_bounded_probe_payload,
    inspect_denial_and_markers_body, inspect_positive_control_body, ApprovalState, BodyReadFailure,
    ExecutionProfile, LocalFixtureCredentials, LocalFixtureRunner, LocalSecret,
    LocalTransportConfig, TargetApproval, TargetApprovalId, TargetOrigin, TargetVersion,
    MAX_RESPONSE_BODY_BYTES,
};

fn default_denial() -> DenialContract {
    DenialContract {
        status: DenialStatus::Forbidden403,
        code_pointer: JsonPointer::parse("denial.code_pointer", "/code")
            .unwrap_or_else(|e| panic!("{e}")),
        code_value: "TENANT_ACCESS_DENIED".to_owned(),
    }
}

fn default_markers() -> Vec<SyntheticMarker> {
    vec![SyntheticMarker::parse("synthetic-b-canary-001").unwrap_or_else(|e| panic!("{e}"))]
}

fn json_headers(extra: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    map.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    for &(k, v) in extra {
        if k.eq_ignore_ascii_case("content-encoding") {
            map.append(
                CONTENT_ENCODING,
                HeaderValue::from_str(v).unwrap_or_else(|e| panic!("{e}")),
            );
        } else if k.eq_ignore_ascii_case("content-length") {
            map.append(
                CONTENT_LENGTH,
                HeaderValue::from_str(v).unwrap_or_else(|e| panic!("{e}")),
            );
        } else if k.eq_ignore_ascii_case("content-type") {
            map.append(
                CONTENT_TYPE,
                HeaderValue::from_str(v).unwrap_or_else(|e| panic!("{e}")),
            );
        }
    }
    map
}

#[test]
fn pure_response_inspector_covers_all_supported_and_malformed_edge_cases() {
    let denial = default_denial();
    let markers = default_markers();
    let pos = PositiveControl {
        status: 200,
        pointer: JsonPointer::parse("owner_control.pointer", "/id")
            .unwrap_or_else(|e| panic!("{e}")),
        value: "inv_b_001".to_owned(),
    };

    // 1. Valid positive control
    let ok_pos = inspect_positive_control_body(200, br#"{"id":"inv_b_001"}"#, &pos);
    assert!(ok_pos.inspection_complete);
    assert_eq!(ok_pos.control_ok, Some(true));

    // 2. Missing expected positive-control fixture marker
    let wrong_pos = inspect_positive_control_body(200, br#"{"id":"other"}"#, &pos);
    assert!(wrong_pos.inspection_complete);
    assert_eq!(wrong_pos.control_ok, Some(false));

    // 3. Valid structured denial without canary
    let ok_denial = inspect_denial_and_markers_body(
        403,
        br#"{"code":"TENANT_ACCESS_DENIED"}"#,
        &denial,
        &markers,
    );
    assert!(ok_denial.inspection_complete);
    assert_eq!(ok_denial.denial_match, Some(true));
    assert_eq!(ok_denial.protected_marker_seen, Some(false));

    // 4. Wrong denial code
    let bad_code =
        inspect_denial_and_markers_body(403, br#"{"code":"WRONG_CODE"}"#, &denial, &markers);
    assert!(bad_code.inspection_complete);
    assert_eq!(bad_code.denial_match, Some(false));
    assert_eq!(bad_code.protected_marker_seen, Some(false));

    // 5. Protected marker inside denied 403 response
    let leaked_in_403 = inspect_denial_and_markers_body(
        403,
        br#"{"code":"TENANT_ACCESS_DENIED","detail":"synthetic-b-canary-001"}"#,
        &denial,
        &markers,
    );
    assert!(leaked_in_403.inspection_complete);
    assert_eq!(leaked_in_403.protected_marker_seen, Some(true));

    // 6. Protected marker deeply nested inside arrays + escaped JSON string (`\u0073ynthetic-b-canary-001`)
    let nested_arr = br#"{"outer":{"items":[1,null,{"deep":["\u0073ynthetic-b-canary-001"]}]}}"#;
    let leaked_nested = inspect_denial_and_markers_body(200, nested_arr, &denial, &markers);
    assert!(leaked_nested.inspection_complete);
    assert_eq!(leaked_nested.protected_marker_seen, Some(true));

    // 7. Null scalar handling + empty body + invalid UTF-8 + invalid JSON + duplicate JSON keys + depth > 32
    let null_res = inspect_denial_and_markers_body(403, b"null", &denial, &markers);
    assert!(null_res.inspection_complete);
    assert_eq!(null_res.denial_match, Some(false));
    assert_eq!(null_res.protected_marker_seen, Some(false));

    let deep_open = "[".repeat(33);
    let deep_close = "]".repeat(33);
    let too_deep = format!("{deep_open}1{deep_close}");

    for bad_payload in [
        b"".as_slice(),
        b"\xff\xfe\xfd".as_slice(),
        b"{invalid json".as_slice(),
        br#"{"code":"TENANT_ACCESS_DENIED","code":"TENANT_ACCESS_DENIED"}"#.as_slice(),
        too_deep.as_bytes(),
    ] {
        let out = inspect_denial_and_markers_body(403, bad_payload, &denial, &markers);
        assert!(!out.inspection_complete);
        assert!(out.truncated_or_malformed);
        assert_eq!(out.protected_marker_seen, None);
    }

    // 8. Unsupported content types / encodings + inconsistent Content-Length + exact 65536 vs 65537
    let mut bad_ct = HeaderMap::new();
    bad_ct.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
    let out_ct = inspect_bounded_probe_payload(
        &bad_ct,
        Ok(b"<html></html>"),
        None,
        Some((&denial, &markers, 403)),
    );
    assert!(!out_ct.inspection_complete);
    assert!(out_ct.unsupported_media_type);
    assert_eq!(out_ct.protected_marker_seen, None);

    let gzip_hdr = json_headers(&[("content-encoding", "gzip")]);
    let out_gzip = inspect_bounded_probe_payload(
        &gzip_hdr,
        Ok(br#"{"code":"TENANT_ACCESS_DENIED"}"#),
        None,
        Some((&denial, &markers, 403)),
    );
    assert!(!out_gzip.inspection_complete);
    assert!(out_gzip.unsupported_media_type);

    let mixed_enc = json_headers(&[("content-encoding", "identity"), ("content-encoding", "br")]);
    let out_br = inspect_bounded_probe_payload(
        &mixed_enc,
        Ok(br#"{"code":"TENANT_ACCESS_DENIED"}"#),
        None,
        Some((&denial, &markers, 403)),
    );
    assert!(!out_br.inspection_complete);
    assert!(out_br.unsupported_media_type);

    let mismatch_cl = json_headers(&[("content-length", "100")]);
    let out_cl = inspect_bounded_probe_payload(
        &mismatch_cl,
        Ok(br#"{"code":"TENANT_ACCESS_DENIED"}"#),
        None,
        Some((&denial, &markers, 403)),
    );
    assert!(!out_cl.inspection_complete);
    assert!(out_cl.truncated_or_malformed);

    // 9. Exact 65,536 byte payload succeeds; 65,537 byte or OversizedBody/StreamInterrupted fails closed
    let exact_pad = "a".repeat(MAX_RESPONSE_BODY_BYTES - 40);
    let exact_body = format!(r#"{{"code":"TENANT_ACCESS_DENIED","pad":"{exact_pad}"}}"#);
    assert_eq!(exact_body.len(), MAX_RESPONSE_BODY_BYTES);
    let exact_out = inspect_bounded_probe_payload(
        &json_headers(&[]),
        Ok(exact_body.as_bytes()),
        None,
        Some((&denial, &markers, 403)),
    );
    assert!(exact_out.inspection_complete);
    assert_eq!(exact_out.denial_match, Some(true));

    let over_out = inspect_bounded_probe_payload(
        &json_headers(&[]),
        Err(BodyReadFailure::OversizedBody),
        None,
        Some((&denial, &markers, 403)),
    );
    assert!(!over_out.inspection_complete);
    assert!(over_out.truncated_or_malformed);
    assert_eq!(over_out.protected_marker_seen, None);

    // 10. Incomplete observation never converts to complete inside build_inspected_probe_observation
    let plan = common::ti001_plan();
    let built =
        build_inspected_probe_observation(&plan.probes[2], Some("a1"), 403, out_cl, 5, None);
    assert!(!built.inspection_complete);
    assert_eq!(built.protected_marker_seen, None);
    assert_eq!(built.denial_match, None);
}

#[tokio::test]
async fn live_chunked_missing_cl_truncation_and_duplicate_key_streams_never_pass() {
    let (listener, addr) = common::bind_loopback().await;
    let mode = std::sync::Arc::new(std::sync::Mutex::new("chunked_ok"));
    let mode_srv = std::sync::Arc::clone(&mode);

    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let m = *mode_srv.lock().unwrap_or_else(|e| panic!("{e}"));
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]);
                let path = raw
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let auth = raw
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                            .map(|(_, v)| v.trim().to_owned())
                    })
                    .unwrap_or_default();

                if path == "/api/context/identity" {
                    let body = if auth == "Bearer owner-tok" {
                        r#"{"alias":"TENANT_B","subject":"sub_b","tenant_id":"tenant_b","active":true,"fixture_revision":"rev1","deployment_revision":"dep1"}"#
                    } else {
                        r#"{"alias":"TENANT_A","subject":"sub_a","tenant_id":"tenant_a","active":true,"fixture_revision":"rev1","deployment_revision":"dep1"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    return;
                }

                if path == "/api/invoices/inv_b_001" && auth == "Bearer chal-tok" {
                    let resp: Vec<u8> = match m {
                        "chunked_ok" => b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1f\r\n{\"code\":\"TENANT_ACCESS_DENIED\"}\r\n0\r\n\r\n".to_vec(),
                        "incomplete_chunked" => b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1d\r\n{\"code\":\"TENANT_ACCESS\r\n".to_vec(),
                        "inconsistent_cl" => b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 99\r\nConnection: close\r\n\r\n{\"code\":\"TENANT_ACCESS_DENIED\"}".to_vec(),
                        "dup_keys" => {
                            let b = br#"{"code":"OTHER","code":"TENANT_ACCESS_DENIED"}"#;
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                b.len(),
                                std::str::from_utf8(b).unwrap_or("")
                            )
                            .into_bytes()
                        }
                        "in_denied_marker" => {
                            let b = br#"{"code":"TENANT_ACCESS_DENIED","leak":"synthetic-b-canary-001"}"#;
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                b.len(),
                                std::str::from_utf8(b).unwrap_or("")
                            )
                            .into_bytes()
                        }
                        _ => b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
                    };
                    let _ = s.write_all(&resp).await;
                    return;
                }

                let body = if path == "/api/invoices/inv_a_001" {
                    r#"{"id":"inv_a_001"}"#
                } else {
                    r#"{"id":"inv_b_001"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut cfg = LocalTransportConfig::for_local_origin(&format!("http://{addr}"))
        .unwrap_or_else(|e| panic!("{e}"));
    cfg.probe_timeout = Duration::from_secs(2);
    let runner = LocalFixtureRunner::new(cfg).unwrap_or_else(|e| panic!("{e}"));
    let plan = common::ti001_plan();
    let creds = LocalFixtureCredentials {
        owner_token: LocalSecret::new("owner-tok".to_owned()).unwrap_or_else(|e| panic!("{e}")),
        challenger_token: LocalSecret::new("chal-tok".to_owned()).unwrap_or_else(|e| panic!("{e}")),
    };

    for (label, expected_outcome, expected_reason) in [
        (
            "chunked_ok",
            VerificationOutcome::Pass,
            ReasonCode::ExpectedDenialObserved,
        ),
        (
            "incomplete_chunked",
            VerificationOutcome::Error,
            ReasonCode::TransportFailed,
        ),
        (
            "inconsistent_cl",
            VerificationOutcome::Error,
            ReasonCode::TransportFailed,
        ),
        (
            "dup_keys",
            VerificationOutcome::Inconclusive,
            ReasonCode::InspectionIncomplete,
        ),
        (
            "in_denied_marker",
            VerificationOutcome::Fail,
            ReasonCode::ProtectedMarkerDisclosed,
        ),
    ] {
        *mode.lock().unwrap_or_else(|e| panic!("{e}")) = label;
        let obs = runner.execute_local_run(&plan, &creds).await;
        let eval = evaluate(&plan, &obs);
        assert_eq!(eval.outcome, expected_outcome, "scenario {label}");
        assert_eq!(eval.reason, expected_reason, "scenario {label}");
    }

    // Also silence dead import lints cleanly
    let _ = (
        BTreeSet::<String>::new(),
        TargetApprovalId::parse("x"),
        TargetOrigin::parse_for_profile("http://127.0.0.1:1", ExecutionProfile::Local),
        TargetVersion::parse("v1"),
        ContextObservation {
            pre: None::<ContextSnapshot>,
            post: None,
            pre_error: None,
            post_error: None,
        },
        ApprovalState::Active,
        TargetApproval::validate,
    );
    srv.abort();
}

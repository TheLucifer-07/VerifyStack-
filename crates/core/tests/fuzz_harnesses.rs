use vs_core::{
    contains_any_protected_marker, evaluate, extract_json_pointer_string, parse_strict_json_value,
    ExecutionPlan, JsonPointer, RelativePath, RunObservations, SyntheticMarker,
    TenantIsolationRule, VerificationOutcome, MAX_RULE_BYTES,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn mutate_slice(&mut self, corpus: &[&[u8]], max_len: usize) -> Vec<u8> {
        let idx = self.gen_range(corpus.len());
        self.mutate_bytes(corpus[idx], max_len)
    }

    fn mutate_str_slice(&mut self, corpus: &[&str], max_len: usize) -> Vec<u8> {
        let idx = self.gen_range(corpus.len());
        self.mutate_bytes(corpus[idx].as_bytes(), max_len)
    }

    fn mutate_bytes(&mut self, seed: &[u8], max_len: usize) -> Vec<u8> {
        let mut out = seed.to_vec();
        let ops = 1 + self.gen_range(8);
        for _ in 0..ops {
            if out.is_empty() || self.gen_range(4) == 0 {
                let len = (self.next_u64() as usize) % max_len.min(1024);
                let mut v = Vec::with_capacity(len);
                for _ in 0..len {
                    v.push((self.next_u64() & 0xff) as u8);
                }
                return v;
            }
            match self.gen_range(4) {
                0 => {
                    let idx = self.gen_range(out.len());
                    out[idx] ^= (self.next_u64() & 0xff) as u8;
                }
                1 if out.len() < max_len => {
                    let idx = self.gen_range(out.len() + 1);
                    let byte = match self.gen_range(6) {
                        0 => b'"',
                        1 => b'\\',
                        2 => b'{',
                        3 => b'}',
                        4 => b'/',
                        _ => (self.next_u64() & 0xff) as u8,
                    };
                    out.insert(idx, byte);
                }
                2 if !out.is_empty() => {
                    let idx = self.gen_range(out.len());
                    out.remove(idx);
                }
                _ => {
                    let start = self.gen_range(out.len());
                    let end = start + self.gen_range(out.len() - start + 1);
                    out.drain(start..end);
                }
            }
        }
        out
    }
}

#[test]
fn fuzz_rule_parser_bounded_deterministic() {
    let corpus: [&[u8]; 4] = [
        include_bytes!("../../../rules/TI-001.json"),
        include_bytes!("../../../fixtures/rules/valid_404_denial.json"),
        include_bytes!("../../../fixtures/rules/invalid_duplicate_key.json"),
        br#"{"schema_version":2,"kind":"tenant_isolation_get"}"#,
    ];
    let mut rng = SplitMix64(0x5EED_F001_2026_0001);
    for _iter in 0..10_000 {
        let mutated = rng.mutate_slice(&corpus, MAX_RULE_BYTES + 256);
        let _ = TenantIsolationRule::from_json_bytes(&mutated);
    }
}

#[test]
fn fuzz_relative_path_pointer_and_marker_bounded_deterministic() {
    let path_seeds = [
        "/api/invoices/inv_b_001",
        "http://127.0.0.1/a",
        "/api/../secret",
        "/api/%2e%2e",
        "//evil",
    ];
    let pointer_seeds = [
        "/id",
        "/data/0/code",
        "/~0/~1",
        "/~2bad",
        "/arr/+0",
        "relative",
    ];
    let marker_seeds = [
        "synthetic-b-canary-001",
        "   ",
        "m\nline",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ];

    let mut rng = SplitMix64(0x5EED_F002_2026_0002);
    for _ in 0..10_000 {
        let p_raw = rng.mutate_str_slice(&path_seeds, 600);
        if let Ok(s) = std::str::from_utf8(&p_raw) {
            let _ = RelativePath::parse("fuzz_path", s);
        }
        let ptr_raw = rng.mutate_str_slice(&pointer_seeds, 160);
        if let Ok(s) = std::str::from_utf8(&ptr_raw) {
            let _ = JsonPointer::parse("fuzz_pointer", s);
        }
        let m_raw = rng.mutate_str_slice(&marker_seeds, 160);
        if let Ok(s) = std::str::from_utf8(&m_raw) {
            let _ = SyntheticMarker::parse(s);
        }
    }
}

#[test]
fn fuzz_observation_deserialization_and_evaluation_bounded_deterministic() {
    let rule = match TenantIsolationRule::from_json_str(include_str!("../../../rules/TI-001.json"))
    {
        Ok(r) => r,
        Err(err) => panic!("TI-001 parse failed: {err}"),
    };
    let plan = match ExecutionPlan::from_rule(&rule) {
        Ok(p) => p,
        Err(err) => panic!("TI-001 plan failed: {err}"),
    };
    let obs_seed = br#"{"attempt_id":"att-1","context":{"pre":null,"post":null,"pre_error":null,"post_error":null},"probes":[],"execution_error":null}"#;

    let mut rng = SplitMix64(0x5EED_F003_2026_0003);
    for _ in 0..5_000 {
        let candidate = rng.mutate_bytes(obs_seed, 4096);
        if let Ok(obs) = serde_json::from_slice::<RunObservations>(&candidate) {
            let res = evaluate(&plan, &obs);
            if res.outcome != VerificationOutcome::Pass {
                assert!(res.blocks_release);
            }
        }
    }
}

#[test]
fn fuzz_response_json_inspection_bounded_deterministic() {
    let pointer = match JsonPointer::parse("code_pointer", "/nested/0/code") {
        Ok(p) => p,
        Err(err) => panic!("pointer failed: {err}"),
    };
    let marker = match SyntheticMarker::parse("synthetic-b-canary-001") {
        Ok(m) => m,
        Err(err) => panic!("marker failed: {err}"),
    };
    let seeds: [&[u8]; 3] = [
        br#"{"nested":[{"code":"TENANT_ACCESS_DENIED","leak":"synthetic-b-canary-001"}]}"#,
        br#"{"nested":{"\u0061":1,"a":2}}"#,
        br#"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]"#,
    ];

    let mut rng = SplitMix64(0x5EED_F004_2026_0004);
    for _ in 0..10_000 {
        let raw = rng.mutate_slice(&seeds, 66 * 1024);
        if let Ok(val) = parse_strict_json_value(&raw, 64 * 1024) {
            let _ = extract_json_pointer_string(&val, &pointer);
            let _ = contains_any_protected_marker(&val, std::slice::from_ref(&marker));
        }
    }
}

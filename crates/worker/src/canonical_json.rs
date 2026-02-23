// SPDX-License-Identifier: MIT

use serde::Serialize;

pub(crate) fn canonical_json_bytes<T: Serialize>(value: &T) -> Vec<u8> {
    let v = serde_json::to_value(value).unwrap_or(serde_json::Value::Null);
    let canon = canonicalize_json(v);
    serde_json::to_vec(&canon).unwrap_or_default()
}

fn canonicalize_json(v: serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<String> = map.keys().cloned().collect();
            keys.sort();
            let mut out = serde_json::Map::new();
            for k in keys {
                if let Some(v) = map.get(&k) {
                    out.insert(k, canonicalize_json(v.clone()));
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.into_iter().map(canonicalize_json).collect())
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use base64::Engine as _;
    use proptest::prelude::*;
    use proptest::strategy::ValueTree as _;
    use proptest::test_runner::{Config as PropConfig, RngAlgorithm, TestRng, TestRunner};
    use serde::{Deserialize, Serialize};
    use serde_json::{Number, Value};

    fn json_value_strategy() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            // Keep strings reasonably small so tests stay fast and readable.
            ".{0,32}".prop_map(Value::String),
            any::<i64>().prop_map(|n| Value::Number(Number::from(n))),
            any::<u64>().prop_map(|n| Value::Number(Number::from(n))),
        ];

        leaf.prop_recursive(
            4,  // depth
            64, // max total nodes
            8,  // max items per collection
            |inner| {
                let arr = prop::collection::vec(inner.clone(), 0..8).prop_map(Value::Array);
                let obj = prop::collection::vec((".{0,16}", inner), 0..8).prop_map(|pairs| {
                    let mut out = serde_json::Map::new();
                    for (k, v) in pairs {
                        out.insert(k, v);
                    }
                    Value::Object(out)
                });
                prop_oneof![arr, obj]
            },
        )
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct FixtureCase {
        value: Value,
        canonical_b64: String,
    }

    fn generate_fixture_cases(cases: u32) -> Vec<FixtureCase> {
        let strategy = json_value_strategy();
        let config = PropConfig {
            cases,
            ..PropConfig::default()
        };
        // Fixed seed to keep the fixture deterministic across runs.
        let seed: [u8; 32] = [0x42; 32];
        let mut runner =
            TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed));

        let mut out: Vec<FixtureCase> = Vec::with_capacity(cases as usize);
        for _ in 0..cases {
            let tree = strategy
                .new_tree(&mut runner)
                .expect("fixture generation must not fail");
            let value = tree.current();
            let canon = canonical_json_bytes(&value);
            let canonical_b64 = base64::engine::general_purpose::STANDARD.encode(canon);
            out.push(FixtureCase {
                value,
                canonical_b64,
            });
        }
        out
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, .. ProptestConfig::default() })]

        #[test]
        fn canonical_json_is_idempotent(v in json_value_strategy()) {
            let b1 = canonical_json_bytes(&v);
            let parsed: Value = serde_json::from_slice(&b1).expect("canonical output must be valid JSON");
            let b2 = canonical_json_bytes(&parsed);
            prop_assert_eq!(b1, b2);
        }
    }

    #[test]
    fn canonical_json_vectors_match_fixture() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../cli/tests/fixtures/canonical_json_vectors.jsonl");
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()));
        for (idx, line) in raw.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let doc: Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("fixture parse idx={idx}: {e}"));
            let value = doc
                .get("value")
                .unwrap_or_else(|| panic!("fixture missing 'value' idx={idx}"));
            let expected_b64 = doc
                .get("canonical_b64")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| panic!("fixture missing canonical_b64 idx={idx}"));
            let got = canonical_json_bytes(value);
            let got_b64 = base64::engine::general_purpose::STANDARD.encode(got);
            assert_eq!(got_b64, expected_b64, "fixture mismatch idx={idx}");
        }
    }

    #[test]
    fn canonical_json_cases_match_fixture() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../cli/tests/fixtures/canonical_json_cases.json");
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()));
        let fixture: Vec<FixtureCase> = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("parse fixture {}: {e}", path.display()));
        let generated = generate_fixture_cases(fixture.len().try_into().unwrap_or(0));
        assert_eq!(fixture.len(), generated.len());
        for (idx, (a, b)) in fixture.iter().zip(generated.iter()).enumerate() {
            assert_eq!(a.value, b.value, "fixture value mismatch idx={idx}");
            assert_eq!(
                a.canonical_b64, b.canonical_b64,
                "fixture canonical mismatch idx={idx}"
            );
        }
    }

    #[test]
    #[ignore]
    fn dump_canonical_json_cases_fixture() {
        let cases = generate_fixture_cases(64);
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../cli/tests/fixtures/canonical_json_cases.json");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let raw = serde_json::to_string_pretty(&cases).expect("fixture encoding must succeed");
        std::fs::write(&path, raw + "\n").expect("write fixture");
    }
}

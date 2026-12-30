use assertledger_engine::bunfig::designated_bun_config;
use assertledger_engine::common::{compare_ordinal, portable_path_key};
use assertledger_engine::js_tokens::{scan_javascript_tokens, scan_javascript_tokens_utf16};
use assertledger_engine::test_closure::{
    TestClosureInput, TestClosureResult, UnboundedClosureEdge, bun_test_preloads,
    compute_test_closure, expand_included_paths, init_javascript_module_specifiers,
    scan_module_specifiers,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;

fn oracle_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("edge-oracles")
        .join(name)
}

fn assert_traps(ids: &[String], required: &[&str]) {
    let unique: HashSet<&str> = ids.iter().map(String::as_str).collect();
    assert_eq!(unique.len(), ids.len(), "duplicate oracle case ids");
    let missing: Vec<&&str> = required
        .iter()
        .filter(|id| !unique.contains(**id))
        .collect();
    assert!(missing.is_empty(), "missing required traps: {missing:?}");
}

// ---------------------------------------------------------------------------
// Minimal lossless UTF-16 JSON value parser so lone surrogates like `\ud800`
// in `tests/edge-oracles/javascript-tokens.json` parse faithfully to Vec<u16>.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Json16 {
    Null,
    Bool,
    Number(i64),
    Str(Vec<u16>),
    Array(Vec<Json16>),
    Object(Vec<(Vec<u16>, Json16)>),
}

impl Json16 {
    fn as_object(&self) -> Option<&[(Vec<u16>, Json16)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&Json16> {
        let key_u16: Vec<u16> = key.encode_utf16().collect();
        self.as_object()?
            .iter()
            .find(|(k, _)| k == &key_u16)
            .map(|(_, v)| v)
    }

    fn as_array(&self) -> Option<&[Json16]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    fn as_u16_slice(&self) -> Option<&[u16]> {
        match self {
            Self::Str(u) => Some(u),
            _ => None,
        }
    }

    fn as_utf8_string(&self) -> Option<String> {
        String::from_utf16(self.as_u16_slice()?).ok()
    }

    fn as_usize(&self) -> Option<usize> {
        match self {
            Self::Number(n) => usize::try_from(*n).ok(),
            _ => None,
        }
    }
}

struct Json16Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Json16Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<Json16, String> {
        self.skip_ws();
        match self.bytes.get(self.pos) {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(Json16::Str),
            Some(b't') => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
                    self.pos += 4;
                    Ok(Json16::Bool)
                } else {
                    Err(format!("invalid literal at {}", self.pos))
                }
            }
            Some(b'f') => {
                if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
                    self.pos += 5;
                    Ok(Json16::Bool)
                } else {
                    Err(format!("invalid literal at {}", self.pos))
                }
            }
            Some(b'n') => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                    self.pos += 4;
                    Ok(Json16::Null)
                } else {
                    Err(format!("invalid literal at {}", self.pos))
                }
            }
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            other => Err(format!("unexpected byte {other:?} at {}", self.pos)),
        }
    }

    fn parse_object(&mut self) -> Result<Json16, String> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(Json16::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json16::Object(entries));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<Json16, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(Json16::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json16::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<Vec<u16>, String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(format!("expected '\"' at {}", self.pos));
        }
        self.pos += 1;
        let mut out = Vec::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "unterminated escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push(b'"' as u16),
                    b'\\' => out.push(b'\\' as u16),
                    b'/' => out.push(b'/' as u16),
                    b'b' => out.push(0x0008),
                    b'f' => out.push(0x000C),
                    b'n' => out.push(0x000A),
                    b'r' => out.push(0x000D),
                    b't' => out.push(0x0009),
                    b'u' => {
                        let hex = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| "truncated \\u escape".to_string())?;
                        let hex_str = std::str::from_utf8(hex).map_err(|e| e.to_string())?;
                        let code = u16::from_str_radix(hex_str, 16).map_err(|e| e.to_string())?;
                        self.pos += 4;
                        out.push(code);
                    }
                    other => return Err(format!("invalid escape \\{}", other as char)),
                }
            } else {
                let tail = self
                    .bytes
                    .get(self.pos..)
                    .ok_or_else(|| "eof".to_string())?;
                let rest = std::str::from_utf8(tail).map_err(|e| e.to_string())?;
                let ch = rest.chars().next().ok_or_else(|| "eof".to_string())?;
                self.pos += ch.len_utf8();
                let mut buf = [0u16; 2];
                out.extend_from_slice(ch.encode_utf16(&mut buf));
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_number(&mut self) -> Result<Json16, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| "invalid number bounds".to_string())?;
        let s = std::str::from_utf8(slice).map_err(|e| e.to_string())?;
        let n = s.parse::<i64>().map_err(|e| e.to_string())?;
        Ok(Json16::Number(n))
    }
}

const VALUE_KINDS: [&str; 9] = [
    "Identifier",
    "PrivateIdentifier",
    "StringLiteral",
    "NoSubstitutionTemplateLiteral",
    "TemplateHead",
    "TemplateMiddle",
    "TemplateTail",
    "NumericLiteral",
    "BigIntLiteral",
];

#[test]
fn oracle_javascript_tokens_all_18_cases() {
    let raw = std::fs::read_to_string(oracle_path("javascript-tokens.json"))
        .expect("read javascript-tokens.json");
    let root = Json16Parser::new(&raw).parse_value().expect("parse json16");
    let cases = root
        .get("cases")
        .and_then(Json16::as_array)
        .expect("cases array");

    assert_eq!(
        cases.len(),
        18,
        "expected 18 javascript-tokens oracle cases"
    );
    let ids: Vec<String> = cases
        .iter()
        .map(|c| c.get("id").and_then(Json16::as_utf8_string).expect("id"))
        .collect();
    assert_traps(
        &ids,
        &[
            "utf16-astral-positions",
            "bom-skipped-shebang-not",
            "numeric-literal-values",
            "string-escape-values",
            "template-nesting",
            "regex-not-recognized",
            "empty-private-identifier-skipped",
            "conflict-markers-skipped",
        ],
    );

    for case in cases {
        let id = case.get("id").and_then(Json16::as_utf8_string).expect("id");
        let source_units = case
            .get("source")
            .and_then(Json16::as_u16_slice)
            .expect("source");
        let expected_tokens = case
            .get("tokens")
            .and_then(Json16::as_array)
            .expect("tokens");

        let scanned = scan_javascript_tokens_utf16(source_units, &id)
            .unwrap_or_else(|e| panic!("case {id} failed: {e}"));

        assert_eq!(
            scanned.len(),
            expected_tokens.len(),
            "token count mismatch in case {id}: got {scanned:?}"
        );

        for (i, (tok, exp)) in scanned.iter().zip(expected_tokens.iter()).enumerate() {
            let tuple = exp.as_array().expect("token tuple");
            let exp_kind = tuple[0].as_utf8_string().expect("kind");
            let exp_start = tuple[1].as_usize().expect("start");
            let exp_end = tuple[2].as_usize().expect("end");
            let exp_text = tuple[3].as_u16_slice().expect("text");

            assert_eq!(
                tok.kind.as_ts_name(),
                exp_kind,
                "case {id} token #{i} kind mismatch"
            );
            assert_eq!(tok.start, exp_start, "case {id} token #{i} start mismatch");
            assert_eq!(tok.end, exp_end, "case {id} token #{i} end mismatch");
            assert_eq!(tok.text, exp_text, "case {id} token #{i} text mismatch");
            assert_eq!(
                &source_units[exp_start..exp_end],
                exp_text,
                "case {id} token #{i} UTF-16 slice invariant"
            );

            if VALUE_KINDS.contains(&exp_kind.as_str()) {
                assert_eq!(tuple.len(), 5, "case {id} token #{i} expected 5-tuple");
                let exp_value = tuple[4].as_u16_slice().expect("value");
                assert_eq!(
                    tok.value,
                    exp_value,
                    "case {id} token #{i} value mismatch (got {:?}, expected {:?})",
                    String::from_utf16_lossy(&tok.value),
                    String::from_utf16_lossy(exp_value),
                );
            } else {
                assert_eq!(tuple.len(), 4, "case {id} token #{i} expected 4-tuple");
            }
        }

        // Also exercise the UTF-8 entry point on every valid UTF-8 oracle case.
        if let Ok(source_utf8) = String::from_utf16(source_units) {
            let utf8_tokens = scan_javascript_tokens(&source_utf8, &id)
                .unwrap_or_else(|e| panic!("utf8 case {id} failed: {e}"));
            assert_eq!(utf8_tokens.len(), scanned.len());
            for (u8_tok, u16_tok) in utf8_tokens.iter().zip(scanned.iter()) {
                assert_eq!(u8_tok.kind, u16_tok.kind);
                assert_eq!(u8_tok.start, u16_tok.start);
                assert_eq!(u8_tok.end, u16_tok.end);
                assert_eq!(u8_tok.text, String::from_utf16_lossy(&u16_tok.text));
                if VALUE_KINDS.contains(&u8_tok.kind.as_ts_name()) {
                    assert_eq!(u8_tok.value, String::from_utf16_lossy(&u16_tok.value));
                }
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct SpecifierOracleFile {
    cases: Vec<SpecifierOracleCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SpecifierOracleCase {
    id: String,
    source: String,
    specifiers: Vec<String>,
    non_literal: bool,
}

#[test]
fn oracle_module_specifiers_all_16_cases() {
    let raw = std::fs::read_to_string(oracle_path("module-specifiers.json"))
        .expect("read module-specifiers.json");
    let parsed: SpecifierOracleFile =
        serde_json::from_str(&raw).expect("parse module-specifiers.json");

    assert_eq!(
        parsed.cases.len(),
        16,
        "expected 16 module-specifiers oracle cases"
    );
    let ids: Vec<String> = parsed.cases.iter().map(|c| c.id.clone()).collect();
    assert_traps(
        &ids,
        &[
            "dynamic-computed",
            "dynamic-concatenation",
            "mock-module",
            "escaped-specifiers",
            "semicolon-stops-from",
            "regex-hides-import",
        ],
    );

    for case in parsed.cases {
        let scan = scan_module_specifiers(&case.source, Some(&case.id))
            .unwrap_or_else(|e| panic!("specifier case {} failed: {e}", case.id));
        let mut got = scan.specifiers;
        got.sort_by(|a, b| compare_ordinal(a, b));
        assert_eq!(got, case.specifiers, "case {} specifiers mismatch", case.id);
        assert_eq!(
            scan.non_literal, case.non_literal,
            "case {} nonLiteral mismatch",
            case.id
        );
    }
}

#[derive(Debug, Deserialize)]
struct ClosureOracleFile {
    cases: Vec<ClosureOracleCase>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClosureOracleCase {
    id: String,
    files: BTreeMap<String, String>,
    links: Option<Vec<String>>,
    link_targets: Option<BTreeMap<String, String>>,
    roots: Vec<String>,
    runner_modules: Option<BTreeSet<String>>,
    closure: Option<TestClosureResult>,
    refusal: Option<String>,
}

#[test]
fn oracle_test_closure_all_12_cases() {
    let raw =
        std::fs::read_to_string(oracle_path("test-closure.json")).expect("read test-closure.json");
    let parsed: ClosureOracleFile = serde_json::from_str(&raw).expect("parse test-closure.json");

    assert_eq!(
        parsed.cases.len(),
        12,
        "expected 12 test-closure oracle cases"
    );
    let ids: Vec<String> = parsed.cases.iter().map(|c| c.id.clone()).collect();
    assert_traps(
        &ids,
        &[
            "resolution-candidates",
            "path-keys-and-order",
            "unbounded-edges",
            "packages-and-runner-modules",
            "link-followed",
            "package-import-unmatched-refused",
        ],
    );

    for case in parsed.cases {
        let input = TestClosureInput {
            files: case.files.keys().cloned().collect(),
            links: case.links.unwrap_or_default(),
            roots: case.roots,
            link_targets: case.link_targets,
            runner_modules: case.runner_modules,
            directories: None,
        };
        let files_map = case.files;
        let result = compute_test_closure(&input, |file| {
            Ok(files_map
                .get(file)
                .map(|s| vec![s.clone()])
                .unwrap_or_default())
        });

        if let Some(refusal) = case.refusal {
            assert!(
                case.closure.is_none(),
                "case {} has both closure and refusal",
                case.id
            );
            let err = result.expect_err(&format!("case {} expected refusal {refusal}", case.id));
            assert_eq!(err, refusal, "case {} refusal code mismatch", case.id);
        } else {
            let expected = case.closure.expect("expected closure");
            let actual = result.unwrap_or_else(|e| panic!("case {} failed: {e}", case.id));
            assert_eq!(actual, expected, "case {} closure mismatch", case.id);
        }
    }
}

#[test]
fn path_key_final_sigma_and_utf16_sort_order() {
    assert_eq!(
        portable_path_key("ΑΣ/x.ts").expect("sigma before /"),
        "ας/x.ts"
    );
    assert_eq!(
        portable_path_key("ΣΑΣ.ts").expect("sigma before .ts"),
        "σασ.ts"
    );

    // UTF-16 code-unit ordering puts U+1F600 (0xD83D 0xDE00) BEFORE U+FF61 (0xFF61).
    let mut items = vec!["｡.ts", "😀.ts", "z.ts", "ας/x.ts", "café.ts"];
    items.sort_by(|a, b| compare_ordinal(a, b));
    assert_eq!(items, vec!["café.ts", "z.ts", "ας/x.ts", "😀.ts", "｡.ts"]);
}

#[test]
fn designated_bun_config_rewrites_and_refusals() {
    let ours = "/root/node_modules/assertledger/preload.mjs";
    assert_eq!(
        designated_bun_config(None, ours).expect("none"),
        format!("[test]\npreload = [\"{ours}\"]\n")
    );
    assert_eq!(
        designated_bun_config(Some("[test]\npreload = \"./a.ts\"\ntimeout = 5\n"), ours)
            .expect("single string"),
        format!("[test]\npreload = [\"{ours}\", \"./a.ts\"]\ntimeout = 5\n")
    );
    assert_eq!(
        designated_bun_config(
            Some("[install]\nexact = true\n[test]\ncoverage = true\n"),
            ours
        )
        .expect("existing test table"),
        format!("[install]\nexact = true\n[test]\npreload = [\"{ours}\"]\ncoverage = true\n")
    );
    assert_eq!(
        designated_bun_config(Some("[install]\nexact = true\n"), ours).expect("append test table"),
        format!("[install]\nexact = true\n\n[test]\npreload = [\"{ours}\"]\n")
    );
    assert_eq!(
        designated_bun_config(
            Some("[test]\npreload = [\n  \"./a.ts\",\n  './b.ts',\n]\nroot = \".\"\n"),
            ours
        )
        .expect("multiline array"),
        format!("[test]\npreload = [\"{ours}\", \"./a.ts\", \"./b.ts\"]\nroot = \".\"\n")
    );
    assert_eq!(
        designated_bun_config(Some("preload = [\"./run.ts\"]\n"), ours).expect("top-level preload"),
        format!("preload = [\"./run.ts\"]\n\n[test]\npreload = [\"{ours}\"]\n")
    );

    for bad in [
        "test.preload = [\"./a.ts\"]\n",
        "test = { preload = [\"./a.ts\"] }\n",
        "[test]\n\"preload\" = [\"./a.ts\"]\n",
        "[test]\npreload = [\"./a.ts\"]\npreload = [\"./b.ts\"]\n",
        "[test]\npreload = [\n  \"./a.ts\", # comment\n]\n",
        "[test]\npreload = ./a.ts\n",
        "[test]\n[test]\n",
    ] {
        let err = designated_bun_config(Some(bad), ours)
            .expect_err(&format!("expected refusal for {bad:?}"));
        assert_eq!(err, "BUNFIG_TEST_PRELOAD_UNSUPPORTED");
    }

    for first in ["test", "\"test\"", "'test'"] {
        for second in ["preload", "\"preload\"", "'preload'"] {
            let src = format!("{first}.{second} = [\"./setup.ts\"]\n");
            let err = designated_bun_config(Some(&src), "./ours.mjs")
                .expect_err(&format!("expected refusal for {src:?}"));
            assert_eq!(err, "BUNFIG_TEST_PRELOAD_UNSUPPORTED");
        }
    }
}

#[test]
fn bun_test_preloads_supported_and_unreadable() {
    assert_eq!(
        bun_test_preloads("preload = [\"./top.ts\"]\n[test]\npreload = [\n \"./setup.ts\",\n]\n"),
        Some(vec!["./setup.ts".to_string()])
    );
    assert_eq!(
        bun_test_preloads("[test]\npreload = './single.ts'\n"),
        Some(vec!["./single.ts".to_string()])
    );
    assert_eq!(bun_test_preloads("[install]\nexact = true\n"), Some(vec![]));
    assert_eq!(bun_test_preloads("test.preload = [\"./bad.ts\"]\n"), None);
    assert_eq!(bun_test_preloads("[test]\npreload = ./bare.ts\n"), None);
}

#[test]
fn init_javascript_module_specifiers_string_literal_only() {
    let source = concat!(
        "import a from \"a\";\n",
        "import \"b\";\n",
        "import(`template-ignored`);\n",
        "import(\"c\" + x);\n",
        "require(\"d\");\n",
        "require(`template-ignored-2`);\n",
        "obj.require(\"member-ignored\");\n",
        "mock.module(\"mock-ignored\", () => ({}));\n",
        "export * from \"e\";\n",
        "export { x }; from \"after-semi\";\n",
    );
    let specs = init_javascript_module_specifiers(source, "sample.ts").expect("init scan");
    assert_eq!(specs, vec!["a", "b", "c", "d", "e"]);
}

#[test]
fn closure_snapshot_regressions() {
    // 1. Unrelated optional compiler config with unavailable extends does not refuse.
    let mut files = BTreeMap::from([
        ("test.ts".to_string(), "export {};".to_string()),
        (
            "optional/tsconfig.json".to_string(),
            "{\"extends\":\"@optional/missing/tsconfig.json\"}".to_string(),
        ),
    ]);
    let input = TestClosureInput {
        files: files.keys().cloned().collect(),
        roots: vec!["test.ts".to_string()],
        ..Default::default()
    };
    let res = compute_test_closure(&input, |f| {
        Ok(vec![files.get(f).cloned().unwrap_or_default()])
    })
    .expect("unrelated optional tsconfig");
    assert_eq!(
        res,
        TestClosureResult {
            files: vec!["test.ts".to_string()],
            links: vec![],
            unbounded: vec![],
        }
    );

    // 2. Transitive package tsconfig inheritance with paths & jsxImportSource.
    files = BTreeMap::from([
        (
            "test.tsx".to_string(),
            "import \"@src/foo\"; export const view = <div />;".to_string(),
        ),
        (
            "tsconfig.json".to_string(),
            "{\"extends\":\"@org/config/base.json\"}".to_string(),
        ),
        (
            "node_modules/@org/config/package.json".to_string(),
            "{\"name\":\"@org/config\"}".to_string(),
        ),
        (
            "node_modules/@org/config/base.json".to_string(),
            "{\"compilerOptions\":{\"baseUrl\":\"../../..\",\"paths\":{\"@src/*\":[\"src/*\"]},\"jsxImportSource\":\"preact\"}}".to_string(),
        ),
        ("src/foo.ts".to_string(), "export {};".to_string()),
        (
            "node_modules/preact/package.json".to_string(),
            "{\"name\":\"preact\"}".to_string(),
        ),
        (
            "node_modules/preact/jsx-runtime.js".to_string(),
            "export const jsx = () => {};".to_string(),
        ),
    ]);
    let input = TestClosureInput {
        files: files.keys().cloned().collect(),
        roots: vec!["test.tsx".to_string()],
        ..Default::default()
    };
    let res = compute_test_closure(&input, |f| {
        Ok(vec![files.get(f).cloned().unwrap_or_default()])
    })
    .expect("inherited package tsconfig");
    assert!(res.files.contains(&"src/foo.ts".to_string()));
    assert!(
        res.files
            .contains(&"node_modules/preact/jsx-runtime.js".to_string())
    );

    // 3. Bunfig top-level jsxImportSource + unreadable preload marks unbounded.
    files = BTreeMap::from([
        (
            "test.tsx".to_string(),
            "export const view = <div />;".to_string(),
        ),
        (
            "bunfig.toml".to_string(),
            "jsxImportSource = \"preact\"\n[test]\npreload = ./bad.ts\n".to_string(),
        ),
        (
            "node_modules/preact/package.json".to_string(),
            "{\"name\":\"preact\"}".to_string(),
        ),
        (
            "node_modules/preact/jsx-runtime.js".to_string(),
            "export const jsx = () => {};".to_string(),
        ),
    ]);
    let input = TestClosureInput {
        files: files.keys().cloned().collect(),
        roots: vec!["test.tsx".to_string()],
        ..Default::default()
    };
    let res = compute_test_closure(&input, |f| {
        Ok(vec![files.get(f).cloned().unwrap_or_default()])
    })
    .expect("bunfig jsx + bad preload");
    assert!(
        res.files
            .contains(&"node_modules/preact/jsx-runtime.js".to_string())
    );
    assert_eq!(
        res.unbounded,
        vec![UnboundedClosureEdge {
            file: "bunfig.toml".to_string(),
            reason: "TEST_PRELOAD_UNREADABLE".to_string(),
        }]
    );
}

#[test]
fn expand_included_paths_files_dirs_links_and_missing() {
    let input = TestClosureInput {
        files: vec![
            "a/file.ts".to_string(),
            "real/nested.ts".to_string(),
            "solo.txt".to_string(),
        ],
        links: vec!["a/linked".to_string(), "dangling".to_string()],
        link_targets: Some(BTreeMap::from([(
            "a/linked".to_string(),
            "real".to_string(),
        )])),
        directories: Some(vec!["empty-dir".to_string(), "a".to_string()]),
        ..Default::default()
    };
    let expanded = expand_included_paths(
        &input,
        &[
            "a".to_string(),
            "empty-dir".to_string(),
            "dangling".to_string(),
            "missing.txt".to_string(),
        ],
    )
    .expect("expand_included_paths");

    assert_eq!(expanded.files, vec!["a/file.ts", "real/nested.ts"]);
    assert_eq!(expanded.links, vec!["a/linked", "dangling"]);
    assert_eq!(expanded.directories, vec!["a", "empty-dir"]);
    assert_eq!(expanded.missing, vec!["missing.txt"]);
}

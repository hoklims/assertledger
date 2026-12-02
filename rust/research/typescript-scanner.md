# Primary-Source Research: Replacing `typescript` (`createScanner`) in AssertLedger (`src/engine/`)

**Date:** 2026-12-02  
**Target Wave:** Wave 2 (`src/engine/` + `src/engine/adapters/`) — ADR-003 research gate  
**Installed TS Reference:** `typescript@7.0.2` (`package.json:77`, subpath `typescript/unstable/ast` → `node_modules/typescript/dist/ast/scanner.js`, 2,230 LOC)  
**Scope Inspected:**
- `src/engine/javascript-tokens.ts` (77 lines)
- `src/engine/test-closure.ts` (862 lines)
- `src/engine/index.ts` (`initJavaScriptModuleSpecifiers` L2679–2726, static lexical analysis L4065–4140)
- `src/core/index.ts` (`portablePathKey` L4002–4004)
- `tests/scanner-closure-oracles.test.ts` (175 lines)
- `tests/edge-oracles/javascript-tokens.json` (18 frozen token oracle cases)
- `tests/edge-oracles/module-specifiers.json` (16 frozen specifier oracle cases)
- `tests/edge-oracles/test-closure.json` (6+ frozen closure oracle cases)
- `node_modules/typescript/package.json`, `node_modules/typescript/dist/ast/scanner.js`
- `docs.rs/oxc_parser`, `docs.rs/oxc_span`, `docs.rs/unicode-id-start`, `docs.rs/unicode-normalization`

---

## 1. Executive Recommendation

**Do NOT use `oxc_parser` (or `swc_ecma_parser`) for `javascript-tokens.ts`.**  
**Build a dedicated, pure-Rust context-free JS/TS scanner (~700–1,000 LOC) modeled directly on `typescript@7.0.2`'s `dist/ast/scanner.js`**, backed by:
- **`unicode-id-start` (`1`)** for ECMAScript `ID_Start` / `ID_Continue` Unicode identifier tables (plus `$`, `_`, `U+200C` ZWNJ, `U+200D` ZWJ).
- **`unicode-normalization` (`0.1`)** for `portablePathKey` NFC normalization in `test-closure.ts` / `core`.

**Why `oxc_parser` is disqualified by primary-source evidence:**  
AssertLedger deliberately uses `typescript/unstable/ast`'s **context-free scanner** (`createScanner(true, undefined, source)`, zero AST parsing, zero type-checking, never calling `reScanSlashToken()`), and **freezes its exact context-free quirks in `tests/scanner-closure-oracles.test.ts`**. Because `oxc_parser` is a grammar-driven, context-aware parser (its lexer is internal to `oxc_parser::cursor` and driven by parser state), `oxc_parser` directly **violates at least 5 of the 18 frozen oracle traps**:
1. `regex-not-recognized` & `regex-hides-import` (`const r = /"/; import "s"`): `oxc_parser` parses `/"/` as a `RegExpLiteral` and exposes `import "s"`; the frozen oracle requires `/` to scan as `SlashToken` so `"` opens a string literal that hides `import "s"`.
2. `conflict-markers-skipped` (`<<<<<<< HEAD\na\n=======\nb\n>>>>>>> x`): TypeScript's scanner treats Git merge conflict markers and the second branch (`=======`..`>>>>>>>`) as trivia; `oxc_parser` does not.
3. `html-comments-not-comments` (`a <!-- b\n--> c`): TypeScript's scanner emits `<`, `!`, `--`, `>` tokens; `oxc_parser` in script mode treats Annex B HTML comments as trivia.
4. `unknown-characters` (`"\u0000@\ud800x"`): TypeScript's scanner operates on UTF-16 code units and emits `Unknown` for lone surrogates (`\ud800`); `oxc_parser` requires valid UTF-8 `&str` and uses UTF-8 byte `Span(u32)` offsets.
5. `empty-private-identifier-skipped`, `bom-skipped-shebang-not`, `numeric-literal-values`, `invalid-escapes-kept-raw`, `unterminated-literals`: TypeScript 7's `scanner.js` has exact recovery and `getTokenValue()` normalization rules that `oxc_parser` does not reproduce.

A dedicated Rust port of the `scanner.js` subset is small, dependency-light, fast, zero-`unsafe`, and guarantees 100% parity on every oracle in `tests/scanner-closure-oracles.test.ts`. No superseding ADR is needed (ADR-003 explicitly permitted "dedicated JS/TS lexer or `oxc_parser`").

---

## 2. Exact `typescript/unstable/ast` Surface Used in the Repo

Only **3 source files** import from `typescript/unstable/ast` (plus `tests/scanner-closure-oracles.test.ts`):

### 2.1 Scanner Methods Called (`src/engine/javascript-tokens.ts:23-67`)
- `createScanner(true /* skipTrivia */, undefined /* LanguageVariant.Standard */, source)`
- `scanner.scan() -> SyntaxKind`
- `scanner.reScanTemplateToken(false /* isTaggedTemplate = false */) -> SyntaxKind`
- `scanner.resetTokenState(position)` (used ONLY when `end <= start`, specifically empty `PrivateIdentifier` on lone `#` in `/#/`)
- `scanner.getTokenStart() -> number` (UTF-16 code-unit offset)
- `scanner.getTokenEnd() -> number` (UTF-16 code-unit offset)
- `scanner.getTokenText() -> string` (`source.slice(start, end)`)
- `scanner.getTokenValue() -> string` (decoded/normalized literal or identifier value)

Note what is **NEVER** called: `reScanSlashToken`, `reScanGreaterToken`, `reScanJsxToken`, `createSourceFile`, `createProgram`, `getTypeChecker`, `LanguageVariant.JSX`.

### 2.2 Complete `SyntaxKind` Subset Referenced in `src/` (28 Kinds)

| Consumer File | `SyntaxKind` Variants Checked | Token Fields Read |
| --- | --- | --- |
| `src/engine/javascript-tokens.ts` | `EndOfFile`, `OpenBraceToken`, `CloseBraceToken`, `TemplateHead`, `TemplateTail` | `kind`, `start`, `end`, `text`, `value` (yielded to callers) |
| `src/engine/test-closure.ts` (`scanModuleSpecifiers`, L65–128) | `StringLiteral`, `NoSubstitutionTemplateLiteral`, `OpenParenToken`, `CloseParenToken`, `CommaToken`, `DotToken`, `SemicolonToken`, `Identifier`, `RequireKeyword`, `ModuleKeyword`, `ImportKeyword`, `ExportKeyword` | `kind`, `text` (`"require"`, `"module"`, `"mock"`, `"from"`), `value` (decoded module specifier) |
| `src/engine/index.ts` (`initJavaScriptModuleSpecifiers`, L2679–2726) | `StringLiteral`, `OpenParenToken`, `DotToken`, `SemicolonToken`, `Identifier`, `RequireKeyword`, `ImportKeyword`, `ExportKeyword` | `kind`, `text` (`"require"`, `"from"`), `value` (note: unlike `test-closure.ts`, `initJavaScriptModuleSpecifiers` only matches `StringLiteral`, NOT `NoSubstitutionTemplateLiteral`!) |
| `src/engine/index.ts` (lexical analysis, L4079–4105) | `IfKeyword`, `ForKeyword`, `WhileKeyword`, `DoKeyword`, `CatchKeyword`, `CaseKeyword`, `QuestionToken`, `AmpersandAmpersandToken`, `BarBarToken`, `QuestionQuestionToken`, `Identifier`, `StringLiteral`, `NoSubstitutionTemplateLiteral`, `TemplateHead`, `TemplateMiddle`, `TemplateTail` | `kind`, `value` (for `Identifier`), `text` (joined with `" "` for regex export & weak-assertion detection; string/template tokens replaced with `'"__LITERAL__"'`) |

**Additional `SyntaxKind` names verified by `tests/scanner-closure-oracles.test.ts`:**  
`tests/edge-oracles/javascript-tokens.json` checks token kind names (e.g., `PlusToken`, `SlashToken`, `LessThanToken`, `GreaterThanToken`, `ExclamationToken`, `MinusMinusToken`, `EqualsToken`, `ColonToken`, `AtToken`, `ConstKeyword`, `FromKeyword`, `OfKeyword`, `TypeKeyword`, `PrivateIdentifier`, `NumericLiteral`, `BigIntLiteral`, `Unknown`). Keeping TypeScript's full token-kind enum (punctuators + keywords + literals + `Identifier` + `PrivateIdentifier` + `Unknown` + `EndOfFile`, ~150 enum variants) makes the scanner 100% testable directly against `tests/edge-oracles/javascript-tokens.json`.

### 2.3 Bounded Progress & Error Contract (`src/engine/javascript-tokens.ts:27-76`)
- On `EndOfFile`, `scanner.getTokenEnd()` MUST equal `source.length` (UTF-16 units); otherwise throw `TypeError("JAVASCRIPT_TOKENIZATION_FAILED: ...")`.
- For every non-EOF token, `start >= position && start < source.length && end <= source.length`.
- If `end <= start` (e.g., empty `PrivateIdentifier` on lone `#`), advance `position = start + 1`, call `resetTokenState(position)`, and `continue` without yielding a token.
- Any failure surfaces diagnostic code `JAVASCRIPT_TOKENIZATION_FAILED` with `${JSON.stringify(file)} at ${position}`.

---

## 3. Comparison of Rust Options

| Criterion | Dedicated Pure-Rust TS7 Scanner | `oxc_parser` (`oxc_lexer` internal) | `swc_ecma_lexer` |
| --- | --- | --- | --- |
| Matches `regex-not-recognized` / `regex-hides-import` | **Yes** (context-free `/`) | **No** (parses regex literal) | **No** (context-aware lexer) |
| Matches `conflict-markers-skipped` | **Yes** (~35 LOC from `scanner.js:445-490`) | **No** | **No** |
| Matches `html-comments-not-comments` | **Yes** | **No** (script mode skips `<!--`/`-->`) | Configurable, diverges elsewhere |
| Matches `empty-private-identifier-skipped` | **Yes** | **No** | **No** |
| Matches `bom-skipped-shebang-not` | **Yes** | **No** | Diverges |
| Matches `unknown-characters` (lone surrogate `\ud800`) | **Yes** (UTF-16 `&[u16]` core) | **No** (`&str` UTF-8 only) | **No** (`&str` UTF-8 only) |
| UTF-16 `start`/`end` offsets natively | **Yes** | Requires `Utf8ToUtf16` post-pass | Requires UTF-8→UTF-16 post-pass |
| Matches TS `getTokenValue()` for numbers & escapes | **Yes** (exact port) | Diverges (`017`, `0xFFn`, invalid escapes) | Diverges |
| Dependency weight & compile time | Tiny (`unicode-id-start` only) | Heavy (`oxc_parser`, `oxc_ast`, `oxc_allocator`, `oxc_span`) | Very heavy (`swc_common`, `swc_atoms`, `swc_ecma_ast`) |
| **Verdict** | **SELECTED** | Rejected | Rejected |

---

## 4. Critical Semantic Traps (Verified Against Oracles & `scanner.js`)

### Trap 1: UTF-16 Code-Unit Positions & Lone Surrogates (`\ud800`)
- **Primary source:** `tests/edge-oracles/javascript-tokens.json` (`utf16-astral-positions` L4–13, `unknown-characters` L220–229); `tests/scanner-closure-oracles.test.ts:126-129`.
- **Trap:**
  - Astral characters (e.g., `😀` = `U+1F600`) advance `start`/`end` by **2** UTF-16 code units, not 4 UTF-8 bytes and not 1 `char`.
  - `unknown-characters` contains `"\u0000@\ud800x"`. Rust's `&str` and `serde_json::from_str::<String>` **cannot represent a lone UTF-16 surrogate (`0xD800`)** because UTF-8 forbids surrogates!
- **Fix:** Implement the core scanner over `&[u16]` (UTF-16 code units), with:
  - Production entry point `scan_javascript_tokens(source: &str, file: &str)` encoding via `source.encode_utf16().collect::<Vec<u16>>()` (zero ambiguity on `start`/`end` offsets; fast because source files are scanned once per audit/closure file).
  - Oracle test entry point `scan_javascript_tokens_utf16(units: &[u16], file: &str)` (and a tiny JSON string unescaper in the oracle test harness that preserves lone `\ud800` escapes into `Vec<u16>`) so ALL 18 cases in `tests/edge-oracles/javascript-tokens.json` run unmodified in `cargo test`!
  - Decode surrogate pairs `(hi in 0xD800..=0xDBFF, lo in 0xDC00..=0xDFFF)` into scalar `char` for `is_id_start` / `is_id_continue` and `String` token values; treat unpaired surrogates outside strings as `SyntaxKind::Unknown` (1 code unit).

### Trap 2: BOM vs Shebang Ordering (`bom-skipped-shebang-not` vs `shebang-at-start`)
- **Primary source:** `tests/edge-oracles/javascript-tokens.json:15-36`; `node_modules/typescript/dist/ast/scanner.js`.
- **Trap:** Shebang `#!...` is skipped as trivia **ONLY at offset 0** (`pos == 0`). A leading BOM (`U+FEFF`) at offset 0 is skipped as whitespace trivia (advancing `pos` to `1`), so `\u{FEFF}#!/usr/bin/env node\nx` does **NOT** trigger shebang trivia — `#` becomes `Unknown` at `[1, 2)`, `!` becomes `ExclamationToken` at `[2, 3)`, etc.!

### Trap 3: Context-Free Slash (`/`), Never Regex Literals (`regex-not-recognized`, `regex-hides-import`)
- **Primary source:** `tests/edge-oracles/javascript-tokens.json:151-163`, `tests/edge-oracles/module-specifiers.json:102-107`, `src/engine/javascript-tokens.ts:15`.
- **Trap:** Do **NOT** "improve" the scanner by adding regex literal recognition! In `const r = /"/; import "s"`, `/` MUST yield `SlashToken` (or `/=` → `SlashEqualsToken`), so the `"` immediately starts a `StringLiteral` `"\"/; import \""`, hiding `import "s"` (`specifiers: []`). Note `//` and `/* ... */` ARE comments (trivia).

### Trap 4: Template Literal Brace-Depth Stack & `reScanTemplateToken(false)`
- **Primary source:** `src/engine/javascript-tokens.ts:24-47`; `tests/edge-oracles/javascript-tokens.json:108-134`; `node_modules/typescript/dist/ast/scanner.js:1938-1941`.
- **Trap:**
  - Maintain `template_brace_depths: Vec<usize>`.
  - On `TemplateHead` (`` `...${ ``), push `0`.
  - When inside a template (`!template_brace_depths.is_empty()`):
    - `OpenBraceToken` (`{`) increments the top counter.
    - `CloseBraceToken` (`}`): if top counter `> 0`, decrement it and keep `CloseBraceToken`; if top counter `== 0`, call `re_scan_template_token(false)` which rewinds to `token_start` (`}`) and scans either `TemplateMiddle` (`}...${`, keeping stack top at `0`) or `TemplateTail` (`` }...` ``, popping the stack)!
  - Inside template literals, `\r\n` and `\r` normalize to `\n` in `value` (ECMA-262 TV), while `text` retains raw source characters.
  - Because `isTaggedTemplate` is always `false`, invalid escapes inside templates still produce cooked fallback (same `scanEscapeSequence` behavior as TS `scanner.js` with `isTaggedTemplate = false`).

### Trap 5: Exact Numeric & BigInt `getTokenValue()` Normalization (`numeric-literal-values`)
- **Primary source:** `tests/edge-oracles/javascript-tokens.json:51-67`.
- **Exact required outputs:**
  - `0x1F` → `"31"`, `0b101` → `"5"`, `0o17` → `"15"`
  - `1_000` → `"1000"` (strip `_` separators)
  - `1e3` → `"1000"`, `.5` → `"0.5"`, `1.50` → `"1.5"` (JS `Number(s).toString()`, i.e. ECMA-262 `Number::toString`)
  - `017` → `"15"` (legacy octal — all digits `0..=7` after leading `0`!)
  - `08` → `"8"` (leading `0` followed by `8` or `9` → decimal!)
  - `1n` → `"1n"`, `0xFFn` → `"0xffn"` (`BigIntLiteral` keeps radix prefix, lowercased, with `_` stripped!)

### Trap 6: String & Identifier Escapes + Raw Invalid Escapes + Unterminated Literals
- **Primary source:** `tests/edge-oracles/javascript-tokens.json:69-106`.
- **Rules:**
  - Standard escapes `\n`, `\r`, `\t`, `\b`, `\f`, `\v`, `\'`, `\"`, `\\`, `\xHH`, `\uHHHH`, `\u{H...}`, legacy octal `\0`..`\377`, and line continuations `\` + (`\n` | `\r\n` | `\r` | `\u{2028}` | `\u{2029}`) which disappear from `value`.
  - **Invalid escapes kept raw:** `'\u{110000}'` → `value = "\\u{110000}"`; `'\xZZ'` → `value = "\\xZZ"`.
  - **Identifier escapes:** `\u0061bc` → `text = "\\u0061bc"`, `value = "abc"`. Note: in TS `scanner.js`, an escaped keyword like `\u0069mport` is `Identifier` (not `ImportKeyword`, because `TokenFlags.UnicodeEscape` prevents keyword lookup — verify in `scanner.js` `getIdentifierToken()`).
  - **Unterminated string literal:** stops at unescaped line terminator (`\n`, `\r`, `\u{2028}`, `\u{2029}`) or EOF (does NOT consume the line terminator), yields `StringLiteral` with decoded content so far.
  - **Unterminated template head:** `` `t${y `` yields `TemplateHead("`t${", "t")` then `Identifier("y", "y")` then `EndOfFile`.

### Trap 7: Whitespace, Line Terminators, & Git Conflict Markers as Trivia
- **Primary source:** `tests/edge-oracles/javascript-tokens.json:38-49,179-183`; `node_modules/typescript/dist/ast/scanner.js:416-490`.
- **Line terminators:** `\n` (`U+000A`), `\r` (`U+000D`), `\u{2028}` (LS), `\u{2029}` (PS).
- **Whitespace:** ASCII space/tab/VT/FF, NBSP (`U+00A0`), BOM (`U+FEFF`), OGHAM SPACE MARK (`U+1680`), `U+2000..=U+200A`, `U+202F`, `U+205F`, ideographic space (`U+3000`).
- **Git conflict markers (`isConflictMarkerTrivia` / `scanConflictMarkerTrivia`, `scanner.js:445-490`):**
  - Recognizes 7 consecutive `<`, `|`, `=`, or `>` at column 0 (`pos == 0` or preceded by line terminator), followed by space or line terminator (for `=======`, end of line).
  - For `<<<<<<<` and `>>>>>>>`: skips to end of that line.
  - For `|||||||` and `=======`: skips EVERYTHING until the next `=======` or `>>>>>>>` conflict marker (so the second conflict side `b` in `<<<<<<< HEAD\na\n=======\nb\n>>>>>>> x` is completely skipped!).

### Trap 8: Empty Private Identifier (`empty-private-identifier-skipped`)
- **Primary source:** `src/engine/javascript-tokens.ts:53-59`; `tests/edge-oracles/javascript-tokens.json:165-177`; `scanner.js:1710-1739`.
- **Rule:** When `#` is NOT followed by a valid identifier start (or valid unicode escape for an identifier start), TS scanner leaves `pos == token_start` and returns `PrivateIdentifier` with `start == end`. `scanJavaScriptTokens` detects `end <= start`, advances `position = start + 1`, resets scanner state to `position`, and yields NO token (so `/#/.test(x)` yields `/`, `/`, `.`, `test`, `(`, `x`, `)`).

### Trap 9: `test-closure.ts` Path Keys (Greek Final Sigma) & UTF-16 Sort Order
- **Primary source:** `tests/edge-oracles/test-closure.json:37-54`; `src/core/index.ts:4002-4004`.
- **Verified behavior (Node.js):**
  - `portablePathKey(p) = normalizeRelativePath(p).toLowerCase().normalize("NFC")`.
  - Unicode SpecialCasing.txt final sigma: `"ΑΣ/x.ts".toLowerCase()` → `"ας/x.ts"` (`ς` before `/`, since `/` is non-cased and not Case_Ignorable), whereas `"ΣΑΣ.ts".toLowerCase()` → `"σασ.ts"` (`σ` before `.ts`, because `.` is Case_Ignorable followed by cased `t`!). Rust's `str::to_lowercase()` implements Unicode `SpecialCasing.txt` final sigma identically—**still add an explicit Rust unit test** asserting `"ΑΣ/x.ts".to_lowercase() == "ας/x.ts"` and `"ΣΑΣ.ts".to_lowercase() == "σασ.ts"`, followed by `unicode_normalization::UnicodeNormalization::nfc`!
  - Output arrays (`closure.files`, `closure.links`, `closure.unbounded`, `RepositoryIndex.sortedFileKeys`) use JS `.sort()` = **UTF-16 code-unit order** (`a.encode_utf16().cmp(b.encode_utf16())`), which puts `"😀.ts"` (`0xD83D 0xDE00`) **before** `"｡.ts"` (`0xFF61`). Using Rust `str::cmp` (UTF-8) would put `"｡.ts"` before `"😀.ts"` and fail `path-keys-and-order`!

---

## 5. Recommended Wave 2 Crate Dependencies & Verification Gate

```toml
[dependencies]
unicode-id-start = "1"
unicode-normalization = "0.1"
```

**Mandatory Wave 2 Scanner/Closure Verification Gate:**
1. Run all **18** cases in `tests/edge-oracles/javascript-tokens.json` directly against the Rust scanner (including lone-surrogate `unknown-characters` via UTF-16 loader), verifying exact `[kind, start, end, text, value]` tuples.
2. Run all **16** cases in `tests/edge-oracles/module-specifiers.json` against Rust `scan_module_specifiers`.
3. Run all **6+** cases in `tests/edge-oracles/test-closure.json` against Rust `compute_test_closure`, including `path-keys-and-order` (final sigma + UTF-16 sort) and `package-import-unmatched-refused`.
4. Verify `initJavaScriptModuleSpecifiers` (`StringLiteral`-only vs `test-closure.ts` `StringLiteral | NoSubstitutionTemplateLiteral`) and `src/engine/index.ts:4065-4140` lexical analysis parity via `rust-anything diff` + `gate`.

---

## 6. Primary Sources Cited
- Repo: `src/engine/javascript-tokens.ts`, `src/engine/test-closure.ts`, `src/engine/index.ts` (L2679–2726, L4065–4140), `src/core/index.ts` (L4002–4004)
- Repo oracles: `tests/scanner-closure-oracles.test.ts`, `tests/edge-oracles/{javascript-tokens,module-specifiers,test-closure}.json`
- Installed TypeScript 7.0.2: `node_modules/typescript/package.json`, `node_modules/typescript/dist/ast/scanner.js` (2,230 LOC)
- Crates / Specs: `docs.rs/oxc_parser`, `docs.rs/oxc_span`, `docs.rs/unicode-id-start`, `docs.rs/unicode-normalization`, Unicode Standard Annex #31 & SpecialCasing.txt, ECMA-262 §12 (Lexical Grammar).

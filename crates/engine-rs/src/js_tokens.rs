//! Pure-Rust TS7 context-free lexical scanner over `&[u16]` (ADR-007).
//!
//! Models `typescript@7.0.2`'s `dist/ast/scanner.js` with `skipTrivia = true` and
//! `LanguageVariant.Standard`, never calling `reScanSlashToken()` or `reScanGreaterToken()`.

#![forbid(unsafe_code)]

use crate::common::json_stringify_string;
use crate::js::number_to_string;

/// Token and trivia kinds matching TypeScript 7's `SyntaxKind` enum names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum SyntaxKind {
    Unknown = 0,
    EndOfFile = 1,
    SingleLineCommentTrivia = 2,
    MultiLineCommentTrivia = 3,
    NewLineTrivia = 4,
    WhitespaceTrivia = 5,
    ConflictMarkerTrivia = 6,
    NonTextFileMarkerTrivia = 7,
    NumericLiteral = 8,
    BigIntLiteral = 9,
    StringLiteral = 10,
    JsxText = 11,
    JsxTextAllWhiteSpaces = 12,
    RegularExpressionLiteral = 13,
    NoSubstitutionTemplateLiteral = 14,
    TemplateHead = 15,
    TemplateMiddle = 16,
    TemplateTail = 17,
    OpenBraceToken = 18,
    CloseBraceToken = 19,
    OpenParenToken = 20,
    CloseParenToken = 21,
    OpenBracketToken = 22,
    CloseBracketToken = 23,
    DotToken = 24,
    DotDotDotToken = 25,
    SemicolonToken = 26,
    CommaToken = 27,
    QuestionDotToken = 28,
    LessThanToken = 29,
    LessThanSlashToken = 30,
    GreaterThanToken = 31,
    LessThanEqualsToken = 32,
    GreaterThanEqualsToken = 33,
    EqualsEqualsToken = 34,
    ExclamationEqualsToken = 35,
    EqualsEqualsEqualsToken = 36,
    ExclamationEqualsEqualsToken = 37,
    EqualsGreaterThanToken = 38,
    PlusToken = 39,
    MinusToken = 40,
    AsteriskToken = 41,
    AsteriskAsteriskToken = 42,
    SlashToken = 43,
    PercentToken = 44,
    PlusPlusToken = 45,
    MinusMinusToken = 46,
    LessThanLessThanToken = 47,
    GreaterThanGreaterThanToken = 48,
    GreaterThanGreaterThanGreaterThanToken = 49,
    AmpersandToken = 50,
    BarToken = 51,
    CaretToken = 52,
    ExclamationToken = 53,
    TildeToken = 54,
    AmpersandAmpersandToken = 55,
    BarBarToken = 56,
    QuestionToken = 57,
    ColonToken = 58,
    AtToken = 59,
    QuestionQuestionToken = 60,
    BacktickToken = 61,
    HashToken = 62,
    EqualsToken = 63,
    PlusEqualsToken = 64,
    MinusEqualsToken = 65,
    AsteriskEqualsToken = 66,
    AsteriskAsteriskEqualsToken = 67,
    SlashEqualsToken = 68,
    PercentEqualsToken = 69,
    LessThanLessThanEqualsToken = 70,
    GreaterThanGreaterThanEqualsToken = 71,
    GreaterThanGreaterThanGreaterThanEqualsToken = 72,
    AmpersandEqualsToken = 73,
    BarEqualsToken = 74,
    BarBarEqualsToken = 75,
    AmpersandAmpersandEqualsToken = 76,
    QuestionQuestionEqualsToken = 77,
    CaretEqualsToken = 78,
    Identifier = 79,
    PrivateIdentifier = 80,
    JSDocCommentTextToken = 81,
    BreakKeyword = 82,
    CaseKeyword = 83,
    CatchKeyword = 84,
    ClassKeyword = 85,
    ConstKeyword = 86,
    ContinueKeyword = 87,
    DebuggerKeyword = 88,
    DefaultKeyword = 89,
    DeleteKeyword = 90,
    DoKeyword = 91,
    ElseKeyword = 92,
    EnumKeyword = 93,
    ExportKeyword = 94,
    ExtendsKeyword = 95,
    FalseKeyword = 96,
    FinallyKeyword = 97,
    ForKeyword = 98,
    FunctionKeyword = 99,
    IfKeyword = 100,
    ImportKeyword = 101,
    InKeyword = 102,
    InstanceOfKeyword = 103,
    NewKeyword = 104,
    NullKeyword = 105,
    ReturnKeyword = 106,
    SuperKeyword = 107,
    SwitchKeyword = 108,
    ThisKeyword = 109,
    ThrowKeyword = 110,
    TrueKeyword = 111,
    TryKeyword = 112,
    TypeOfKeyword = 113,
    VarKeyword = 114,
    VoidKeyword = 115,
    WhileKeyword = 116,
    WithKeyword = 117,
    ImplementsKeyword = 118,
    InterfaceKeyword = 119,
    LetKeyword = 120,
    PackageKeyword = 121,
    PrivateKeyword = 122,
    ProtectedKeyword = 123,
    PublicKeyword = 124,
    StaticKeyword = 125,
    YieldKeyword = 126,
    AbstractKeyword = 127,
    AccessorKeyword = 128,
    AsKeyword = 129,
    AssertsKeyword = 130,
    AssertKeyword = 131,
    AnyKeyword = 132,
    AsyncKeyword = 133,
    AwaitKeyword = 134,
    BooleanKeyword = 135,
    ConstructorKeyword = 136,
    DeclareKeyword = 137,
    GetKeyword = 138,
    ImmediateKeyword = 139,
    InferKeyword = 140,
    IntrinsicKeyword = 141,
    IsKeyword = 142,
    KeyOfKeyword = 143,
    ModuleKeyword = 144,
    NamespaceKeyword = 145,
    NeverKeyword = 146,
    OutKeyword = 147,
    ReadonlyKeyword = 148,
    RequireKeyword = 149,
    NumberKeyword = 150,
    ObjectKeyword = 151,
    SatisfiesKeyword = 152,
    SetKeyword = 153,
    StringKeyword = 154,
    SymbolKeyword = 155,
    TypeKeyword = 156,
    UndefinedKeyword = 157,
    UniqueKeyword = 158,
    UnknownKeyword = 159,
    UsingKeyword = 160,
    FromKeyword = 161,
    GlobalKeyword = 162,
    BigIntKeyword = 163,
    OverrideKeyword = 164,
    OfKeyword = 165,
    DeferKeyword = 166,
}

impl SyntaxKind {
    /// Returns the exact TypeScript `SyntaxKind[kind]` name.
    pub fn as_ts_name(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::EndOfFile => "EndOfFile",
            Self::SingleLineCommentTrivia => "SingleLineCommentTrivia",
            Self::MultiLineCommentTrivia => "MultiLineCommentTrivia",
            Self::NewLineTrivia => "NewLineTrivia",
            Self::WhitespaceTrivia => "WhitespaceTrivia",
            Self::ConflictMarkerTrivia => "ConflictMarkerTrivia",
            Self::NonTextFileMarkerTrivia => "NonTextFileMarkerTrivia",
            Self::NumericLiteral => "NumericLiteral",
            Self::BigIntLiteral => "BigIntLiteral",
            Self::StringLiteral => "StringLiteral",
            Self::JsxText => "JsxText",
            Self::JsxTextAllWhiteSpaces => "JsxTextAllWhiteSpaces",
            Self::RegularExpressionLiteral => "RegularExpressionLiteral",
            Self::NoSubstitutionTemplateLiteral => "NoSubstitutionTemplateLiteral",
            Self::TemplateHead => "TemplateHead",
            Self::TemplateMiddle => "TemplateMiddle",
            Self::TemplateTail => "TemplateTail",
            Self::OpenBraceToken => "OpenBraceToken",
            Self::CloseBraceToken => "CloseBraceToken",
            Self::OpenParenToken => "OpenParenToken",
            Self::CloseParenToken => "CloseParenToken",
            Self::OpenBracketToken => "OpenBracketToken",
            Self::CloseBracketToken => "CloseBracketToken",
            Self::DotToken => "DotToken",
            Self::DotDotDotToken => "DotDotDotToken",
            Self::SemicolonToken => "SemicolonToken",
            Self::CommaToken => "CommaToken",
            Self::QuestionDotToken => "QuestionDotToken",
            Self::LessThanToken => "LessThanToken",
            Self::LessThanSlashToken => "LessThanSlashToken",
            Self::GreaterThanToken => "GreaterThanToken",
            Self::LessThanEqualsToken => "LessThanEqualsToken",
            Self::GreaterThanEqualsToken => "GreaterThanEqualsToken",
            Self::EqualsEqualsToken => "EqualsEqualsToken",
            Self::ExclamationEqualsToken => "ExclamationEqualsToken",
            Self::EqualsEqualsEqualsToken => "EqualsEqualsEqualsToken",
            Self::ExclamationEqualsEqualsToken => "ExclamationEqualsEqualsToken",
            Self::EqualsGreaterThanToken => "EqualsGreaterThanToken",
            Self::PlusToken => "PlusToken",
            Self::MinusToken => "MinusToken",
            Self::AsteriskToken => "AsteriskToken",
            Self::AsteriskAsteriskToken => "AsteriskAsteriskToken",
            Self::SlashToken => "SlashToken",
            Self::PercentToken => "PercentToken",
            Self::PlusPlusToken => "PlusPlusToken",
            Self::MinusMinusToken => "MinusMinusToken",
            Self::LessThanLessThanToken => "LessThanLessThanToken",
            Self::GreaterThanGreaterThanToken => "GreaterThanGreaterThanToken",
            Self::GreaterThanGreaterThanGreaterThanToken => {
                "GreaterThanGreaterThanGreaterThanToken"
            }
            Self::AmpersandToken => "AmpersandToken",
            Self::BarToken => "BarToken",
            Self::CaretToken => "CaretToken",
            Self::ExclamationToken => "ExclamationToken",
            Self::TildeToken => "TildeToken",
            Self::AmpersandAmpersandToken => "AmpersandAmpersandToken",
            Self::BarBarToken => "BarBarToken",
            Self::QuestionToken => "QuestionToken",
            Self::ColonToken => "ColonToken",
            Self::AtToken => "AtToken",
            Self::QuestionQuestionToken => "QuestionQuestionToken",
            Self::BacktickToken => "BacktickToken",
            Self::HashToken => "HashToken",
            Self::EqualsToken => "EqualsToken",
            Self::PlusEqualsToken => "PlusEqualsToken",
            Self::MinusEqualsToken => "MinusEqualsToken",
            Self::AsteriskEqualsToken => "AsteriskEqualsToken",
            Self::AsteriskAsteriskEqualsToken => "AsteriskAsteriskEqualsToken",
            Self::SlashEqualsToken => "SlashEqualsToken",
            Self::PercentEqualsToken => "PercentEqualsToken",
            Self::LessThanLessThanEqualsToken => "LessThanLessThanEqualsToken",
            Self::GreaterThanGreaterThanEqualsToken => "GreaterThanGreaterThanEqualsToken",
            Self::GreaterThanGreaterThanGreaterThanEqualsToken => {
                "GreaterThanGreaterThanGreaterThanEqualsToken"
            }
            Self::AmpersandEqualsToken => "AmpersandEqualsToken",
            Self::BarEqualsToken => "BarEqualsToken",
            Self::BarBarEqualsToken => "BarBarEqualsToken",
            Self::AmpersandAmpersandEqualsToken => "AmpersandAmpersandEqualsToken",
            Self::QuestionQuestionEqualsToken => "QuestionQuestionEqualsToken",
            Self::CaretEqualsToken => "CaretEqualsToken",
            Self::Identifier => "Identifier",
            Self::PrivateIdentifier => "PrivateIdentifier",
            Self::JSDocCommentTextToken => "JSDocCommentTextToken",
            Self::BreakKeyword => "BreakKeyword",
            Self::CaseKeyword => "CaseKeyword",
            Self::CatchKeyword => "CatchKeyword",
            Self::ClassKeyword => "ClassKeyword",
            Self::ConstKeyword => "ConstKeyword",
            Self::ContinueKeyword => "ContinueKeyword",
            Self::DebuggerKeyword => "DebuggerKeyword",
            Self::DefaultKeyword => "DefaultKeyword",
            Self::DeleteKeyword => "DeleteKeyword",
            Self::DoKeyword => "DoKeyword",
            Self::ElseKeyword => "ElseKeyword",
            Self::EnumKeyword => "EnumKeyword",
            Self::ExportKeyword => "ExportKeyword",
            Self::ExtendsKeyword => "ExtendsKeyword",
            Self::FalseKeyword => "FalseKeyword",
            Self::FinallyKeyword => "FinallyKeyword",
            Self::ForKeyword => "ForKeyword",
            Self::FunctionKeyword => "FunctionKeyword",
            Self::IfKeyword => "IfKeyword",
            Self::ImportKeyword => "ImportKeyword",
            Self::InKeyword => "InKeyword",
            Self::InstanceOfKeyword => "InstanceOfKeyword",
            Self::NewKeyword => "NewKeyword",
            Self::NullKeyword => "NullKeyword",
            Self::ReturnKeyword => "ReturnKeyword",
            Self::SuperKeyword => "SuperKeyword",
            Self::SwitchKeyword => "SwitchKeyword",
            Self::ThisKeyword => "ThisKeyword",
            Self::ThrowKeyword => "ThrowKeyword",
            Self::TrueKeyword => "TrueKeyword",
            Self::TryKeyword => "TryKeyword",
            Self::TypeOfKeyword => "TypeOfKeyword",
            Self::VarKeyword => "VarKeyword",
            Self::VoidKeyword => "VoidKeyword",
            Self::WhileKeyword => "WhileKeyword",
            Self::WithKeyword => "WithKeyword",
            Self::ImplementsKeyword => "ImplementsKeyword",
            Self::InterfaceKeyword => "InterfaceKeyword",
            Self::LetKeyword => "LetKeyword",
            Self::PackageKeyword => "PackageKeyword",
            Self::PrivateKeyword => "PrivateKeyword",
            Self::ProtectedKeyword => "ProtectedKeyword",
            Self::PublicKeyword => "PublicKeyword",
            Self::StaticKeyword => "StaticKeyword",
            Self::YieldKeyword => "YieldKeyword",
            Self::AbstractKeyword => "AbstractKeyword",
            Self::AccessorKeyword => "AccessorKeyword",
            Self::AsKeyword => "AsKeyword",
            Self::AssertsKeyword => "AssertsKeyword",
            Self::AssertKeyword => "AssertKeyword",
            Self::AnyKeyword => "AnyKeyword",
            Self::AsyncKeyword => "AsyncKeyword",
            Self::AwaitKeyword => "AwaitKeyword",
            Self::BooleanKeyword => "BooleanKeyword",
            Self::ConstructorKeyword => "ConstructorKeyword",
            Self::DeclareKeyword => "DeclareKeyword",
            Self::GetKeyword => "GetKeyword",
            Self::ImmediateKeyword => "ImmediateKeyword",
            Self::InferKeyword => "InferKeyword",
            Self::IntrinsicKeyword => "IntrinsicKeyword",
            Self::IsKeyword => "IsKeyword",
            Self::KeyOfKeyword => "KeyOfKeyword",
            Self::ModuleKeyword => "ModuleKeyword",
            Self::NamespaceKeyword => "NamespaceKeyword",
            Self::NeverKeyword => "NeverKeyword",
            Self::OutKeyword => "OutKeyword",
            Self::ReadonlyKeyword => "ReadonlyKeyword",
            Self::RequireKeyword => "RequireKeyword",
            Self::NumberKeyword => "NumberKeyword",
            Self::ObjectKeyword => "ObjectKeyword",
            Self::SatisfiesKeyword => "SatisfiesKeyword",
            Self::SetKeyword => "SetKeyword",
            Self::StringKeyword => "StringKeyword",
            Self::SymbolKeyword => "SymbolKeyword",
            Self::TypeKeyword => "TypeKeyword",
            Self::UndefinedKeyword => "UndefinedKeyword",
            Self::UniqueKeyword => "UniqueKeyword",
            Self::UnknownKeyword => "UnknownKeyword",
            Self::UsingKeyword => "UsingKeyword",
            Self::FromKeyword => "FromKeyword",
            Self::GlobalKeyword => "GlobalKeyword",
            Self::BigIntKeyword => "BigIntKeyword",
            Self::OverrideKeyword => "OverrideKeyword",
            Self::OfKeyword => "OfKeyword",
            Self::DeferKeyword => "DeferKeyword",
        }
    }
}

/// Scanned JavaScript/TypeScript token with UTF-16 code-unit `start`/`end` offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JavaScriptToken {
    pub kind: SyntaxKind,
    pub text: String,
    pub value: String,
    pub start: usize,
    pub end: usize,
}

/// Lossless UTF-16 token preserving lone surrogates in `text` and `value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Utf16JavaScriptToken {
    pub kind: SyntaxKind,
    pub text: Vec<u16>,
    pub value: Vec<u16>,
    pub start: usize,
    pub end: usize,
}

const EOF: i32 = -1;

// TokenFlags subset used during context-free scanning.
const TF_NONE: u32 = 0;
const TF_PRECEDING_LINE_BREAK: u32 = 1 << 0;
const TF_UNTERMINATED: u32 = 1 << 2;
const TF_EXTENDED_UNICODE_ESCAPE: u32 = 1 << 3;
const TF_SCIENTIFIC: u32 = 1 << 4;
const TF_OCTAL: u32 = 1 << 5;
const TF_HEX_SPECIFIER: u32 = 1 << 6;
const TF_BINARY_SPECIFIER: u32 = 1 << 7;
const TF_OCTAL_SPECIFIER: u32 = 1 << 8;
const TF_CONTAINS_SEPARATOR: u32 = 1 << 9;
const TF_UNICODE_ESCAPE: u32 = 1 << 10;
const TF_CONTAINS_INVALID_ESCAPE: u32 = 1 << 11;
const TF_HEX_ESCAPE: u32 = 1 << 12;
const TF_CONTAINS_LEADING_ZERO: u32 = 1 << 13;
const TF_CONTAINS_INVALID_SEPARATOR: u32 = 1 << 14;
const TF_BINARY_OR_OCTAL_SPECIFIER: u32 = TF_BINARY_SPECIFIER | TF_OCTAL_SPECIFIER;

// EscapeSequenceScanningFlags
const ESF_STRING: u32 = 1 << 0;
const ESF_REPORT_ERRORS: u32 = 1 << 1;
const ESF_REGULAR_EXPRESSION: u32 = 1 << 2;
const ESF_ANY_UNICODE_MODE: u32 = 1 << 4;
const ESF_REPORT_INVALID_ESCAPE_ERRORS: u32 = ESF_REGULAR_EXPRESSION | ESF_REPORT_ERRORS;
const ESF_ALLOW_EXTENDED_UNICODE_ESCAPE: u32 = ESF_STRING | ESF_ANY_UNICODE_MODE;

fn lookup_keyword(name: &str) -> Option<SyntaxKind> {
    match name {
        "abstract" => Some(SyntaxKind::AbstractKeyword),
        "accessor" => Some(SyntaxKind::AccessorKeyword),
        "any" => Some(SyntaxKind::AnyKeyword),
        "as" => Some(SyntaxKind::AsKeyword),
        "asserts" => Some(SyntaxKind::AssertsKeyword),
        "assert" => Some(SyntaxKind::AssertKeyword),
        "bigint" => Some(SyntaxKind::BigIntKeyword),
        "boolean" => Some(SyntaxKind::BooleanKeyword),
        "break" => Some(SyntaxKind::BreakKeyword),
        "case" => Some(SyntaxKind::CaseKeyword),
        "catch" => Some(SyntaxKind::CatchKeyword),
        "class" => Some(SyntaxKind::ClassKeyword),
        "continue" => Some(SyntaxKind::ContinueKeyword),
        "const" => Some(SyntaxKind::ConstKeyword),
        "constructor" => Some(SyntaxKind::ConstructorKeyword),
        "debugger" => Some(SyntaxKind::DebuggerKeyword),
        "declare" => Some(SyntaxKind::DeclareKeyword),
        "default" => Some(SyntaxKind::DefaultKeyword),
        "defer" => Some(SyntaxKind::DeferKeyword),
        "delete" => Some(SyntaxKind::DeleteKeyword),
        "do" => Some(SyntaxKind::DoKeyword),
        "else" => Some(SyntaxKind::ElseKeyword),
        "enum" => Some(SyntaxKind::EnumKeyword),
        "export" => Some(SyntaxKind::ExportKeyword),
        "extends" => Some(SyntaxKind::ExtendsKeyword),
        "false" => Some(SyntaxKind::FalseKeyword),
        "finally" => Some(SyntaxKind::FinallyKeyword),
        "for" => Some(SyntaxKind::ForKeyword),
        "from" => Some(SyntaxKind::FromKeyword),
        "function" => Some(SyntaxKind::FunctionKeyword),
        "get" => Some(SyntaxKind::GetKeyword),
        "if" => Some(SyntaxKind::IfKeyword),
        "implements" => Some(SyntaxKind::ImplementsKeyword),
        "import" => Some(SyntaxKind::ImportKeyword),
        "in" => Some(SyntaxKind::InKeyword),
        "infer" => Some(SyntaxKind::InferKeyword),
        "instanceof" => Some(SyntaxKind::InstanceOfKeyword),
        "interface" => Some(SyntaxKind::InterfaceKeyword),
        "intrinsic" => Some(SyntaxKind::IntrinsicKeyword),
        "is" => Some(SyntaxKind::IsKeyword),
        "keyof" => Some(SyntaxKind::KeyOfKeyword),
        "let" => Some(SyntaxKind::LetKeyword),
        "module" => Some(SyntaxKind::ModuleKeyword),
        "namespace" => Some(SyntaxKind::NamespaceKeyword),
        "never" => Some(SyntaxKind::NeverKeyword),
        "new" => Some(SyntaxKind::NewKeyword),
        "null" => Some(SyntaxKind::NullKeyword),
        "number" => Some(SyntaxKind::NumberKeyword),
        "object" => Some(SyntaxKind::ObjectKeyword),
        "package" => Some(SyntaxKind::PackageKeyword),
        "private" => Some(SyntaxKind::PrivateKeyword),
        "protected" => Some(SyntaxKind::ProtectedKeyword),
        "public" => Some(SyntaxKind::PublicKeyword),
        "override" => Some(SyntaxKind::OverrideKeyword),
        "out" => Some(SyntaxKind::OutKeyword),
        "readonly" => Some(SyntaxKind::ReadonlyKeyword),
        "require" => Some(SyntaxKind::RequireKeyword),
        "global" => Some(SyntaxKind::GlobalKeyword),
        "return" => Some(SyntaxKind::ReturnKeyword),
        "satisfies" => Some(SyntaxKind::SatisfiesKeyword),
        "set" => Some(SyntaxKind::SetKeyword),
        "static" => Some(SyntaxKind::StaticKeyword),
        "string" => Some(SyntaxKind::StringKeyword),
        "super" => Some(SyntaxKind::SuperKeyword),
        "switch" => Some(SyntaxKind::SwitchKeyword),
        "symbol" => Some(SyntaxKind::SymbolKeyword),
        "this" => Some(SyntaxKind::ThisKeyword),
        "throw" => Some(SyntaxKind::ThrowKeyword),
        "true" => Some(SyntaxKind::TrueKeyword),
        "try" => Some(SyntaxKind::TryKeyword),
        "type" => Some(SyntaxKind::TypeKeyword),
        "typeof" => Some(SyntaxKind::TypeOfKeyword),
        "undefined" => Some(SyntaxKind::UndefinedKeyword),
        "unique" => Some(SyntaxKind::UniqueKeyword),
        "unknown" => Some(SyntaxKind::UnknownKeyword),
        "using" => Some(SyntaxKind::UsingKeyword),
        "var" => Some(SyntaxKind::VarKeyword),
        "void" => Some(SyntaxKind::VoidKeyword),
        "while" => Some(SyntaxKind::WhileKeyword),
        "with" => Some(SyntaxKind::WithKeyword),
        "yield" => Some(SyntaxKind::YieldKeyword),
        "async" => Some(SyntaxKind::AsyncKeyword),
        "await" => Some(SyntaxKind::AwaitKeyword),
        "of" => Some(SyntaxKind::OfKeyword),
        _ => None,
    }
}

fn is_line_break(ch: i32) -> bool {
    matches!(ch, 0x000A | 0x000D | 0x2028 | 0x2029)
}

fn is_white_space_single_line(ch: i32) -> bool {
    matches!(
        ch,
        0x0020 | 0x0009 | 0x000B | 0x000C | 0x00A0 | 0x0085 | 0x1680 | 0x1685 | 0x2000
            ..=0x200B | 0x202F | 0x205F | 0x3000 | 0xFEFF
    )
}

fn is_digit(ch: i32) -> bool {
    (0x30..=0x39).contains(&ch)
}

fn is_octal_digit(ch: i32) -> bool {
    (0x30..=0x37).contains(&ch)
}

fn is_hex_digit(ch: i32) -> bool {
    is_digit(ch) || (0x41..=0x46).contains(&ch) || (0x61..=0x66).contains(&ch)
}

fn hex_value(ch: u16) -> Option<u32> {
    match ch {
        0x30..=0x39 => Some(u32::from(ch - 0x30)),
        0x41..=0x46 => Some(u32::from(ch - 0x41) + 10),
        0x61..=0x66 => Some(u32::from(ch - 0x61) + 10),
        _ => None,
    }
}

fn is_identifier_start(ch: i32) -> bool {
    if (0x41..=0x5A).contains(&ch) || (0x61..=0x7A).contains(&ch) || ch == 0x24 || ch == 0x5F {
        return true;
    }
    if ch > 127 {
        return u32::try_from(ch)
            .ok()
            .and_then(char::from_u32)
            .is_some_and(unicode_id_start::is_id_start);
    }
    false
}

fn is_identifier_part(ch: i32) -> bool {
    if (0x41..=0x5A).contains(&ch)
        || (0x61..=0x7A).contains(&ch)
        || (0x30..=0x39).contains(&ch)
        || ch == 0x24
        || ch == 0x5F
        || ch == 0x200C
        || ch == 0x200D
    {
        return true;
    }
    if ch > 127 {
        return u32::try_from(ch)
            .ok()
            .and_then(char::from_u32)
            .is_some_and(unicode_id_start::is_id_continue);
    }
    false
}

fn char_size(ch: i32) -> usize {
    if ch >= 0x10000 {
        2
    } else if ch == EOF {
        0
    } else {
        1
    }
}

fn push_code_point_utf16(out: &mut Vec<u16>, code_point: u32) {
    if let Some(c) = char::from_u32(code_point) {
        let mut buf = [0u16; 2];
        out.extend_from_slice(c.encode_utf16(&mut buf));
    } else if code_point <= 0xFFFF {
        out.push(code_point as u16);
    }
}

fn push_ascii_utf16(out: &mut Vec<u16>, s: &str) {
    out.extend(s.encode_utf16());
}

fn ascii_from_utf16(units: &[u16]) -> String {
    let mut s = String::with_capacity(units.len());
    for &u in units {
        if u <= 0x7F {
            s.push(u as u8 as char);
        }
    }
    s
}

/// Convert a JS decimal numeric string (as produced by `scanNumber`) to JS `"" + +s`.
fn js_unary_plus_to_string(s: &str) -> String {
    if s.is_empty() {
        return "0".to_string();
    }
    let val = s.parse::<f64>().unwrap_or(f64::NAN);
    number_to_string(val)
}

/// Convert an unsigned base-`radix` (2, 8, or 16) digit string to IEEE-754 `f64` with
/// round-to-nearest-even semantics matching JS `parseInt` / `+("0x...")`.
fn parse_radix_to_f64(digits: &str, radix: u32) -> f64 {
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return 0.0;
    }
    let bits_per_digit: usize = match radix {
        2 => 1,
        8 => 3,
        16 => 4,
        _ => return f64::NAN,
    };
    // Exact fast path when value fits comfortably in u128 (up to 128 bits).
    if trimmed.len().saturating_mul(bits_per_digit) <= 128
        && let Ok(v) = u128::from_str_radix(trimmed, radix)
    {
        return v as f64;
    }
    // General IEEE-754 round-to-nearest-even for arbitrarily long binary/octal/hex literals.
    let mut total_bits: usize = 0;
    let mut top64: u64 = 0;
    let mut top_bits: usize = 0;
    let mut sticky = false;
    let mut started = false;
    for b in trimmed.bytes() {
        let d = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'a'..=b'f' => u32::from(b - b'a') + 10,
            b'A'..=b'F' => u32::from(b - b'A') + 10,
            _ => continue,
        };
        for shift in (0..bits_per_digit).rev() {
            let bit = (d >> shift) & 1;
            if !started {
                if bit == 0 {
                    continue;
                }
                started = true;
            }
            total_bits += 1;
            if top_bits < 55 {
                top64 = (top64 << 1) | u64::from(bit);
                top_bits += 1;
            } else if bit != 0 {
                sticky = true;
            }
        }
    }
    if !started {
        return 0.0;
    }
    // `top64` has `top_bits` (<= 55) most-significant bits of the integer.
    // We need 53 significand bits, with bit 54 as round bit and bit 55 | sticky as sticky.
    let mut mantissa = top64 >> 2; // 53 bits
    let round_bit = (top64 >> 1) & 1;
    let sticky_bit = (top64 & 1) | u64::from(sticky);
    let mut exp = (total_bits - 1) as i32;
    if round_bit != 0 && (sticky_bit != 0 || (mantissa & 1) != 0) {
        mantissa += 1;
        if mantissa == (1u64 << 53) {
            mantissa >>= 1;
            exp += 1;
        }
    }
    if exp > 1023 {
        return f64::INFINITY;
    }
    let biased_exp = (exp + 1023) as u64;
    let bits = (biased_exp << 52) | (mantissa & ((1u64 << 52) - 1));
    f64::from_bits(bits)
}

/// Port of TS7 `parsePseudoBigInt(stringValue)` (`scanner.js:664-731`).
fn parse_pseudo_bigint(string_value: &str) -> String {
    let bytes = string_value.as_bytes();
    let log2_base: usize = match bytes.get(1) {
        Some(b'b' | b'B') => 1,
        Some(b'o' | b'O') => 3,
        Some(b'x' | b'X') => 4,
        _ => {
            let n_index = bytes.len().saturating_sub(1);
            let mut non_zero = 0;
            while non_zero < n_index && bytes.get(non_zero) == Some(&b'0') {
                non_zero += 1;
            }
            let slice = &string_value[non_zero..n_index];
            return if slice.is_empty() {
                "0".to_string()
            } else {
                slice.to_string()
            };
        }
    };
    let start_index = 2;
    let end_index = bytes.len().saturating_sub(1);
    if end_index <= start_index {
        return "0".to_string();
    }
    let bits_needed = (end_index - start_index) * log2_base;
    let seg_count = (bits_needed >> 4) + usize::from((bits_needed & 15) != 0);
    if seg_count == 0 {
        return "0".to_string();
    }
    let mut segments = vec![0u16; seg_count];
    let mut bit_offset = 0usize;
    for i in (start_index..end_index).rev() {
        let segment = bit_offset >> 4;
        let digit_char = bytes[i];
        let digit: u32 = if digit_char <= b'9' {
            u32::from(digit_char - b'0')
        } else if digit_char <= b'F' {
            10 + u32::from(digit_char - b'A')
        } else {
            10 + u32::from(digit_char - b'a')
        };
        let shifted = digit << (bit_offset & 15);
        if let Some(slot) = segments.get_mut(segment) {
            *slot |= (shifted & 0xFFFF) as u16;
        }
        let residual = shifted >> 16;
        if residual != 0
            && let Some(slot) = segments.get_mut(segment + 1)
        {
            *slot |= residual as u16;
        }
        bit_offset += log2_base;
    }
    let mut digits_rev = Vec::new();
    let mut first_nonzero = segments.len() - 1;
    let mut segments_remaining = true;
    while segments_remaining {
        let mut mod10: u32 = 0;
        segments_remaining = false;
        for seg_idx in (0..=first_nonzero).rev() {
            let new_seg = (mod10 << 16) | u32::from(segments[seg_idx]);
            let seg_val = new_seg / 10;
            segments[seg_idx] = seg_val as u16;
            mod10 = new_seg - seg_val * 10;
            if seg_val != 0 && !segments_remaining {
                first_nonzero = seg_idx;
                segments_remaining = true;
            }
        }
        digits_rev.push((b'0' + (mod10 as u8)) as char);
    }
    digits_rev.reverse();
    digits_rev.into_iter().collect()
}

struct Scanner<'a> {
    units: &'a [u16],
    end: usize,
    pos: usize,
    token_start: usize,
    token: SyntaxKind,
    token_value: Vec<u16>,
    token_flags: u32,
}

impl<'a> Scanner<'a> {
    fn new(units: &'a [u16]) -> Self {
        Self {
            units,
            end: units.len(),
            pos: 0,
            token_start: 0,
            token: SyntaxKind::Unknown,
            token_value: Vec::new(),
            token_flags: TF_NONE,
        }
    }

    fn reset_token_state(&mut self, position: usize) {
        self.pos = position;
        self.token_start = position;
        self.token = SyntaxKind::Unknown;
        self.token_value.clear();
        self.token_flags = TF_NONE;
    }

    fn char_code_unchecked(&self, pos: usize) -> i32 {
        self.units.get(pos).copied().map(i32::from).unwrap_or(EOF)
    }

    fn code_point_unchecked(&self, pos: usize) -> i32 {
        let Some(&first) = self.units.get(pos) else {
            return EOF;
        };
        let hi = u32::from(first);
        if (0xD800..=0xDBFF).contains(&hi)
            && let Some(&second) = self.units.get(pos + 1)
        {
            let lo = u32::from(second);
            if (0xDC00..=0xDFFF).contains(&lo) {
                return (((hi - 0xD800) << 10) + (lo - 0xDC00) + 0x10000) as i32;
            }
        }
        hi as i32
    }

    fn is_shebang_trivia(&self, pos: usize) -> bool {
        pos == 0 && self.char_code_unchecked(0) == 0x23 && self.char_code_unchecked(1) == 0x21
    }

    fn scan_shebang_trivia(&self, mut pos: usize) -> usize {
        pos += 2;
        while pos < self.end {
            if is_line_break(self.char_code_unchecked(pos)) {
                break;
            }
            pos += 1;
        }
        pos
    }

    fn is_conflict_marker_trivia(&self, pos: usize) -> bool {
        if pos >= self.end {
            return false;
        }
        let ch = self.char_code_unchecked(pos);
        if pos == 0 || is_line_break(self.char_code_unchecked(pos - 1)) {
            if (ch == 0x3C || ch == 0x3E || ch == 0x3D)
                && pos + 6 < self.end
                && self.char_code_unchecked(pos + 1) == ch
                && self.char_code_unchecked(pos + 2) == ch
                && self.char_code_unchecked(pos + 3) == ch
                && self.char_code_unchecked(pos + 4) == ch
                && self.char_code_unchecked(pos + 5) == ch
                && self.char_code_unchecked(pos + 6) == ch
            {
                return ch == 0x3D || self.char_code_unchecked(pos + 7) == 0x20;
            }
            if ch == 0x7C
                && pos + 6 < self.end
                && self.char_code_unchecked(pos + 1) == ch
                && self.char_code_unchecked(pos + 2) == ch
                && self.char_code_unchecked(pos + 3) == ch
                && self.char_code_unchecked(pos + 4) == ch
                && self.char_code_unchecked(pos + 5) == ch
                && self.char_code_unchecked(pos + 6) == ch
            {
                return true;
            }
        }
        false
    }

    fn scan_conflict_marker_trivia(&self, mut pos: usize) -> usize {
        let ch = self.char_code_unchecked(pos);
        if ch == 0x3C || ch == 0x3E {
            while pos < self.end && !is_line_break(self.char_code_unchecked(pos)) {
                pos += 1;
            }
        } else {
            pos += 7;
            while pos < self.end {
                let current = self.char_code_unchecked(pos);
                if (current == 0x3D || current == 0x3E) && self.is_conflict_marker_trivia(pos) {
                    break;
                }
                pos += 1;
            }
        }
        pos
    }

    fn scan_number_fragment(&mut self) -> String {
        let mut start = self.pos;
        let mut allow_separator = false;
        let mut result = String::new();
        loop {
            let ch = self.char_code_unchecked(self.pos);
            if ch == 0x5F {
                self.token_flags |= TF_CONTAINS_SEPARATOR;
                if allow_separator {
                    allow_separator = false;
                    result.push_str(&ascii_from_utf16(&self.units[start..self.pos]));
                } else {
                    self.token_flags |= TF_CONTAINS_INVALID_SEPARATOR;
                }
                self.pos += 1;
                start = self.pos;
                continue;
            }
            if is_digit(ch) {
                allow_separator = true;
                self.pos += 1;
                continue;
            }
            break;
        }
        if self.pos > 0 && self.char_code_unchecked(self.pos - 1) == 0x5F {
            self.token_flags |= TF_CONTAINS_INVALID_SEPARATOR;
        }
        result.push_str(&ascii_from_utf16(&self.units[start..self.pos]));
        result
    }

    fn scan_digits(&mut self) -> (bool, String) {
        let start = self.pos;
        let mut is_octal = true;
        while self.pos < self.end && is_digit(self.char_code_unchecked(self.pos)) {
            if !is_octal_digit(self.char_code_unchecked(self.pos)) {
                is_octal = false;
            }
            self.pos += 1;
        }
        let digits = ascii_from_utf16(&self.units[start..self.pos]);
        self.token_value.clear();
        push_ascii_utf16(&mut self.token_value, &digits);
        (is_octal, digits)
    }

    fn check_for_identifier_start_after_numeric_literal(&mut self) {
        if !is_identifier_start(self.code_point_unchecked(self.pos)) {
            return;
        }
        let identifier_start = self.pos;
        let parts = self.scan_identifier_parts();
        if !(parts.len() == 1 && self.char_code_unchecked(identifier_start) == 0x6E) {
            self.pos = identifier_start;
        }
    }

    fn scan_number(&mut self) -> SyntaxKind {
        let start = self.pos;
        let main_fragment: String;
        if self.char_code_unchecked(self.pos) == 0x30 {
            self.pos += 1;
            if self.char_code_unchecked(self.pos) == 0x5F {
                self.token_flags |= TF_CONTAINS_SEPARATOR | TF_CONTAINS_INVALID_SEPARATOR;
                self.pos -= 1;
                main_fragment = self.scan_number_fragment();
            } else {
                let (is_octal, digits) = self.scan_digits();
                if !is_octal {
                    self.token_flags |= TF_CONTAINS_LEADING_ZERO;
                    main_fragment = js_unary_plus_to_string(&digits);
                } else if digits.is_empty() {
                    main_fragment = "0".to_string();
                } else {
                    let val = number_to_string(parse_radix_to_f64(&digits, 8));
                    self.token_value.clear();
                    push_ascii_utf16(&mut self.token_value, &val);
                    self.token_flags |= TF_OCTAL;
                    return SyntaxKind::NumericLiteral;
                }
            }
        } else {
            main_fragment = self.scan_number_fragment();
        }

        let mut decimal_fragment: Option<String> = None;
        let mut scientific_fragment: Option<String> = None;
        if self.char_code_unchecked(self.pos) == 0x2E {
            self.pos += 1;
            decimal_fragment = Some(self.scan_number_fragment());
        }
        let mut num_end = self.pos;
        let next = self.char_code_unchecked(self.pos);
        if next == 0x45 || next == 0x65 {
            self.pos += 1;
            self.token_flags |= TF_SCIENTIFIC;
            let sign = self.char_code_unchecked(self.pos);
            if sign == 0x2B || sign == 0x2D {
                self.pos += 1;
            }
            let pre_numeric_part = self.pos;
            let final_fragment = self.scan_number_fragment();
            if !final_fragment.is_empty() {
                let mut sci = ascii_from_utf16(&self.units[num_end..pre_numeric_part]);
                sci.push_str(&final_fragment);
                scientific_fragment = Some(sci);
                num_end = self.pos;
            }
        }

        let result = if (self.token_flags & TF_CONTAINS_SEPARATOR) != 0 {
            let mut r = main_fragment;
            if let Some(ref dec) = decimal_fragment
                && !dec.is_empty()
            {
                r.push('.');
                r.push_str(dec);
            }
            if let Some(ref sci) = scientific_fragment {
                r.push_str(sci);
            }
            r
        } else {
            ascii_from_utf16(&self.units[start..num_end])
        };

        if (self.token_flags & TF_CONTAINS_LEADING_ZERO) != 0 {
            let val = js_unary_plus_to_string(&result);
            self.token_value.clear();
            push_ascii_utf16(&mut self.token_value, &val);
            return SyntaxKind::NumericLiteral;
        }
        if decimal_fragment.is_some() || (self.token_flags & TF_SCIENTIFIC) != 0 {
            self.check_for_identifier_start_after_numeric_literal();
            let val = js_unary_plus_to_string(&result);
            self.token_value.clear();
            push_ascii_utf16(&mut self.token_value, &val);
            return SyntaxKind::NumericLiteral;
        }
        self.token_value.clear();
        push_ascii_utf16(&mut self.token_value, &result);
        let kind = self.check_bigint_suffix();
        self.check_for_identifier_start_after_numeric_literal();
        kind
    }

    fn scan_hex_digits(
        &mut self,
        min_count: usize,
        scan_as_many_as_possible: bool,
        can_have_separators: bool,
    ) -> String {
        let mut value_chars = String::new();
        let mut allow_separator = false;
        while value_chars.len() < min_count || scan_as_many_as_possible {
            let mut ch = self.char_code_unchecked(self.pos);
            if can_have_separators && ch == 0x5F {
                self.token_flags |= TF_CONTAINS_SEPARATOR;
                if allow_separator {
                    allow_separator = false;
                }
                self.pos += 1;
                continue;
            }
            allow_separator = can_have_separators;
            if (0x41..=0x46).contains(&ch) {
                ch += 0x61 - 0x41;
            } else if !((0x30..=0x39).contains(&ch) || (0x61..=0x66).contains(&ch)) {
                break;
            }
            value_chars.push(ch as u8 as char);
            self.pos += 1;
        }
        if value_chars.len() < min_count {
            value_chars.clear();
        }
        value_chars
    }

    fn scan_exact_hex_digits(&mut self, count: usize) -> i32 {
        let value_str = self.scan_hex_digits(count, false, false);
        if value_str.is_empty() {
            -1
        } else {
            i32::from_str_radix(&value_str, 16).unwrap_or(-1)
        }
    }

    fn scan_binary_or_octal_digits(&mut self, base: i32) -> String {
        let mut value = String::new();
        let mut separator_allowed = false;
        loop {
            let ch = self.char_code_unchecked(self.pos);
            if ch == 0x5F {
                self.token_flags |= TF_CONTAINS_SEPARATOR;
                if separator_allowed {
                    separator_allowed = false;
                }
                self.pos += 1;
                continue;
            }
            separator_allowed = true;
            if !is_digit(ch) || ch - 0x30 >= base {
                break;
            }
            value.push(ch as u8 as char);
            self.pos += 1;
        }
        value
    }

    fn check_bigint_suffix(&mut self) -> SyntaxKind {
        let current_ascii = ascii_from_utf16(&self.token_value);
        if self.char_code_unchecked(self.pos) == 0x6E {
            let mut val = current_ascii;
            val.push('n');
            if (self.token_flags & TF_BINARY_OR_OCTAL_SPECIFIER) != 0 {
                val = format!("{}n", parse_pseudo_bigint(&val));
            }
            self.token_value.clear();
            push_ascii_utf16(&mut self.token_value, &val);
            self.pos += 1;
            SyntaxKind::BigIntLiteral
        } else {
            let numeric_value = if (self.token_flags & TF_BINARY_SPECIFIER) != 0 {
                let digits = current_ascii.get(2..).unwrap_or("");
                parse_radix_to_f64(digits, 2)
            } else if (self.token_flags & TF_OCTAL_SPECIFIER) != 0 {
                let digits = current_ascii.get(2..).unwrap_or("");
                parse_radix_to_f64(digits, 8)
            } else if (self.token_flags & TF_HEX_SPECIFIER) != 0 {
                let digits = current_ascii.get(2..).unwrap_or("");
                parse_radix_to_f64(digits, 16)
            } else if current_ascii.is_empty() {
                0.0
            } else {
                current_ascii.parse::<f64>().unwrap_or(f64::NAN)
            };
            let formatted = number_to_string(numeric_value);
            self.token_value.clear();
            push_ascii_utf16(&mut self.token_value, &formatted);
            SyntaxKind::NumericLiteral
        }
    }

    fn scan_extended_unicode_escape(&mut self) -> Vec<u16> {
        let start = self.pos;
        self.pos += 3;
        let escaped_str = self.scan_hex_digits(1, true, false);
        let escaped_val: i64 = if escaped_str.is_empty() {
            -1
        } else {
            let mut acc: i64 = 0;
            for b in escaped_str.bytes() {
                let d = match b {
                    b'0'..=b'9' => i64::from(b - b'0'),
                    b'a'..=b'f' => i64::from(b - b'a') + 10,
                    _ => 0,
                };
                acc = (acc * 16 + d).min(0x11_0000);
            }
            acc
        };
        let mut is_invalid = !(0..=0x10_FFFF).contains(&escaped_val);
        if self.pos >= self.end {
            is_invalid = true;
        } else if self.char_code_unchecked(self.pos) == 0x7D {
            self.pos += 1;
        } else {
            is_invalid = true;
        }
        if is_invalid {
            self.token_flags |= TF_CONTAINS_INVALID_ESCAPE;
            return self.units[start..self.pos].to_vec();
        }
        self.token_flags |= TF_EXTENDED_UNICODE_ESCAPE;
        let mut out = Vec::with_capacity(2);
        push_code_point_utf16(&mut out, escaped_val as u32);
        out
    }

    fn peek_unicode_escape(&mut self) -> i32 {
        if self.pos + 5 < self.end && self.char_code_unchecked(self.pos + 1) == 0x75 {
            let start = self.pos;
            self.pos += 2;
            let value = self.scan_exact_hex_digits(4);
            self.pos = start;
            return value;
        }
        -1
    }

    fn peek_extended_unicode_escape(&mut self) -> i32 {
        if self.code_point_unchecked(self.pos + 1) == 0x75
            && self.code_point_unchecked(self.pos + 2) == 0x7B
        {
            let start = self.pos;
            self.pos += 3;
            let escaped_str = self.scan_hex_digits(1, true, false);
            self.pos = start;
            if escaped_str.is_empty() {
                return -1;
            }
            let mut acc: i32 = 0;
            for b in escaped_str.bytes() {
                let d = match b {
                    b'0'..=b'9' => i32::from(b - b'0'),
                    b'a'..=b'f' => i32::from(b - b'a') + 10,
                    _ => 0,
                };
                acc = acc.saturating_mul(16).saturating_add(d).min(0x11_0000);
            }
            return acc;
        }
        -1
    }

    fn scan_escape_sequence(&mut self, flags: u32) -> Vec<u16> {
        let start = self.pos;
        self.pos += 1;
        if self.pos >= self.end {
            return Vec::new();
        }
        let ch = self.char_code_unchecked(self.pos);
        self.pos += 1;
        match ch {
            0x30 => {
                if self.pos >= self.end || !is_digit(self.char_code_unchecked(self.pos)) {
                    return vec![0];
                }
                if self.pos < self.end && is_octal_digit(self.char_code_unchecked(self.pos)) {
                    self.pos += 1;
                }
                if self.pos < self.end && is_octal_digit(self.char_code_unchecked(self.pos)) {
                    self.pos += 1;
                }
                self.token_flags |= TF_CONTAINS_INVALID_ESCAPE;
                if (flags & ESF_REPORT_INVALID_ESCAPE_ERRORS) != 0 {
                    let oct = ascii_from_utf16(&self.units[start + 1..self.pos]);
                    let code = u16::from_str_radix(&oct, 8).unwrap_or(0);
                    return vec![code];
                }
                self.units[start..self.pos].to_vec()
            }
            0x31..=0x33 => {
                if self.pos < self.end && is_octal_digit(self.char_code_unchecked(self.pos)) {
                    self.pos += 1;
                }
                if self.pos < self.end && is_octal_digit(self.char_code_unchecked(self.pos)) {
                    self.pos += 1;
                }
                self.token_flags |= TF_CONTAINS_INVALID_ESCAPE;
                if (flags & ESF_REPORT_INVALID_ESCAPE_ERRORS) != 0 {
                    let oct = ascii_from_utf16(&self.units[start + 1..self.pos]);
                    let code = u16::from_str_radix(&oct, 8).unwrap_or(0);
                    return vec![code];
                }
                self.units[start..self.pos].to_vec()
            }
            0x34..=0x37 => {
                if self.pos < self.end && is_octal_digit(self.char_code_unchecked(self.pos)) {
                    self.pos += 1;
                }
                self.token_flags |= TF_CONTAINS_INVALID_ESCAPE;
                if (flags & ESF_REPORT_INVALID_ESCAPE_ERRORS) != 0 {
                    let oct = ascii_from_utf16(&self.units[start + 1..self.pos]);
                    let code = u16::from_str_radix(&oct, 8).unwrap_or(0);
                    return vec![code];
                }
                self.units[start..self.pos].to_vec()
            }
            0x38 | 0x39 => {
                self.token_flags |= TF_CONTAINS_INVALID_ESCAPE;
                if (flags & ESF_REPORT_INVALID_ESCAPE_ERRORS) != 0 {
                    return vec![ch as u16];
                }
                self.units[start..self.pos].to_vec()
            }
            0x62 => vec![0x0008], // \b
            0x74 => vec![0x0009], // \t
            0x6E => vec![0x000A], // \n
            0x76 => vec![0x000B], // \v
            0x66 => vec![0x000C], // \f
            0x72 => vec![0x000D], // \r
            0x27 => vec![0x0027], // \'
            0x22 => vec![0x0022], // \"
            0x75 => {
                if self.pos < self.end && self.char_code_unchecked(self.pos) == 0x7B {
                    self.pos -= 2;
                    let result = self.scan_extended_unicode_escape();
                    if (flags & ESF_ALLOW_EXTENDED_UNICODE_ESCAPE) == 0 {
                        self.token_flags |= TF_CONTAINS_INVALID_ESCAPE;
                    }
                    return result;
                }
                let mut val: u16 = 0;
                while self.pos < start + 6 {
                    if self.pos < self.end && is_hex_digit(self.char_code_unchecked(self.pos)) {
                        if let Some(d) = hex_value(self.units[self.pos]) {
                            val = (val << 4) | (d as u16);
                        }
                        self.pos += 1;
                    } else {
                        self.token_flags |= TF_CONTAINS_INVALID_ESCAPE;
                        return self.units[start..self.pos].to_vec();
                    }
                }
                self.token_flags |= TF_UNICODE_ESCAPE;
                vec![val]
            }
            0x78 => {
                let mut val: u16 = 0;
                while self.pos < start + 4 {
                    if self.pos < self.end && is_hex_digit(self.char_code_unchecked(self.pos)) {
                        if let Some(d) = hex_value(self.units[self.pos]) {
                            val = (val << 4) | (d as u16);
                        }
                        self.pos += 1;
                    } else {
                        self.token_flags |= TF_CONTAINS_INVALID_ESCAPE;
                        return self.units[start..self.pos].to_vec();
                    }
                }
                self.token_flags |= TF_HEX_ESCAPE;
                vec![val]
            }
            0x000D => {
                if self.pos < self.end && self.char_code_unchecked(self.pos) == 0x000A {
                    self.pos += 1;
                }
                Vec::new()
            }
            0x000A | 0x2028 | 0x2029 => Vec::new(),
            _ => vec![ch as u16],
        }
    }

    fn scan_string(&mut self) -> Vec<u16> {
        let quote = self.char_code_unchecked(self.pos);
        self.pos += 1;
        let mut result = Vec::new();
        let mut start = self.pos;
        loop {
            if self.pos >= self.end {
                result.extend_from_slice(&self.units[start..self.pos]);
                self.token_flags |= TF_UNTERMINATED;
                break;
            }
            let ch = self.char_code_unchecked(self.pos);
            if ch == quote {
                result.extend_from_slice(&self.units[start..self.pos]);
                self.pos += 1;
                break;
            }
            if ch == 0x5C {
                result.extend_from_slice(&self.units[start..self.pos]);
                let esc = self.scan_escape_sequence(ESF_STRING | ESF_REPORT_ERRORS);
                result.extend_from_slice(&esc);
                start = self.pos;
                continue;
            }
            if ch == 0x000A || ch == 0x000D {
                result.extend_from_slice(&self.units[start..self.pos]);
                self.token_flags |= TF_UNTERMINATED;
                break;
            }
            self.pos += 1;
        }
        result
    }

    fn scan_template_and_set_token_value(
        &mut self,
        should_emit_invalid_escape_error: bool,
    ) -> SyntaxKind {
        let started_with_backtick = self.char_code_unchecked(self.pos) == 0x60;
        self.pos += 1;
        let mut start = self.pos;
        let mut contents = Vec::new();
        let resulting_token;
        loop {
            if self.pos >= self.end {
                contents.extend_from_slice(&self.units[start..self.pos]);
                self.token_flags |= TF_UNTERMINATED;
                resulting_token = if started_with_backtick {
                    SyntaxKind::NoSubstitutionTemplateLiteral
                } else {
                    SyntaxKind::TemplateTail
                };
                break;
            }
            let curr = self.char_code_unchecked(self.pos);
            if curr == 0x60 {
                contents.extend_from_slice(&self.units[start..self.pos]);
                self.pos += 1;
                resulting_token = if started_with_backtick {
                    SyntaxKind::NoSubstitutionTemplateLiteral
                } else {
                    SyntaxKind::TemplateTail
                };
                break;
            }
            if curr == 0x24
                && self.pos + 1 < self.end
                && self.char_code_unchecked(self.pos + 1) == 0x7B
            {
                contents.extend_from_slice(&self.units[start..self.pos]);
                self.pos += 2;
                resulting_token = if started_with_backtick {
                    SyntaxKind::TemplateHead
                } else {
                    SyntaxKind::TemplateMiddle
                };
                break;
            }
            if curr == 0x5C {
                contents.extend_from_slice(&self.units[start..self.pos]);
                let flags = ESF_STRING
                    | if should_emit_invalid_escape_error {
                        ESF_REPORT_ERRORS
                    } else {
                        0
                    };
                let esc = self.scan_escape_sequence(flags);
                contents.extend_from_slice(&esc);
                start = self.pos;
                continue;
            }
            if curr == 0x000D {
                contents.extend_from_slice(&self.units[start..self.pos]);
                self.pos += 1;
                if self.pos < self.end && self.char_code_unchecked(self.pos) == 0x000A {
                    self.pos += 1;
                }
                contents.push(0x000A);
                start = self.pos;
                continue;
            }
            self.pos += 1;
        }
        self.token_value = contents;
        resulting_token
    }

    fn re_scan_template_token(&mut self, is_tagged_template: bool) -> SyntaxKind {
        self.pos = self.token_start;
        self.token = self.scan_template_and_set_token_value(!is_tagged_template);
        self.token
    }

    fn scan_identifier_parts(&mut self) -> Vec<u16> {
        let mut result = Vec::new();
        let mut start = self.pos;
        while self.pos < self.end {
            let mut ch = self.code_point_unchecked(self.pos);
            if is_identifier_part(ch) {
                self.pos += char_size(ch);
            } else if ch == 0x5C {
                ch = self.peek_extended_unicode_escape();
                if ch >= 0 && is_identifier_part(ch) {
                    result.extend_from_slice(&self.units[start..self.pos]);
                    let esc = self.scan_extended_unicode_escape();
                    result.extend_from_slice(&esc);
                    start = self.pos;
                    continue;
                }
                ch = self.peek_unicode_escape();
                if !(ch >= 0 && is_identifier_part(ch)) {
                    break;
                }
                self.token_flags |= TF_UNICODE_ESCAPE;
                result.extend_from_slice(&self.units[start..self.pos]);
                push_code_point_utf16(&mut result, ch as u32);
                self.pos += 6;
                start = self.pos;
            } else {
                break;
            }
        }
        result.extend_from_slice(&self.units[start..self.pos]);
        result
    }

    fn get_identifier_token(&mut self) -> SyntaxKind {
        let len = self.token_value.len();
        if (2..=12).contains(&len) {
            let first = self.token_value[0];
            if (0x61..=0x7A).contains(&first)
                && self.token_value.iter().all(|&u| (0x61..=0x7A).contains(&u))
            {
                let ascii = ascii_from_utf16(&self.token_value);
                if let Some(kw) = lookup_keyword(&ascii) {
                    self.token = kw;
                    return kw;
                }
            }
        }
        self.token = SyntaxKind::Identifier;
        SyntaxKind::Identifier
    }

    fn scan_identifier(&mut self, start_character: i32) -> Option<SyntaxKind> {
        let mut ch = start_character;
        if is_identifier_start(ch) {
            self.pos += char_size(ch);
            while self.pos < self.end {
                ch = self.code_point_unchecked(self.pos);
                if is_identifier_part(ch) {
                    self.pos += char_size(ch);
                } else {
                    break;
                }
            }
            self.token_value = self.units[self.token_start..self.pos].to_vec();
            if self.pos < self.end && ch == 0x5C {
                let parts = self.scan_identifier_parts();
                self.token_value.extend_from_slice(&parts);
            }
            return Some(self.get_identifier_token());
        }
        None
    }

    fn scan(&mut self) -> SyntaxKind {
        self.token_flags = TF_NONE;
        loop {
            self.token_start = self.pos;
            if self.pos >= self.end {
                self.token = SyntaxKind::EndOfFile;
                return self.token;
            }
            let ch = self.code_point_unchecked(self.pos);
            if self.pos == 0 && ch == 0x23 && self.is_shebang_trivia(self.pos) {
                self.pos = self.scan_shebang_trivia(self.pos);
                continue;
            }
            match ch {
                0x000A | 0x000D => {
                    self.token_flags |= TF_PRECEDING_LINE_BREAK;
                    self.pos += 1;
                    continue;
                }
                0x0009
                | 0x000B
                | 0x000C
                | 0x0020
                | 0x00A0
                | 0x1680
                | 0x1685
                | 0x2000..=0x200B
                | 0x202F
                | 0x205F
                | 0x3000
                | 0xFEFF => {
                    self.pos += 1;
                    continue;
                }
                0x21 => {
                    if self.char_code_unchecked(self.pos + 1) == 0x3D {
                        if self.char_code_unchecked(self.pos + 2) == 0x3D {
                            self.pos += 3;
                            self.token = SyntaxKind::ExclamationEqualsEqualsToken;
                            return self.token;
                        }
                        self.pos += 2;
                        self.token = SyntaxKind::ExclamationEqualsToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::ExclamationToken;
                    return self.token;
                }
                0x22 | 0x27 => {
                    self.token_value = self.scan_string();
                    self.token = SyntaxKind::StringLiteral;
                    return self.token;
                }
                0x60 => {
                    self.token = self.scan_template_and_set_token_value(false);
                    return self.token;
                }
                0x25 => {
                    if self.char_code_unchecked(self.pos + 1) == 0x3D {
                        self.pos += 2;
                        self.token = SyntaxKind::PercentEqualsToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::PercentToken;
                    return self.token;
                }
                0x26 => {
                    if self.char_code_unchecked(self.pos + 1) == 0x26 {
                        if self.char_code_unchecked(self.pos + 2) == 0x3D {
                            self.pos += 3;
                            self.token = SyntaxKind::AmpersandAmpersandEqualsToken;
                            return self.token;
                        }
                        self.pos += 2;
                        self.token = SyntaxKind::AmpersandAmpersandToken;
                        return self.token;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x3D {
                        self.pos += 2;
                        self.token = SyntaxKind::AmpersandEqualsToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::AmpersandToken;
                    return self.token;
                }
                0x28 => {
                    self.pos += 1;
                    self.token = SyntaxKind::OpenParenToken;
                    return self.token;
                }
                0x29 => {
                    self.pos += 1;
                    self.token = SyntaxKind::CloseParenToken;
                    return self.token;
                }
                0x2A => {
                    if self.char_code_unchecked(self.pos + 1) == 0x3D {
                        self.pos += 2;
                        self.token = SyntaxKind::AsteriskEqualsToken;
                        return self.token;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x2A {
                        if self.char_code_unchecked(self.pos + 2) == 0x3D {
                            self.pos += 3;
                            self.token = SyntaxKind::AsteriskAsteriskEqualsToken;
                            return self.token;
                        }
                        self.pos += 2;
                        self.token = SyntaxKind::AsteriskAsteriskToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::AsteriskToken;
                    return self.token;
                }
                0x2B => {
                    if self.char_code_unchecked(self.pos + 1) == 0x2B {
                        self.pos += 2;
                        self.token = SyntaxKind::PlusPlusToken;
                        return self.token;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x3D {
                        self.pos += 2;
                        self.token = SyntaxKind::PlusEqualsToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::PlusToken;
                    return self.token;
                }
                0x2C => {
                    self.pos += 1;
                    self.token = SyntaxKind::CommaToken;
                    return self.token;
                }
                0x2D => {
                    if self.char_code_unchecked(self.pos + 1) == 0x2D {
                        self.pos += 2;
                        self.token = SyntaxKind::MinusMinusToken;
                        return self.token;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x3D {
                        self.pos += 2;
                        self.token = SyntaxKind::MinusEqualsToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::MinusToken;
                    return self.token;
                }
                0x2E => {
                    if is_digit(self.char_code_unchecked(self.pos + 1)) {
                        self.scan_number();
                        self.token = SyntaxKind::NumericLiteral;
                        return self.token;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x2E
                        && self.char_code_unchecked(self.pos + 2) == 0x2E
                    {
                        self.pos += 3;
                        self.token = SyntaxKind::DotDotDotToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::DotToken;
                    return self.token;
                }
                0x2F => {
                    if self.char_code_unchecked(self.pos + 1) == 0x2F {
                        self.pos += 2;
                        while self.pos < self.end {
                            if is_line_break(self.char_code_unchecked(self.pos)) {
                                break;
                            }
                            self.pos += 1;
                        }
                        continue;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x2A {
                        self.pos += 2;
                        while self.pos < self.end {
                            let cur = self.char_code_unchecked(self.pos);
                            if cur == 0x2A && self.char_code_unchecked(self.pos + 1) == 0x2F {
                                self.pos += 2;
                                break;
                            }
                            self.pos += 1;
                            if is_line_break(cur) {
                                self.token_flags |= TF_PRECEDING_LINE_BREAK;
                            }
                        }
                        continue;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x3D {
                        self.pos += 2;
                        self.token = SyntaxKind::SlashEqualsToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::SlashToken;
                    return self.token;
                }
                0x30 => {
                    let next = self.char_code_unchecked(self.pos + 1);
                    if self.pos + 2 < self.end && (next == 0x58 || next == 0x78) {
                        self.pos += 2;
                        let mut hex = self.scan_hex_digits(1, true, true);
                        if hex.is_empty() {
                            hex.push('0');
                        }
                        let full = format!("0x{hex}");
                        self.token_value.clear();
                        push_ascii_utf16(&mut self.token_value, &full);
                        self.token_flags |= TF_HEX_SPECIFIER;
                        self.token = self.check_bigint_suffix();
                        return self.token;
                    }
                    if self.pos + 2 < self.end && (next == 0x42 || next == 0x62) {
                        self.pos += 2;
                        let mut bin = self.scan_binary_or_octal_digits(2);
                        if bin.is_empty() {
                            bin.push('0');
                        }
                        let full = format!("0b{bin}");
                        self.token_value.clear();
                        push_ascii_utf16(&mut self.token_value, &full);
                        self.token_flags |= TF_BINARY_SPECIFIER;
                        self.token = self.check_bigint_suffix();
                        return self.token;
                    }
                    if self.pos + 2 < self.end && (next == 0x4F || next == 0x6F) {
                        self.pos += 2;
                        let mut oct = self.scan_binary_or_octal_digits(8);
                        if oct.is_empty() {
                            oct.push('0');
                        }
                        let full = format!("0o{oct}");
                        self.token_value.clear();
                        push_ascii_utf16(&mut self.token_value, &full);
                        self.token_flags |= TF_OCTAL_SPECIFIER;
                        self.token = self.check_bigint_suffix();
                        return self.token;
                    }
                    self.token = self.scan_number();
                    return self.token;
                }
                0x31..=0x39 => {
                    self.token = self.scan_number();
                    return self.token;
                }
                0x3A => {
                    self.pos += 1;
                    self.token = SyntaxKind::ColonToken;
                    return self.token;
                }
                0x3B => {
                    self.pos += 1;
                    self.token = SyntaxKind::SemicolonToken;
                    return self.token;
                }
                0x3C => {
                    if self.is_conflict_marker_trivia(self.pos) {
                        self.pos = self.scan_conflict_marker_trivia(self.pos);
                        continue;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x3C {
                        if self.char_code_unchecked(self.pos + 2) == 0x3D {
                            self.pos += 3;
                            self.token = SyntaxKind::LessThanLessThanEqualsToken;
                            return self.token;
                        }
                        self.pos += 2;
                        self.token = SyntaxKind::LessThanLessThanToken;
                        return self.token;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x3D {
                        self.pos += 2;
                        self.token = SyntaxKind::LessThanEqualsToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::LessThanToken;
                    return self.token;
                }
                0x3D => {
                    if self.is_conflict_marker_trivia(self.pos) {
                        self.pos = self.scan_conflict_marker_trivia(self.pos);
                        continue;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x3D {
                        if self.char_code_unchecked(self.pos + 2) == 0x3D {
                            self.pos += 3;
                            self.token = SyntaxKind::EqualsEqualsEqualsToken;
                            return self.token;
                        }
                        self.pos += 2;
                        self.token = SyntaxKind::EqualsEqualsToken;
                        return self.token;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x3E {
                        self.pos += 2;
                        self.token = SyntaxKind::EqualsGreaterThanToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::EqualsToken;
                    return self.token;
                }
                0x3E => {
                    if self.is_conflict_marker_trivia(self.pos) {
                        self.pos = self.scan_conflict_marker_trivia(self.pos);
                        continue;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::GreaterThanToken;
                    return self.token;
                }
                0x3F => {
                    if self.char_code_unchecked(self.pos + 1) == 0x2E
                        && !is_digit(self.char_code_unchecked(self.pos + 2))
                    {
                        self.pos += 2;
                        self.token = SyntaxKind::QuestionDotToken;
                        return self.token;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x3F {
                        if self.char_code_unchecked(self.pos + 2) == 0x3D {
                            self.pos += 3;
                            self.token = SyntaxKind::QuestionQuestionEqualsToken;
                            return self.token;
                        }
                        self.pos += 2;
                        self.token = SyntaxKind::QuestionQuestionToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::QuestionToken;
                    return self.token;
                }
                0x5B => {
                    self.pos += 1;
                    self.token = SyntaxKind::OpenBracketToken;
                    return self.token;
                }
                0x5D => {
                    self.pos += 1;
                    self.token = SyntaxKind::CloseBracketToken;
                    return self.token;
                }
                0x5E => {
                    if self.char_code_unchecked(self.pos + 1) == 0x3D {
                        self.pos += 2;
                        self.token = SyntaxKind::CaretEqualsToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::CaretToken;
                    return self.token;
                }
                0x7B => {
                    self.pos += 1;
                    self.token = SyntaxKind::OpenBraceToken;
                    return self.token;
                }
                0x7C => {
                    if self.is_conflict_marker_trivia(self.pos) {
                        self.pos = self.scan_conflict_marker_trivia(self.pos);
                        continue;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x7C {
                        if self.char_code_unchecked(self.pos + 2) == 0x3D {
                            self.pos += 3;
                            self.token = SyntaxKind::BarBarEqualsToken;
                            return self.token;
                        }
                        self.pos += 2;
                        self.token = SyntaxKind::BarBarToken;
                        return self.token;
                    }
                    if self.char_code_unchecked(self.pos + 1) == 0x3D {
                        self.pos += 2;
                        self.token = SyntaxKind::BarEqualsToken;
                        return self.token;
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::BarToken;
                    return self.token;
                }
                0x7D => {
                    self.pos += 1;
                    self.token = SyntaxKind::CloseBraceToken;
                    return self.token;
                }
                0x7E => {
                    self.pos += 1;
                    self.token = SyntaxKind::TildeToken;
                    return self.token;
                }
                0x40 => {
                    self.pos += 1;
                    self.token = SyntaxKind::AtToken;
                    return self.token;
                }
                0x5C => {
                    let extended = self.peek_extended_unicode_escape();
                    if extended >= 0 && is_identifier_start(extended) {
                        let mut val = self.scan_extended_unicode_escape();
                        val.extend_from_slice(&self.scan_identifier_parts());
                        self.token_value = val;
                        return self.get_identifier_token();
                    }
                    let cooked = self.peek_unicode_escape();
                    if cooked >= 0 && is_identifier_start(cooked) {
                        self.pos += 6;
                        self.token_flags |= TF_UNICODE_ESCAPE;
                        let mut val = vec![cooked as u16];
                        val.extend_from_slice(&self.scan_identifier_parts());
                        self.token_value = val;
                        return self.get_identifier_token();
                    }
                    self.pos += 1;
                    self.token = SyntaxKind::Unknown;
                    return self.token;
                }
                0x23 => {
                    if self.pos != 0 && self.char_code_unchecked(self.pos + 1) == 0x21 {
                        self.pos += 1;
                        self.token = SyntaxKind::Unknown;
                        return self.token;
                    }
                    let char_after_hash = self.code_point_unchecked(self.pos + 1);
                    if char_after_hash == 0x5C {
                        self.pos += 1;
                        let extended = self.peek_extended_unicode_escape();
                        if extended >= 0 && is_identifier_start(extended) {
                            let mut val = vec![0x23];
                            val.extend_from_slice(&self.scan_extended_unicode_escape());
                            val.extend_from_slice(&self.scan_identifier_parts());
                            self.token_value = val;
                            self.token = SyntaxKind::PrivateIdentifier;
                            return self.token;
                        }
                        let cooked = self.peek_unicode_escape();
                        if cooked >= 0 && is_identifier_start(cooked) {
                            self.pos += 6;
                            self.token_flags |= TF_UNICODE_ESCAPE;
                            let mut val = vec![0x23, cooked as u16];
                            val.extend_from_slice(&self.scan_identifier_parts());
                            self.token_value = val;
                            self.token = SyntaxKind::PrivateIdentifier;
                            return self.token;
                        }
                        self.pos -= 1;
                    }
                    if is_identifier_start(char_after_hash) {
                        self.pos += 1;
                        let _ = self.scan_identifier(char_after_hash);
                    } else {
                        self.token_value = vec![0x23];
                    }
                    self.token = SyntaxKind::PrivateIdentifier;
                    return self.token;
                }
                0xFFFD => {
                    self.pos = self.end;
                    self.token = SyntaxKind::NonTextFileMarkerTrivia;
                    return self.token;
                }
                _ => {
                    if let Some(kind) = self.scan_identifier(ch) {
                        self.token = kind;
                        return self.token;
                    }
                    if is_white_space_single_line(ch) {
                        self.pos += char_size(ch);
                        continue;
                    }
                    if is_line_break(ch) {
                        self.token_flags |= TF_PRECEDING_LINE_BREAK;
                        self.pos += char_size(ch);
                        continue;
                    }
                    self.pos += char_size(ch);
                    self.token = SyntaxKind::Unknown;
                    return self.token;
                }
            }
        }
    }
}

fn tokenization_error(file: &str, position: usize) -> String {
    format!(
        "TypeError: JAVASCRIPT_TOKENIZATION_FAILED: {} at {position}",
        json_stringify_string(file)
    )
}

/// Scan UTF-16 code units with TS7 context-free lexical semantics (lossless for lone surrogates).
pub fn scan_javascript_tokens_utf16(
    units: &[u16],
    file: &str,
) -> Result<Vec<Utf16JavaScriptToken>, String> {
    let mut position = 0usize;
    let mut scanner = Scanner::new(units);
    let mut template_brace_depths: Vec<usize> = Vec::new();
    let mut tokens = Vec::new();

    loop {
        let mut kind = scanner.scan();
        if kind == SyntaxKind::EndOfFile {
            if scanner.pos != units.len() {
                return Err(tokenization_error(file, position));
            }
            return Ok(tokens);
        }

        if kind == SyntaxKind::CloseBraceToken && template_brace_depths.last() == Some(&0) {
            kind = scanner.re_scan_template_token(false);
            if kind == SyntaxKind::TemplateTail {
                let _ = template_brace_depths.pop();
            }
        } else if kind == SyntaxKind::TemplateHead {
            template_brace_depths.push(0);
        } else if kind == SyntaxKind::OpenBraceToken {
            if let Some(top) = template_brace_depths.last_mut() {
                *top += 1;
            }
        } else if kind == SyntaxKind::CloseBraceToken
            && let Some(top) = template_brace_depths.last_mut()
        {
            *top = top.saturating_sub(1);
        }

        let start = scanner.token_start;
        let end = scanner.pos;
        if start < position || start >= units.len() || end > units.len() {
            return Err(tokenization_error(file, position));
        }
        if end <= start {
            position = start + 1;
            scanner.reset_token_state(position);
            continue;
        }
        position = end;
        tokens.push(Utf16JavaScriptToken {
            kind,
            text: units[start..end].to_vec(),
            value: scanner.token_value.clone(),
            start,
            end,
        });
    }
}

/// Scan UTF-8 JavaScript/TypeScript source text with UTF-16 `start`/`end` positions.
pub fn scan_javascript_tokens(source: &str, file: &str) -> Result<Vec<JavaScriptToken>, String> {
    let units: Vec<u16> = source.encode_utf16().collect();
    let utf16_tokens = scan_javascript_tokens_utf16(&units, file)?;
    Ok(utf16_tokens
        .into_iter()
        .map(|tok| JavaScriptToken {
            kind: tok.kind,
            text: String::from_utf16_lossy(&tok.text),
            value: String::from_utf16_lossy(&tok.value),
            start: tok.start,
            end: tok.end,
        })
        .collect())
}

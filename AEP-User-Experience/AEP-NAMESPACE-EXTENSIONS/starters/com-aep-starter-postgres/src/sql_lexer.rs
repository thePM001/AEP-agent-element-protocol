//! Pure zero-dependency safe-Rust SQL lexer and statement validator for
//! `com-aep-starter-postgres`.
//!
//! Designed for offline compilation and compact `wasm32` guest binaries:
//! - Zero external crates and `#![forbid(unsafe_code)]`.
//! - Deterministically refuses SQL line comments (`--`), block comments
//!   including nested block comments (`/* ... /* ... */ ... */`), dollar-quoted
//!   strings (`$$...$$`, `$tag$...$tag$`), stacked statements (`;`), control
//!   bytes and backslash meta-commands.
//! - Enforces strict single-statement DML allowlisting (`INSERT`, `UPDATE`,
//!   `DELETE`) with contiguous sequential `$1..$N` bind placeholders and strict
//!   bounded `SELECT ... LIMIT <N>` enforcement for read-only queries.

#![forbid(unsafe_code)]

/// Default upper bound on `SELECT ... LIMIT <N>` rows for `query_readonly`.
pub const DEFAULT_MAX_SELECT_LIMIT: u64 = 500;

/// Maximum SQL bytes accepted by the lexer to keep guest execution strictly bounded.
pub const MAX_SQL_BYTES: usize = 4096;

/// Token categories emitted by the zero-dependency SQL lexer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlToken {
    /// Unquoted identifier or keyword normalized to ASCII uppercase.
    Word(String),
    /// Double-quoted identifier preserving exact identifier text.
    QuotedIdent(String),
    /// Single-quoted SQL string literal (decoded content).
    StringLiteral(String),
    /// Numeric literal (unsigned integer or decimal digits).
    Number(String),
    /// Positional PostgreSQL bind parameter (`$1..$N`).
    BindParam(u32),
    LParen,
    RParen,
    Comma,
    Dot,
    Star,
    Operator(String),
}

/// Deterministic refusal reasons from SQL lexing or statement validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlValidationError {
    EmptySql,
    SqlTooLong,
    ControlCharacterForbidden,
    LineCommentForbidden,
    BlockCommentForbidden,
    DollarQuoteForbidden,
    SemicolonForbidden,
    BackslashCommandForbidden,
    UnterminatedStringLiteral,
    UnterminatedQuotedIdentifier,
    InvalidBindPlaceholder,
    UnexpectedCharacter,
    UnbalancedParentheses,
    CteForbidden,
    ForbiddenKeyword,
    ForbiddenServerFunction,
    CallerTenantOverrideForbidden,
    ReadonlyMustStartWithSelect,
    ReadonlyIntoClauseForbidden,
    ReadonlyLockingClauseForbidden,
    ReadonlyMissingExplicitLimit,
    ReadonlyInvalidLimitValue,
    ReadonlyLimitExceedsCeiling,
    DmlMustStartWithAllowedVerb,
    DmlNestedMutationForbidden,
    DmlMissingBindPlaceholders,
    DmlNonSequentialBindPlaceholders,
    DmlParameterCountMismatch,
}

impl SqlValidationError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptySql => "sql payload must not be empty",
            Self::SqlTooLong => "sql payload exceeds maximum allowed length",
            Self::ControlCharacterForbidden => "sql control characters are forbidden",
            Self::LineCommentForbidden => "sql line comments are forbidden",
            Self::BlockCommentForbidden => "sql block comments are forbidden",
            Self::DollarQuoteForbidden => "sql dollar-quoted strings are forbidden",
            Self::SemicolonForbidden => "sql semicolons and stacked statements are forbidden",
            Self::BackslashCommandForbidden => "sql backslash commands are forbidden",
            Self::UnterminatedStringLiteral => "unterminated sql string literal",
            Self::UnterminatedQuotedIdentifier => "unterminated sql quoted identifier",
            Self::InvalidBindPlaceholder => "invalid sql bind placeholder",
            Self::UnexpectedCharacter => "unexpected character in sql statement",
            Self::UnbalancedParentheses => "unbalanced parentheses in sql statement",
            Self::CteForbidden => "sql WITH common table expressions are forbidden",
            Self::ForbiddenKeyword => "forbidden DDL or administrative sql keyword",
            Self::ForbiddenServerFunction => "forbidden server-side sql function call",
            Self::CallerTenantOverrideForbidden => {
                "caller-supplied tenant override or app.current_tenant tampering is forbidden"
            }
            Self::ReadonlyMustStartWithSelect => {
                "query_readonly permits single SELECT statements only"
            }
            Self::ReadonlyIntoClauseForbidden => "query_readonly forbids SELECT INTO clauses",
            Self::ReadonlyLockingClauseForbidden => {
                "query_readonly forbids row-locking FOR clauses"
            }
            Self::ReadonlyMissingExplicitLimit => {
                "query_readonly requires an explicit top-level LIMIT"
            }
            Self::ReadonlyInvalidLimitValue => {
                "query_readonly requires a positive integer literal LIMIT"
            }
            Self::ReadonlyLimitExceedsCeiling => "query_readonly LIMIT exceeds configured ceiling",
            Self::DmlMustStartWithAllowedVerb => {
                "execute_parameterized permits single INSERT, UPDATE or DELETE statements only"
            }
            Self::DmlNestedMutationForbidden => {
                "nested DML statements inside execute_parameterized are forbidden"
            }
            Self::DmlMissingBindPlaceholders => {
                "execute_parameterized requires sequential $1..$N bind placeholders"
            }
            Self::DmlNonSequentialBindPlaceholders => {
                "execute_parameterized bind placeholders must be contiguous $1..$N"
            }
            Self::DmlParameterCountMismatch => {
                "execute_parameterized supplied parameter count does not match bind placeholders"
            }
        }
    }
}

/// Validated metadata for a `query_readonly` statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedReadQuery {
    pub limit: u64,
    pub bind_param_count: u32,
    pub token_count: usize,
}

/// Validated metadata for an `execute_parameterized` DML statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedDmlQuery {
    pub verb: &'static str,
    pub bind_param_count: u32,
    pub token_count: usize,
}

/// Tokenize SQL in pure zero-dependency safe Rust, refusing comments, dollar quotes,
/// semicolons, control characters and backslash meta-commands.
pub fn lex_sql(input: &str) -> Result<Vec<SqlToken>, SqlValidationError> {
    if input.len() > MAX_SQL_BYTES {
        return Err(SqlValidationError::SqlTooLong);
    }
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];

        // Reject NUL and non-whitespace ASCII control bytes.
        if (b < 0x20 && !matches!(b, b' ' | b'\t' | b'\n' | b'\r')) || b == 0x7f {
            return Err(SqlValidationError::ControlCharacterForbidden);
        }

        // Skip ASCII whitespace.
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
            continue;
        }

        // Refuse SQL line comments (`--`).
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            return Err(SqlValidationError::LineCommentForbidden);
        }

        // Refuse SQL block comments (`/*` including nested `/* ... */`) and stray `*/`.
        if (b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*')
            || (b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/')
        {
            return Err(SqlValidationError::BlockCommentForbidden);
        }

        // Refuse stacked statement terminators (`;`).
        if b == b';' {
            return Err(SqlValidationError::SemicolonForbidden);
        }

        // Refuse backslash meta-commands outside string literals.
        if b == b'\\' {
            return Err(SqlValidationError::BackslashCommandForbidden);
        }

        // PostgreSQL escape string literals (`E'...'` or `e'...'`).
        if matches!(b, b'E' | b'e') && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            let (lit, next_i) = lex_escape_string_literal(input, i + 1)?;
            tokens.push(SqlToken::StringLiteral(lit));
            i = next_i;
            continue;
        }

        // Standard single-quoted string literals (`'...'` with `''` escaping).
        if b == b'\'' {
            let (lit, next_i) = lex_single_quoted_string(input, i)?;
            tokens.push(SqlToken::StringLiteral(lit));
            i = next_i;
            continue;
        }

        // Double-quoted identifiers (`"..."` with `""` escaping).
        if b == b'"' {
            let (ident, next_i) = lex_double_quoted_ident(input, i)?;
            tokens.push(SqlToken::QuotedIdent(ident));
            i = next_i;
            continue;
        }

        // Positional bind parameters (`$1..$N`) versus forbidden dollar-quoting (`$$`, `$tag$`).
        if b == b'$' {
            let (tok, next_i) = lex_dollar(bytes, i)?;
            tokens.push(tok);
            i = next_i;
            continue;
        }

        // Numbers.
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            tokens.push(SqlToken::Number(input[start..i].to_string()));
            continue;
        }

        // Unquoted identifiers / keywords.
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(SqlToken::Word(input[start..i].to_ascii_uppercase()));
            continue;
        }

        // Punctuation and operators.
        match b {
            b'(' => {
                tokens.push(SqlToken::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(SqlToken::RParen);
                i += 1;
            }
            b',' => {
                tokens.push(SqlToken::Comma);
                i += 1;
            }
            b'.' => {
                tokens.push(SqlToken::Dot);
                i += 1;
            }
            b'*' => {
                tokens.push(SqlToken::Star);
                i += 1;
            }
            b'=' | b'<' | b'>' | b'!' | b'+' | b'-' | b'/' | b'%' | b'|' | b':' => {
                let start = i;
                if i + 1 < bytes.len() {
                    let pair = &bytes[i..=i + 1];
                    if matches!(pair, b"<>" | b"!=" | b"<=" | b">=" | b"||" | b"::" | b"->") {
                        i += 2;
                        tokens.push(SqlToken::Operator(input[start..i].to_string()));
                        continue;
                    }
                }
                i += 1;
                tokens.push(SqlToken::Operator(input[start..i].to_string()));
            }
            _ => return Err(SqlValidationError::UnexpectedCharacter),
        }
    }

    if tokens.is_empty() {
        return Err(SqlValidationError::EmptySql);
    }

    verify_balanced_parens(&tokens)?;
    Ok(tokens)
}

fn lex_single_quoted_string(
    input: &str,
    start_quote: usize,
) -> Result<(String, usize), SqlValidationError> {
    let bytes = input.as_bytes();
    let mut i = start_quote + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let ch = match input[i..].chars().next() {
            Some(c) => c,
            None => break,
        };
        if ch == '\0' {
            return Err(SqlValidationError::ControlCharacterForbidden);
        }
        if ch == '\'' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                out.push('\'');
                i += 2;
                continue;
            }
            return Ok((out, i + 1));
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    Err(SqlValidationError::UnterminatedStringLiteral)
}

fn lex_escape_string_literal(
    input: &str,
    start_quote: usize,
) -> Result<(String, usize), SqlValidationError> {
    let bytes = input.as_bytes();
    let mut i = start_quote + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let ch = match input[i..].chars().next() {
            Some(c) => c,
            None => break,
        };
        if ch == '\0' {
            return Err(SqlValidationError::ControlCharacterForbidden);
        }
        if ch == '\\' {
            i += 1;
            let escaped = match input[i..].chars().next() {
                Some(c) => c,
                None => return Err(SqlValidationError::UnterminatedStringLiteral),
            };
            if escaped == '\0' {
                return Err(SqlValidationError::ControlCharacterForbidden);
            }
            out.push(escaped);
            i += escaped.len_utf8();
            continue;
        }
        if ch == '\'' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                out.push('\'');
                i += 2;
                continue;
            }
            return Ok((out, i + 1));
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    Err(SqlValidationError::UnterminatedStringLiteral)
}

fn lex_double_quoted_ident(
    input: &str,
    start_quote: usize,
) -> Result<(String, usize), SqlValidationError> {
    let bytes = input.as_bytes();
    let mut i = start_quote + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let ch = match input[i..].chars().next() {
            Some(c) => c,
            None => break,
        };
        if ch == '\0' {
            return Err(SqlValidationError::ControlCharacterForbidden);
        }
        if ch == '"' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                out.push('"');
                i += 2;
                continue;
            }
            return Ok((out, i + 1));
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    Err(SqlValidationError::UnterminatedQuotedIdentifier)
}

fn lex_dollar(bytes: &[u8], start: usize) -> Result<(SqlToken, usize), SqlValidationError> {
    let mut i = start + 1;
    if i >= bytes.len() {
        return Err(SqlValidationError::InvalidBindPlaceholder);
    }
    // Immediate `$$` is always a dollar-quoted string delimiter.
    if bytes[i] == b'$' {
        return Err(SqlValidationError::DollarQuoteForbidden);
    }
    // `$tag$` dollar-quoted delimiter starts with ASCII letter or underscore.
    if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
        return Err(SqlValidationError::DollarQuoteForbidden);
    }
    // Otherwise must be positional bind placeholder `$1..$N`.
    if !bytes[i].is_ascii_digit() {
        return Err(SqlValidationError::InvalidBindPlaceholder);
    }
    let digits_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    // Reject `$1$` or `$1abc` tricks.
    if i < bytes.len() && (bytes[i] == b'$' || bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
        return Err(SqlValidationError::DollarQuoteForbidden);
    }
    let digits = core::str::from_utf8(&bytes[digits_start..i])
        .map_err(|_| SqlValidationError::InvalidBindPlaceholder)?;
    let num: u32 = digits
        .parse()
        .map_err(|_| SqlValidationError::InvalidBindPlaceholder)?;
    if num == 0 {
        return Err(SqlValidationError::InvalidBindPlaceholder);
    }
    Ok((SqlToken::BindParam(num), i))
}

fn verify_balanced_parens(tokens: &[SqlToken]) -> Result<(), SqlValidationError> {
    let mut depth: i32 = 0;
    for tok in tokens {
        match tok {
            SqlToken::LParen => depth += 1,
            SqlToken::RParen => {
                depth -= 1;
                if depth < 0 {
                    return Err(SqlValidationError::UnbalancedParentheses);
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(SqlValidationError::UnbalancedParentheses);
    }
    Ok(())
}

fn is_forbidden_ddl_or_admin_keyword(word: &str) -> bool {
    matches!(
        word,
        "DROP"
            | "TRUNCATE"
            | "ALTER"
            | "CREATE"
            | "GRANT"
            | "REVOKE"
            | "COPY"
            | "CALL"
            | "DO"
            | "RESET"
            | "EXECUTE"
            | "PREPARE"
            | "DEALLOCATE"
            | "VACUUM"
            | "ANALYZE"
            | "CLUSTER"
            | "REINDEX"
            | "LOCK"
            | "LISTEN"
            | "NOTIFY"
            | "LOAD"
            | "SECURITY"
            | "DISCARD"
            | "SAVEPOINT"
            | "BEGIN"
            | "COMMIT"
            | "ROLLBACK"
            | "SHOW"
            | "EXPLAIN"
            | "IMPORT"
            | "REFRESH"
            | "REASSIGN"
            | "PROGRAM"
            | "EXTENSION"
            | "MERGE"
            | "TABLESPACE"
            | "SUPERUSER"
    )
}

fn is_dml_mutation_keyword(word: &str) -> bool {
    matches!(word, "INSERT" | "UPDATE" | "DELETE")
}

fn is_forbidden_server_function(name_upper: &str) -> bool {
    matches!(
        name_upper,
        "SET_CONFIG"
            | "CURRENT_SETTING"
            | "PG_READ_FILE"
            | "PG_READ_BINARY_FILE"
            | "PG_WRITE_FILE"
            | "PG_LS_DIR"
            | "PG_STAT_FILE"
            | "PG_EXECUTE_SERVER_PROGRAM"
            | "LO_IMPORT"
            | "LO_EXPORT"
            | "LO_FROM_BYTEA"
            | "LO_GET"
            | "DBLINK"
            | "DBLINK_EXEC"
            | "DBLINK_CONNECT"
            | "PG_TERMINATE_BACKEND"
            | "PG_CANCEL_BACKEND"
            | "PG_RELOAD_CONF"
            | "PG_ROTATE_LOGFILE"
            | "PG_SLEEP"
    )
}

/// Refuse payload-embedded tenant override attempts (`app.current_tenant`, `tenant_id=` override headers).
pub fn check_no_caller_tenant_override(payload: &str) -> Result<(), SqlValidationError> {
    let lower = payload.to_ascii_lowercase();
    if lower.contains("app.current_tenant")
        || lower.contains("set_config")
        || lower.contains("override_tenant")
        || lower.starts_with("tenant=")
        || lower.starts_with("tenant_id=")
        || lower.contains("\"tenant_id\"")
        || lower.contains("\"tenant\"")
    {
        return Err(SqlValidationError::CallerTenantOverrideForbidden);
    }
    Ok(())
}

fn check_forbidden_tokens(tokens: &[SqlToken]) -> Result<(), SqlValidationError> {
    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            SqlToken::Word(w) => {
                if w == "WITH" {
                    return Err(SqlValidationError::CteForbidden);
                }
                if is_forbidden_ddl_or_admin_keyword(w) {
                    return Err(SqlValidationError::ForbiddenKeyword);
                }
                if is_forbidden_server_function(w) {
                    return Err(SqlValidationError::ForbiddenServerFunction);
                }
                if w == "CURRENT_TENANT" {
                    return Err(SqlValidationError::CallerTenantOverrideForbidden);
                }
            }
            SqlToken::QuotedIdent(ident) => {
                let upper = ident.to_ascii_uppercase();
                let next_is_lparen = matches!(tokens.get(idx + 1), Some(SqlToken::LParen));
                if next_is_lparen && is_forbidden_server_function(&upper) {
                    return Err(SqlValidationError::ForbiddenServerFunction);
                }
                if upper.contains("CURRENT_TENANT") {
                    return Err(SqlValidationError::CallerTenantOverrideForbidden);
                }
            }
            SqlToken::StringLiteral(lit)
                if lit.to_ascii_lowercase().contains("app.current_tenant") =>
            {
                return Err(SqlValidationError::CallerTenantOverrideForbidden);
            }
            _ => {}
        }
    }
    Ok(())
}

fn verify_contiguous_bind_params(
    tokens: &[SqlToken],
    require_at_least_one: bool,
    expected_param_count: Option<u32>,
) -> Result<u32, SqlValidationError> {
    let mut max_param = 0u32;
    let mut seen: Vec<u32> = Vec::new();
    for tok in tokens {
        if let SqlToken::BindParam(n) = tok {
            if *n > max_param {
                max_param = *n;
            }
            if !seen.contains(n) {
                seen.push(*n);
            }
        }
    }

    if require_at_least_one && max_param == 0 {
        return Err(SqlValidationError::DmlMissingBindPlaceholders);
    }
    if max_param > 0 {
        for expected in 1..=max_param {
            if !seen.contains(&expected) {
                return Err(SqlValidationError::DmlNonSequentialBindPlaceholders);
            }
        }
    }
    if let Some(supplied) = expected_param_count {
        if supplied != max_param {
            return Err(SqlValidationError::DmlParameterCountMismatch);
        }
    }
    Ok(max_param)
}

/// Validate a read-only SQL query for `query_readonly`.
///
/// Requires:
/// - Single `SELECT` statement starting at token 0 (zero CTE `WITH`, zero DML/DDL).
/// - Zero `SELECT ... INTO` table creation and zero `FOR UPDATE`/`FOR SHARE` row locking.
/// - Explicit top-level `LIMIT <N>` positive integer literal where `1 <= N <= max_limit`.
pub fn validate_readonly_select(
    sql: &str,
    max_limit: u64,
    expected_param_count: Option<u32>,
) -> Result<ValidatedReadQuery, SqlValidationError> {
    check_no_caller_tenant_override(sql)?;
    let tokens = lex_sql(sql)?;
    check_forbidden_tokens(&tokens)?;

    match tokens.first() {
        Some(SqlToken::Word(w)) if w == "SELECT" => {}
        Some(SqlToken::Word(w)) if w == "WITH" => return Err(SqlValidationError::CteForbidden),
        _ => return Err(SqlValidationError::ReadonlyMustStartWithSelect),
    }

    // Refuse any DML mutation keyword, INTO or SET anywhere in a readonly query.
    for tok in &tokens {
        if let SqlToken::Word(w) = tok {
            if is_dml_mutation_keyword(w) || w == "SET" {
                return Err(SqlValidationError::ForbiddenKeyword);
            }
            if w == "INTO" {
                return Err(SqlValidationError::ReadonlyIntoClauseForbidden);
            }
        }
    }

    // Walk top-level tokens (depth 0) to detect row-locking `FOR` clauses and extract `LIMIT`.
    let mut depth = 0usize;
    let mut found_limit: Option<u64> = None;
    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            SqlToken::LParen => depth += 1,
            SqlToken::RParen => depth = depth.saturating_sub(1),
            SqlToken::Word(w) if depth == 0 && w == "FOR" => {
                if matches!(
                    tokens.get(idx + 1),
                    Some(SqlToken::Word(next))
                        if matches!(next.as_str(), "UPDATE" | "SHARE" | "NO" | "KEY")
                ) {
                    return Err(SqlValidationError::ReadonlyLockingClauseForbidden);
                }
            }
            SqlToken::Word(w) if depth == 0 && w == "LIMIT" => {
                if found_limit.is_some() {
                    return Err(SqlValidationError::ReadonlyInvalidLimitValue);
                }
                let Some(next_tok) = tokens.get(idx + 1) else {
                    return Err(SqlValidationError::ReadonlyInvalidLimitValue);
                };
                match next_tok {
                    SqlToken::Number(raw) => {
                        if raw.contains('.') {
                            return Err(SqlValidationError::ReadonlyInvalidLimitValue);
                        }
                        let limit_val: u64 = raw
                            .parse()
                            .map_err(|_| SqlValidationError::ReadonlyInvalidLimitValue)?;
                        if limit_val == 0 {
                            return Err(SqlValidationError::ReadonlyInvalidLimitValue);
                        }
                        if limit_val > max_limit {
                            return Err(SqlValidationError::ReadonlyLimitExceedsCeiling);
                        }
                        // Ensure LIMIT <N> is not followed by arithmetic/expression tokens
                        // such as `LIMIT 10 + 99999`. Only end-of-query or `OFFSET <uint>` may follow.
                        let tail = &tokens[idx + 2..];
                        let tail_valid = match tail {
                            [] => true,
                            [SqlToken::Word(off), SqlToken::Number(off_raw)]
                                if off == "OFFSET"
                                    && !off_raw.contains('.')
                                    && off_raw.parse::<u64>().is_ok() =>
                            {
                                true
                            }
                            [SqlToken::Word(off), SqlToken::BindParam(_)] if off == "OFFSET" => {
                                true
                            }
                            _ => false,
                        };
                        if !tail_valid {
                            return Err(SqlValidationError::ReadonlyInvalidLimitValue);
                        }
                        found_limit = Some(limit_val);
                    }
                    _ => return Err(SqlValidationError::ReadonlyInvalidLimitValue),
                }
            }
            _ => {}
        }
    }

    let limit = found_limit.ok_or(SqlValidationError::ReadonlyMissingExplicitLimit)?;
    let bind_param_count = verify_contiguous_bind_params(&tokens, false, expected_param_count)?;

    Ok(ValidatedReadQuery {
        limit,
        bind_param_count,
        token_count: tokens.len(),
    })
}

/// Validate a parameterized mutating DML statement for `execute_parameterized`.
///
/// Requires:
/// - Strictly a single `INSERT`, `UPDATE` or `DELETE` statement starting at token 0.
/// - Zero comments, zero dollar quotes, zero semicolons, zero CTE `WITH`, zero DDL/admin keywords.
/// - Zero nested DML mutation keywords after token 0.
/// - Contiguous sequential `$1..$N` bind placeholders (`N >= 1`), matching `expected_param_count`
///   when provided.
pub fn validate_parameterized_dml(
    sql: &str,
    expected_param_count: Option<u32>,
) -> Result<ValidatedDmlQuery, SqlValidationError> {
    check_no_caller_tenant_override(sql)?;
    let tokens = lex_sql(sql)?;
    check_forbidden_tokens(&tokens)?;

    let verb: &'static str = match tokens.first() {
        Some(SqlToken::Word(w)) if w == "INSERT" => "INSERT",
        Some(SqlToken::Word(w)) if w == "UPDATE" => "UPDATE",
        Some(SqlToken::Word(w)) if w == "DELETE" => "DELETE",
        Some(SqlToken::Word(w)) if w == "WITH" => return Err(SqlValidationError::CteForbidden),
        _ => return Err(SqlValidationError::DmlMustStartWithAllowedVerb),
    };

    // Refuse any nested INSERT/UPDATE/DELETE keyword after index 0 (prevents CTE or subquery
    // mutation smuggling; `ON CONFLICT DO UPDATE` is already refused by `DO`).
    // Also forbid `SET` outside an `UPDATE` statement.
    for tok in tokens.iter().skip(1) {
        if let SqlToken::Word(w) = tok {
            if is_dml_mutation_keyword(w) {
                return Err(SqlValidationError::DmlNestedMutationForbidden);
            }
            if w == "SET" && verb != "UPDATE" {
                return Err(SqlValidationError::ForbiddenKeyword);
            }
        }
    }

    let bind_param_count = verify_contiguous_bind_params(&tokens, true, expected_param_count)?;

    Ok(ValidatedDmlQuery {
        verb,
        bind_param_count,
        token_count: tokens.len(),
    })
}

//! Deterministic Controlled-English (`HANDFEST v1`) parser and canonical WYSIWYS renderer.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::ast::{
    is_valid_field_path, is_valid_ident, parse_rfc3339_utc, ActionPat, ActorDecl, AstError,
    Decimal, HandfestAst, HandfestAstBuilder, KeyId, MandateId, Predicate, PredicateOp, Quota,
    ResourceSel, Scalar, WindowLength,
};
use crate::profile::{ProfileDigest, ProfileRef};
use crate::MANDATE_VERSION;

mod render;

pub use render::{render_canonical, try_render_canonical};
pub(crate) use render::{write_actor, write_quoted};

/// Error returned when parsing or canonical-validating a `HANDFEST v1` mandate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Syntax { line: usize, message: String },
    Ast { line: usize, error: AstError },
    NonCanonical { expected: String },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { line, message } => write!(f, "line {line}: {message}"),
            Self::Ast { line, error } => write!(f, "line {line}: {error}"),
            Self::NonCanonical { .. } => {
                f.write_str("mandate text is not in canonical HANDFEST v1 form")
            }
        }
    }
}

impl core::error::Error for ParseError {}

/// Parses a `HANDFEST v1` Controlled-English mandate into a typed `HandfestAst`.
pub fn parse_mandate(input: &str) -> Result<HandfestAst, ParseError> {
    let lines = split_lines_with_header(input, MANDATE_VERSION, "mandate")?;
    let mut idx = 0usize;

    expect_exact_line(&lines, &mut idx, MANDATE_VERSION)?;

    let profile = parse_optional_profile(&lines, &mut idx)?;
    let parent = parse_optional_parent(&lines, &mut idx)?;
    let from = parse_actor_line(&lines, &mut idx, "FROM")?;
    let to = parse_actor_line(&lines, &mut idx, "TO")?;
    let max_hops = parse_delegation_line(&lines, &mut idx)?;
    let allow = parse_allow_line(&lines, &mut idx)?;
    let on = parse_on_line(&lines, &mut idx)?;
    let where_clauses = parse_optional_where(&lines, &mut idx)?;
    let limits = parse_optional_limits(&lines, &mut idx)?;

    if idx < lines.len() {
        return Err(ParseError::Syntax {
            line: idx + 1,
            message: format!("unexpected trailing content: '{}'", lines[idx]),
        });
    }

    HandfestAstBuilder {
        profile,
        parent,
        from,
        to,
        max_hops,
        allow,
        on,
        where_clauses,
        limits,
    }
    .build()
    .map_err(|error| ParseError::Ast {
        line: lines.len().max(1),
        error,
    })
}

/// Parses a `HANDFEST v1` mandate and rejects any input that is not byte-for-byte canonical.
pub fn parse_canonical(input: &str) -> Result<HandfestAst, ParseError> {
    let ast = parse_mandate(input)?;
    let expected = render_canonical(&ast);
    if expected != input {
        return Err(ParseError::NonCanonical { expected });
    }
    Ok(ast)
}

pub(crate) fn split_lines_with_header<'a>(
    input: &'a str,
    expected_header: &str,
    kind: &str,
) -> Result<Vec<&'a str>, ParseError> {
    if input.is_empty() {
        return Err(ParseError::Syntax {
            line: 1,
            message: format!("expected '{expected_header}', found end of input"),
        });
    }
    let Some(trimmed) = input.strip_suffix('\n') else {
        let line = input.bytes().filter(|&b| b == b'\n').count() + 1;
        return Err(ParseError::Syntax {
            line,
            message: format!("{kind} must end with a trailing newline ('\\n')"),
        });
    };
    let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
    Ok(trimmed
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect())
}

fn required_cursor<'a>(
    lines: &[&'a str],
    idx: usize,
    missing_message: impl FnOnce() -> String,
) -> Result<Cursor<'a>, ParseError> {
    let line_no = idx + 1;
    let Some(&line) = lines.get(idx) else {
        return Err(ParseError::Syntax {
            line: line_no,
            message: missing_message(),
        });
    };
    Ok(Cursor::new(line, line_no))
}

pub(crate) fn expect_exact_line(
    lines: &[&str],
    idx: &mut usize,
    expected: &str,
) -> Result<(), ParseError> {
    let cur = required_cursor(lines, *idx, || {
        format!("expected '{expected}', found end of input")
    })?;
    let line = cur.input;
    if line.trim_end_matches(' ') != expected {
        return Err(cur.syntax(format!("expected '{expected}', found '{line}'")));
    }
    *idx += 1;
    Ok(())
}

fn parse_optional_profile(
    lines: &[&str],
    idx: &mut usize,
) -> Result<Option<ProfileRef>, ParseError> {
    let Some(&line) = lines.get(*idx) else {
        return Ok(None);
    };
    if line != "PROFILE" && !line.starts_with("PROFILE ") {
        return Ok(None);
    }
    let mut cur = Cursor::new(line, *idx + 1);
    cur.advance("PROFILE".len());
    cur.expect_spaces()?;
    let id = cur.take_while(|b| b != b' ');
    cur.expect_spaces()?;
    let digest = ProfileDigest::parse(cur.take_while(|b| b != b' '))
        .map_err(|error| cur.syntax(error.to_string()))?;
    cur.expect_eol()?;
    let profile = ProfileRef::new(id, digest).map_err(|error| cur.ast(error))?;
    *idx += 1;
    Ok(Some(profile))
}

fn parse_optional_parent(lines: &[&str], idx: &mut usize) -> Result<Option<MandateId>, ParseError> {
    let Some(&line) = lines.get(*idx) else {
        return Ok(None);
    };
    let Some(rest) = line.strip_prefix("PARENT ") else {
        return Ok(None);
    };
    let line_no = *idx + 1;
    let digest = MandateId::parse(rest.trim()).map_err(|error| ParseError::Ast {
        line: line_no,
        error,
    })?;
    *idx += 1;
    Ok(Some(digest))
}

pub(crate) fn parse_actor_line(
    lines: &[&str],
    idx: &mut usize,
    keyword: &str,
) -> Result<ActorDecl, ParseError> {
    let mut cur = required_cursor(lines, *idx, || {
        format!("expected '{keyword}' clause, found end of input")
    })?;
    cur.expect_str(keyword)?;
    cur.expect_spaces()?;
    let actor = parse_actor_decl(&mut cur)?;
    cur.expect_eol()?;
    *idx += 1;
    Ok(actor)
}

fn parse_actor_decl(cur: &mut Cursor<'_>) -> Result<ActorDecl, ParseError> {
    let kind_tok = cur.take_ident()?;
    let Some(kind) = crate::envelope::parse_actor_kind(kind_tok) else {
        return Err(cur.syntax(format!("unknown actor kind '{kind_tok}'")));
    };
    cur.expect_spaces()?;
    let name = cur.take_quoted()?;
    cur.expect_spaces()?;
    cur.expect_char('(')?;
    cur.skip_spaces();
    cur.expect_str("key:")?;
    cur.expect_spaces()?;
    let key_str = cur.take_while(|b| !b.is_ascii_whitespace() && b != b',' && b != b')');
    let key = KeyId::parse(key_str).map_err(|error| cur.ast(error))?;

    let mut attrs = BTreeMap::new();
    loop {
        cur.skip_spaces();
        if cur.peek() == Some(b')') {
            cur.advance(1);
            break;
        }
        cur.expect_char(',')?;
        cur.skip_spaces();
        let attr_key = cur.take_ident()?;
        if attr_key == "key" {
            return Err(cur.syntax("duplicate reserved attribute 'key'".into()));
        }
        cur.expect_char(':')?;
        cur.expect_spaces()?;
        let val = parse_scalar(cur)?;
        if attrs.insert(attr_key.to_string(), val).is_some() {
            return Err(cur.syntax(format!("duplicate actor attribute '{attr_key}'")));
        }
    }

    ActorDecl::new(kind, name, key, attrs).map_err(|error| cur.ast(error))
}

fn parse_delegation_line(lines: &[&str], idx: &mut usize) -> Result<u32, ParseError> {
    let mut cur = required_cursor(lines, *idx, || {
        "expected 'DELEGATION max ...' clause".into()
    })?;
    cur.expect_str("DELEGATION")?;
    cur.expect_spaces()?;
    cur.expect_str("max")?;
    cur.expect_spaces()?;
    let hops = cur.take_u32()?;
    cur.expect_spaces()?;
    let unit = cur.take_ident()?;
    if unit != "hop" && unit != "hops" {
        return Err(cur.syntax(format!("expected 'hop' or 'hops', found '{unit}'")));
    }
    cur.expect_eol()?;
    *idx += 1;
    Ok(hops)
}

fn parse_allow_line(lines: &[&str], idx: &mut usize) -> Result<Vec<ActionPat>, ParseError> {
    let mut cur = required_cursor(lines, *idx, || "expected 'ALLOW' clause".into())?;
    cur.expect_str("ALLOW")?;
    cur.expect_spaces()?;

    let mut actions = Vec::new();
    loop {
        let raw = cur.take_while(|b| !b.is_ascii_whitespace() && b != b',');
        let pat = ActionPat::parse(raw).map_err(|error| cur.ast(error))?;
        actions.push(pat);
        cur.skip_spaces();
        if cur.peek() == Some(b',') {
            cur.advance(1);
            cur.skip_spaces();
            continue;
        }
        break;
    }
    cur.expect_eol()?;
    *idx += 1;
    Ok(actions)
}

fn parse_on_line(lines: &[&str], idx: &mut usize) -> Result<Vec<ResourceSel>, ParseError> {
    let mut cur = required_cursor(lines, *idx, || "expected 'ON' clause".into())?;
    cur.expect_str("ON")?;
    cur.expect_spaces()?;

    let mut resources = Vec::new();
    loop {
        let kind = cur.take_ident()?;
        cur.expect_spaces()?;
        let pattern = cur.take_quoted()?;
        let sel = ResourceSel::new(kind, pattern).map_err(|error| cur.ast(error))?;
        resources.push(sel);
        cur.skip_spaces();
        if cur.peek() == Some(b',') {
            cur.advance(1);
            cur.skip_spaces();
            continue;
        }
        break;
    }
    cur.expect_eol()?;
    *idx += 1;
    Ok(resources)
}

fn parse_optional_where(lines: &[&str], idx: &mut usize) -> Result<Vec<Predicate>, ParseError> {
    let Some(&first) = lines.get(*idx) else {
        return Ok(Vec::new());
    };
    if !first.starts_with("WHERE ") {
        return Ok(Vec::new());
    }
    let mut preds = Vec::new();
    preds.push(parse_predicate_line(first, *idx + 1, "WHERE")?);
    *idx += 1;

    while let Some(&line) = lines.get(*idx) {
        if !line.trim_start_matches(' ').starts_with("AND ") {
            break;
        }
        preds.push(parse_predicate_line(line, *idx + 1, "AND")?);
        *idx += 1;
    }
    Ok(preds)
}

fn parse_predicate_line(
    line: &str,
    line_no: usize,
    keyword: &str,
) -> Result<Predicate, ParseError> {
    let mut cur = Cursor::new(line, line_no);
    if keyword == "AND" {
        cur.skip_spaces();
    }
    cur.expect_str(keyword)?;
    cur.expect_spaces()?;

    let field_path = cur.take_field_path()?;
    cur.expect_spaces()?;

    let op = if cur.consume_str("==") {
        cur.expect_spaces()?;
        PredicateOp::Eq(parse_scalar(&mut cur)?)
    } else if cur.consume_str(">=") {
        cur.expect_spaces()?;
        PredicateOp::Gte(parse_scalar(&mut cur)?)
    } else if cur.consume_str("<=") {
        cur.expect_spaces()?;
        PredicateOp::Lte(parse_scalar(&mut cur)?)
    } else if cur.consume_str(">") {
        cur.expect_spaces()?;
        PredicateOp::Gt(parse_scalar(&mut cur)?)
    } else if cur.consume_str("<") {
        cur.expect_spaces()?;
        PredicateOp::Lt(parse_scalar(&mut cur)?)
    } else if cur.consume_keyword("IN") {
        cur.expect_spaces()?;
        PredicateOp::In(parse_scalar_set(&mut cur)?)
    } else if cur.consume_keyword("PREFIX") {
        cur.expect_spaces()?;
        PredicateOp::Prefix(cur.take_quoted()?)
    } else {
        return Err(cur.syntax(format!("expected predicate operator after '{field_path}'")));
    };

    cur.expect_eol()?;
    Predicate::new(field_path, op).map_err(|error| cur.ast(error))
}

fn parse_scalar_set(cur: &mut Cursor<'_>) -> Result<BTreeSet<Scalar>, ParseError> {
    cur.expect_char('{')?;
    cur.skip_spaces();
    if cur.peek() == Some(b'}') {
        return Err(cur.syntax("IN set cannot be empty".into()));
    }
    let mut set = BTreeSet::new();
    loop {
        let scalar = parse_scalar(cur)?;
        set.insert(scalar);
        cur.skip_spaces();
        if cur.peek() == Some(b',') {
            cur.advance(1);
            cur.skip_spaces();
            continue;
        }
        cur.expect_char('}')?;
        break;
    }
    Ok(set)
}

fn parse_optional_limits(lines: &[&str], idx: &mut usize) -> Result<Vec<Quota>, ParseError> {
    let Some(&first) = lines.get(*idx) else {
        return Ok(Vec::new());
    };
    if !first.starts_with("LIMIT ") {
        return Ok(Vec::new());
    }
    let mut quotas = Vec::new();
    quotas.push(parse_quota_line(first, *idx + 1, "LIMIT")?);
    *idx += 1;

    while let Some(&line) = lines.get(*idx) {
        if !line.trim_start_matches(' ').starts_with("AND ") {
            break;
        }
        quotas.push(parse_quota_line(line, *idx + 1, "AND")?);
        *idx += 1;
    }
    Ok(quotas)
}

fn parse_quota_line(line: &str, line_no: usize, keyword: &str) -> Result<Quota, ParseError> {
    let mut cur = Cursor::new(line, line_no);
    if keyword == "AND" {
        cur.skip_spaces();
    }
    cur.expect_str(keyword)?;
    cur.expect_spaces()?;

    let num_tok = cur.take_while(|b| b.is_ascii_digit() || b == b'.' || b == b'-');
    if num_tok.is_empty() {
        return Err(cur.syntax("expected numeric quota bound".into()));
    }
    cur.expect_spaces()?;

    let quota = if num_tok.contains('.') {
        let max = Decimal::parse(num_tok).map_err(|error| cur.ast(error))?;
        if max.is_negative() {
            return Err(cur.syntax("sum quota bound must be non-negative".into()));
        }
        let unit = cur.take_ident()?.to_string();
        cur.expect_spaces()?;
        cur.expect_str("sum(")?;
        let field = cur.take_field_path()?.to_string();
        cur.expect_char(')')?;
        match parse_optional_window(&mut cur)? {
            None => Quota::sum(max, unit, field),
            Some(window) => Quota::window_sum(window, max, unit, field),
        }
        .map_err(|error| cur.ast(error))?
    } else {
        if num_tok.starts_with('-') {
            return Err(cur.syntax("call quota bound must be non-negative".into()));
        }
        let count = num_tok
            .parse::<u64>()
            .map_err(|_| cur.syntax(format!("invalid call quota '{num_tok}'")))?;
        let unit = cur.take_ident()?;
        if unit != "call" && unit != "calls" {
            return Err(cur.syntax(format!("expected 'call' or 'calls', found '{unit}'")));
        }
        match parse_optional_window(&mut cur)? {
            None => Quota::Calls(count),
            Some(window) => Quota::window_calls(window, count).map_err(|error| cur.ast(error))?,
        }
    };

    cur.expect_eol()?;
    Ok(quota)
}

/// Reads ` in any <count> <unit>`. Any other text is left for the end-of-line check to refuse.
fn parse_optional_window(cur: &mut Cursor<'_>) -> Result<Option<WindowLength>, ParseError> {
    if cur.peek() != Some(b' ') {
        return Ok(None);
    }
    cur.skip_spaces();
    if !cur.consume_keyword("in") {
        return Ok(None);
    }
    cur.expect_spaces()?;
    cur.expect_str("any")?;
    cur.expect_spaces()?;
    let count = cur.take_while(|b| b.is_ascii_digit() || b == b'.' || b == b'-');
    cur.expect_spaces()?;
    let unit = cur.take_ident()?;
    WindowLength::parse(count, unit)
        .map(Some)
        .map_err(|error| cur.ast(error))
}

fn parse_scalar(cur: &mut Cursor<'_>) -> Result<Scalar, ParseError> {
    let Some(first) = cur.peek() else {
        return Err(cur.syntax("expected scalar literal".into()));
    };
    if first == b'"' {
        return Ok(Scalar::Str(cur.take_quoted()?));
    }
    if cur.consume_keyword("true") {
        return Ok(Scalar::Bool(true));
    }
    if cur.consume_keyword("false") {
        return Ok(Scalar::Bool(false));
    }
    let tok = cur.take_while(|b| !b.is_ascii_whitespace() && !matches!(b, b',' | b')' | b'}'));
    if tok.is_empty() {
        return Err(cur.syntax("expected scalar literal".into()));
    }
    if looks_like_timestamp(tok) {
        let ts = parse_rfc3339_utc(tok).map_err(|error| cur.ast(error))?;
        return Ok(Scalar::Timestamp(ts));
    }
    if tok.contains('.') {
        let dec = Decimal::parse(tok).map_err(|error| cur.ast(error))?;
        return Ok(Scalar::Decimal(dec));
    }
    if tok.starts_with('+') {
        return Err(cur.syntax(format!("leading '+' is not allowed in integer '{tok}'")));
    }
    let n = tok
        .parse::<i64>()
        .map_err(|_| cur.syntax(format!("invalid scalar literal '{tok}'")))?;
    Ok(Scalar::Int(n))
}

fn looks_like_timestamp(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() >= 5 && b[0..4].iter().all(u8::is_ascii_digit) && b[4] == b'-'
}

pub(crate) struct Cursor<'a> {
    input: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) const fn new(input: &'a str, line: usize) -> Self {
        Self {
            input,
            pos: 0,
            line,
        }
    }

    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn peek(&self) -> Option<u8> {
        self.input.as_bytes().get(self.pos).copied()
    }

    fn advance(&mut self, n: usize) {
        self.pos += n;
    }

    pub(crate) fn syntax(&self, message: String) -> ParseError {
        ParseError::Syntax {
            line: self.line,
            message,
        }
    }

    pub(crate) const fn ast(&self, error: AstError) -> ParseError {
        ParseError::Ast {
            line: self.line,
            error,
        }
    }

    fn skip_spaces(&mut self) {
        while self.peek() == Some(b' ') {
            self.pos += 1;
        }
    }

    pub(crate) fn expect_spaces(&mut self) -> Result<(), ParseError> {
        let start = self.pos;
        self.skip_spaces();
        if self.pos == start {
            return Err(self.syntax("expected space".into()));
        }
        Ok(())
    }

    fn expect_char(&mut self, expected: char) -> Result<(), ParseError> {
        if self.rest().starts_with(expected) {
            self.pos += expected.len_utf8();
            Ok(())
        } else {
            Err(self.syntax(format!("expected '{expected}'")))
        }
    }

    pub(crate) fn expect_str(&mut self, expected: &str) -> Result<(), ParseError> {
        if self.rest().starts_with(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(self.syntax(format!("expected '{expected}'")))
        }
    }

    fn consume_str(&mut self, s: &str) -> bool {
        if self.rest().starts_with(s) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    fn consume_keyword(&mut self, kw: &str) -> bool {
        if !self.rest().starts_with(kw) {
            return false;
        }
        let next = self.input.as_bytes().get(self.pos + kw.len()).copied();
        if next.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return false;
        }
        self.pos += kw.len();
        true
    }

    pub(crate) fn take_while(&mut self, pred: impl Fn(u8) -> bool) -> &'a str {
        let start = self.pos;
        let bytes = self.input.as_bytes();
        while self.pos < bytes.len() && pred(bytes[self.pos]) {
            self.pos += 1;
        }
        &self.input[start..self.pos]
    }

    pub(crate) fn take_ident(&mut self) -> Result<&'a str, ParseError> {
        let tok = self.take_while(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if !is_valid_ident(tok) {
            return Err(self.ast(AstError::InvalidIdent(tok.to_string())));
        }
        Ok(tok)
    }

    fn take_field_path(&mut self) -> Result<&'a str, ParseError> {
        let tok =
            self.take_while(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
        if !is_valid_field_path(tok) {
            return Err(self.ast(AstError::InvalidFieldPath(tok.to_string())));
        }
        Ok(tok)
    }

    fn take_u32(&mut self) -> Result<u32, ParseError> {
        let tok = self.take_while(|b| b.is_ascii_digit());
        if tok.is_empty() {
            return Err(self.syntax("expected unsigned integer".into()));
        }
        tok.parse::<u32>()
            .map_err(|_| self.syntax(format!("invalid unsigned integer '{tok}'")))
    }

    pub(crate) fn take_quoted(&mut self) -> Result<String, ParseError> {
        self.expect_char('"')?;
        let mut out = String::new();
        let mut chars = self.rest().char_indices();
        while let Some((offset, ch)) = chars.next() {
            match ch {
                '"' => {
                    self.pos += offset + 1;
                    return Ok(out);
                }
                '\\' => {
                    let Some((_, esc)) = chars.next() else {
                        return Err(self.syntax("unterminated escape sequence in string".into()));
                    };
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        other => {
                            return Err(self
                                .syntax(format!("invalid escape sequence '\\{other}' in string")));
                        }
                    }
                }
                c if c.is_control() => {
                    return Err(self.syntax("unescaped control character in string".into()));
                }
                c => out.push(c),
            }
        }
        Err(self.syntax("unterminated quoted string".into()))
    }

    pub(crate) fn expect_eol(&mut self) -> Result<(), ParseError> {
        self.skip_spaces();
        if self.pos < self.input.len() {
            return Err(self.syntax(format!("unexpected trailing text '{}'", self.rest())));
        }
        Ok(())
    }
}

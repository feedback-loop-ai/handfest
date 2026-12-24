//! Canonical WYSIWYS renderer shared by `HANDFEST v1` mandates and revocation statements.

use alloc::string::String;
use core::fmt::{self, Write};

use crate::ast::{
    format_rfc3339_utc, ActorDecl, AstError, HandfestAst, Predicate, PredicateOp, Quota,
    ResourceSel, Scalar,
};
use crate::MANDATE_VERSION;

/// Validates `ast` and renders it into its unique canonical `HANDFEST v1` Controlled-English string.
pub fn try_render_canonical(ast: &HandfestAst) -> Result<String, AstError> {
    ast.validate()?;
    Ok(render_canonical(ast))
}

/// Renders a validated `HandfestAst` into its unique canonical `HANDFEST v1` Controlled-English string.
#[must_use]
pub fn render_canonical(ast: &HandfestAst) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{MANDATE_VERSION}");
    if let Some(profile) = ast.profile() {
        let _ = writeln!(out, "PROFILE {profile}");
    }
    if let Some(parent) = ast.parent() {
        let _ = writeln!(out, "PARENT {parent}");
    }
    out.push_str("FROM ");
    write_actor(&mut out, ast.from());
    out.push('\n');

    out.push_str("TO ");
    write_actor(&mut out, ast.to());
    out.push('\n');

    let hop_word = if ast.max_hops() == 1 { "hop" } else { "hops" };
    let _ = writeln!(out, "DELEGATION max {} {hop_word}", ast.max_hops());

    out.push_str("ALLOW ");
    for (i, pat) in ast.allow().iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{pat}");
    }
    out.push('\n');

    out.push_str("ON ");
    for (i, sel) in ast.on().iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{sel}");
    }
    out.push('\n');

    for (i, pred) in ast.where_clauses().iter().enumerate() {
        out.push_str(if i == 0 { "WHERE " } else { "  AND " });
        write_predicate(&mut out, pred);
        out.push('\n');
    }

    for (i, quota) in ast.limits().iter().enumerate() {
        out.push_str(if i == 0 { "LIMIT " } else { "  AND " });
        write_quota(&mut out, quota);
        out.push('\n');
    }

    out
}

/// Displays the selector exactly as the `ON` clause of the canonical text spells it.
impl fmt::Display for ResourceSel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut pattern = String::new();
        write_quoted(&mut pattern, self.pattern());
        write!(f, "{} {pattern}", self.kind())
    }
}

/// Writes an escaped double-quoted string literal.
pub(crate) fn write_quoted(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
}

pub(crate) fn write_actor(out: &mut String, actor: &ActorDecl) {
    out.push_str(crate::envelope::format_actor_kind(actor.kind()));
    out.push(' ');
    write_quoted(out, actor.name());
    let _ = write!(out, " (key: {}", actor.key());
    for (k, v) in actor.attrs() {
        out.push_str(", ");
        out.push_str(k);
        out.push_str(": ");
        write_scalar(out, v);
    }
    out.push(')');
}

fn write_scalar(out: &mut String, scalar: &Scalar) {
    match scalar {
        Scalar::Str(s) => write_quoted(out, s),
        Scalar::Timestamp(ts) => out.push_str(&format_rfc3339_utc(*ts)),
        Scalar::Decimal(d) => {
            let _ = write!(out, "{d}");
        }
        Scalar::Int(n) => {
            let _ = write!(out, "{n}");
        }
        Scalar::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
    }
}

fn write_predicate(out: &mut String, pred: &Predicate) {
    out.push_str(pred.field_path());
    match pred.op() {
        PredicateOp::Eq(v) => {
            out.push_str(" == ");
            write_scalar(out, v);
        }
        PredicateOp::Gte(v) => {
            out.push_str(" >= ");
            write_scalar(out, v);
        }
        PredicateOp::Gt(v) => {
            out.push_str(" > ");
            write_scalar(out, v);
        }
        PredicateOp::Lte(v) => {
            out.push_str(" <= ");
            write_scalar(out, v);
        }
        PredicateOp::Lt(v) => {
            out.push_str(" < ");
            write_scalar(out, v);
        }
        PredicateOp::In(set) => {
            out.push_str(" IN {");
            for (i, item) in set.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_scalar(out, item);
            }
            out.push('}');
        }
        PredicateOp::Prefix(pfx) => {
            out.push_str(" PREFIX ");
            write_quoted(out, pfx);
        }
    }
}

fn write_quota(out: &mut String, quota: &Quota) {
    match quota {
        Quota::Calls(n) => {
            let word = if *n == 1 { "call" } else { "calls" };
            let _ = write!(out, "{n} {word}");
        }
        Quota::Sum { max, unit, field } => {
            let _ = write!(out, "{max} {unit} sum({field})");
        }
        Quota::WindowCalls { window, max } => {
            let word = if max.get() == 1 { "call" } else { "calls" };
            let _ = write!(out, "{max} {word} in any {window}");
        }
        Quota::WindowSum {
            window,
            unit,
            field,
            max,
        } => {
            let _ = write!(out, "{max} {unit} sum({field}) in any {window}");
        }
    }
}

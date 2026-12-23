//! The signed `ALLOW` and `ON` terms of a grant.

use alloc::format;

use crate::gate::{ActionRequest, VerifiedMandate};
use crate::gate_format::format_resource;
use crate::profile::{ProfileRefusalCode, ResolvedProfiledChain};
use crate::receipt::EvaluatedRefusalCode;

use super::{EvalSink, ProfiledDenial, ProfiledSink, Term};

/// Checks that the grant at `hop` allows the action and covers the resource. Reads no fact.
pub(super) fn check_scope<S: EvalSink>(
    hop: usize,
    vm: &VerifiedMandate,
    request: &ActionRequest,
    collector: &S,
) -> Result<(), S::Failure> {
    let term = |code| Term {
        hop,
        field: None,
        code,
    };
    if !vm
        .ast
        .allow()
        .iter()
        .any(|pat| pat.matches(&request.action))
    {
        return Err(collector.fail_term(
            term(ProfileRefusalCode::ActionNotAllowed),
            EvaluatedRefusalCode::ActionOutsideMandate,
            || format!("hop {hop}: action '{}' not allowed", request.action),
        ));
    }
    if !vm
        .ast
        .on()
        .iter()
        .any(|sel| sel.kind() == request.resource_kind && sel.matches(&request.resource_id))
    {
        return Err(collector.fail_term(
            term(ProfileRefusalCode::ResourceNotMatched),
            EvaluatedRefusalCode::ResourceOutsideMandate,
            || {
                format!(
                    "hop {hop}: resource '{}' not matched",
                    format_resource(&request.resource_kind, &request.resource_id)
                )
            },
        ));
    }
    Ok(())
}

/// Runs [`check_scope`] over every grant, root first, so that no resource outside a narrowed
/// grant is ever opened or tested on another grant's condition.
pub(crate) fn check_profiled_scope(
    resolved: &ResolvedProfiledChain<'_>,
    request: &ActionRequest,
    sink: &ProfiledSink<'_>,
) -> Result<(), ProfiledDenial> {
    for (hop, vm) in resolved.chain().iter().enumerate() {
        check_scope(hop, vm, request, sink)?;
    }
    Ok(())
}

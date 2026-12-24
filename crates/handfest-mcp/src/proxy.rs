//! Transport-agnostic MCP stdio JSON-RPC 2.0 proxy enforcing `HANDFEST v1` mandate chains.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use handfest_anchors::{AnchorRegistry, AnchorVerifier};
use handfest_core::ast::KeyId;
use handfest_core::gate::{
    evaluate_predicate_if_known, ActionRequest, RevocationSnapshot, VerifiedMandate,
};
use handfest_core::trust::TrustBinding;
pub use handfest_ledger::ReceiptLedger;
use handfest_ledger::{DecisionReadsLedger, SqliteLedger, TrustPolicyLedger};
use handfest_pep::{Capture, CaptureFailure, ChainEnvelopes, GateDecision, GateEngine, PepError};

pub use crate::adapters::{
    verify_mandate_chain, verify_mandate_chain_with, verify_revocations, verify_revocations_with,
    Clock, FixedClock, ProxyError, SystemClock,
};
use crate::exact_json::ExactJson;
use crate::framing::{
    fail_upstream_protocol, reject_unknown_keys, validate_json_keys_recursive,
    validate_optional_meta, write_denied_response, write_jsonrpc_error, write_raw_line, JsonRpcId,
    JSONRPC_INTERNAL_ERROR,
};
use crate::mapping::{denial_resource_id, CompiledPolicyMap, ToolPolicyMap};
pub use crate::reloader::ChainReloader;
use crate::session::{DispatchCtx, PendingKind};

/// Default maximum JSON-RPC line length in bytes (1 MiB).
pub const DEFAULT_MAX_LINE_BYTES: usize = 1024 * 1024;

/// Default grace period for draining a pending upstream response after client EOF.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);

/// JSON-RPC 2.0 application error code returned when a `HANDFEST v1` policy denies a call.
pub const HANDFEST_DENIED_ERROR_CODE: i32 = -32001;

/// Fail-closed MCP stdio JSON-RPC 2.0 proxy enforcing a verified `HANDFEST v1` mandate chain.
///
/// The proxy adds no verifier of its own for stored revocations. A verifier given to
/// [`Self::from_chain_files_with_verifier`] verifies the chain files; the caller must also bind it
/// to the ledger passed here (`SqliteLedger::with_revocation_authenticator`). An unbound
/// [`SqliteLedger`] that holds a stored revocation refuses calls and `tools/list`.
pub struct McpProxy<C: Clock, L: ReceiptLedger = SqliteLedger> {
    pub(crate) engine: GateEngine<C, L>,
    pub(crate) policy_map: CompiledPolicyMap,
    pub(crate) max_line_bytes: usize,
    pub(crate) shutdown_timeout: Duration,
    pub(crate) chain_reloader: Option<ChainReloader>,
    pub(crate) chain_reload_error: Option<String>,
}

impl<C: Clock, L: ReceiptLedger> fmt::Debug for McpProxy<C, L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpProxy")
            .field("chain_len", &self.engine.verified_chain().len())
            .field("actor_key", self.engine.actor_key())
            .field("mapped_tools", &self.policy_map.policy_map().tools.len())
            .field("max_line_bytes", &self.max_line_bytes)
            .field("shutdown_timeout", &self.shutdown_timeout)
            .finish_non_exhaustive()
    }
}

impl<C: Clock, L: ReceiptLedger> McpProxy<C, L> {
    /// Constructs a validated [`McpProxy`] over a verified mandate chain and [`ReceiptLedger`].
    ///
    /// Until [`Self::with_trust_policy`] installs a trust policy, the proxy establishes no owner
    /// binding and no evidence requirement.
    pub fn new(
        verified_chain: Vec<VerifiedMandate>,
        actor_key: KeyId,
        policy_map: ToolPolicyMap,
        ledger: L,
        clock: C,
    ) -> Result<Self, ProxyError> {
        let engine = GateEngine::new(verified_chain, actor_key, ledger, clock)?;
        let policy_map = policy_map.compile()?;
        Ok(Self {
            engine,
            policy_map,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            chain_reloader: None,
            chain_reload_error: None,
        })
    }

    /// Atomically loads, verifies, and constructs a hot-reloading [`McpProxy`] directly from
    /// on-disk `--chain` files using [`AnchorRegistry::default_registry`].
    ///
    /// Until [`Self::with_trust_policy`] installs a trust policy, the proxy establishes no owner
    /// binding and no evidence requirement.
    pub fn from_chain_files(
        chain_paths: Vec<PathBuf>,
        actor_key: KeyId,
        policy_map: ToolPolicyMap,
        ledger: L,
        clock: C,
    ) -> Result<Self, ProxyError> {
        Self::from_chain_files_with_verifier(
            chain_paths,
            AnchorRegistry::default_registry(),
            actor_key,
            policy_map,
            ledger,
            clock,
        )
    }

    /// Atomically loads, verifies, and constructs a hot-reloading [`McpProxy`] directly from
    /// on-disk `--chain` files using a custom [`AnchorVerifier`].
    ///
    /// Until [`Self::with_trust_policy`] installs a trust policy, the proxy establishes no owner
    /// binding and no evidence requirement.
    pub fn from_chain_files_with_verifier<V: AnchorVerifier + Send + 'static>(
        chain_paths: Vec<PathBuf>,
        verifier: V,
        actor_key: KeyId,
        policy_map: ToolPolicyMap,
        ledger: L,
        clock: C,
    ) -> Result<Self, ProxyError> {
        let (verified_chain, reloader) =
            ChainReloader::load_initial(chain_paths, verifier, &actor_key)?;
        let mut proxy = Self::new(verified_chain, actor_key, policy_map, ledger, clock)?;
        proxy.chain_reloader = Some(reloader);
        Ok(proxy)
    }

    /// Attaches static verified revocations enforced alongside revocations persisted in `ledger`.
    #[must_use]
    pub fn with_revocations(mut self, revocations: RevocationSnapshot) -> Self {
        self.engine = self.engine.with_revocations(revocations);
        self
    }

    /// Installs an operator trust policy, which then also rules on every `tools/call` and hides
    /// from `tools/list` each tool that it is certain to refuse. It survives a chain reload.
    #[must_use]
    pub fn with_trust_policy(mut self, binding: TrustBinding) -> Self
    where
        L: TrustPolicyLedger,
    {
        self.engine = self.engine.with_trust_policy(binding);
        self
    }

    /// Installs a capture, which then writes a record of every decision on a `tools/call` that
    /// reaches the evaluation. A permit without its record is answered with an error and is not
    /// forwarded. See [`GateEngine::with_capture`].
    #[must_use]
    pub fn with_capture(mut self, capture: Capture) -> Self
    where
        L: DecisionReadsLedger,
    {
        self.engine = self.engine.with_capture(capture);
        self
    }

    /// The signed mandates in force, for a capture. They follow every chain reload. `None` unless
    /// this proxy loaded its chain from files.
    #[must_use]
    pub fn chain_envelopes(&self) -> Option<ChainEnvelopes> {
        let reloader = self.chain_reloader.as_ref()?;
        Some(reloader.envelopes().clone())
    }

    /// Overrides the maximum accepted JSON-RPC frame line length in bytes.
    pub fn with_max_line_bytes(mut self, max_line_bytes: usize) -> Result<Self, ProxyError> {
        if max_line_bytes == 0 {
            return Err(ProxyError::InvalidChain(
                "max_line_bytes must be greater than zero".to_string(),
            ));
        }
        self.max_line_bytes = max_line_bytes;
        Ok(self)
    }

    /// Overrides the grace period for draining a pending upstream response after client EOF.
    #[must_use]
    pub const fn with_shutdown_timeout(mut self, shutdown_timeout: Duration) -> Self {
        self.shutdown_timeout = shutdown_timeout;
        self
    }

    /// Borrows the underlying [`ReceiptLedger`].
    #[must_use]
    pub const fn ledger(&self) -> &L {
        self.engine.ledger()
    }

    /// Consumes the proxy and returns its underlying [`ReceiptLedger`].
    #[must_use]
    pub fn into_ledger(self) -> L {
        self.engine.into_ledger()
    }

    pub(crate) fn refresh_chain_if_changed(&mut self) -> Result<(), String> {
        let Some(reloader) = self.chain_reloader.as_mut() else {
            return Ok(());
        };
        match reloader.reload_if_changed(self.engine.actor_key()) {
            Ok(None) => {
                self.chain_reload_error = None;
                Ok(())
            }
            Ok(Some(verified_chain)) => {
                self.engine
                    .replace_verified_chain(verified_chain)
                    .expect("ChainReloader already verified chain structure");
                self.chain_reload_error = None;
                Ok(())
            }
            Err(detail) => {
                eprintln!("handfest-mcp: mandate chain reload failed: {detail}");
                self.chain_reload_error = Some(detail.clone());
                Err(detail)
            }
        }
    }

    pub(crate) fn handle_tools_list<CW: Write>(
        &mut self,
        req_id: JsonRpcId,
        raw_frame: &str,
        ctx: &mut DispatchCtx<'_, CW>,
    ) -> Result<(), ProxyError> {
        if let Err(detail) = self.refresh_chain_if_changed() {
            return write_chain_reload_denied(ctx.client_out, &req_id, &detail);
        }
        self.dispatch_to_upstream(req_id, PendingKind::ToolsList, raw_frame, ctx)
    }

    pub(crate) fn handle_tools_call<CW: Write>(
        &mut self,
        req_id: JsonRpcId,
        obj: &BTreeMap<String, ExactJson>,
        raw_frame: &str,
        ctx: &mut DispatchCtx<'_, CW>,
    ) -> Result<(), ProxyError> {
        if let Err(detail) = self.refresh_chain_if_changed() {
            let now = self.engine.now_unix();
            let denial_req = build_reload_denial_request(
                self.engine.actor_key(),
                self.policy_map.policy_map(),
                obj,
            );
            return self.record_chain_unavailable_and_respond(
                &req_id,
                &denial_req,
                now,
                &format!("mandate chain reload failed: {detail}"),
                ctx.client_out,
            );
        }
        let now = self.engine.now_unix();
        let (tool_name, arguments) = match extract_tool_call_params(obj) {
            Ok(parts) => parts,
            Err(reason) => {
                let denial_req = ActionRequest {
                    actor_key: self.engine.actor_key().clone(),
                    action: "mcp.invalid_params".to_string(),
                    resource_kind: "mcp_tool".to_string(),
                    resource_id: "invalid_params".to_string(),
                };
                return self.record_denial_and_respond(
                    &req_id,
                    &denial_req,
                    now,
                    reason,
                    ctx.client_out,
                );
            }
        };

        let (request, facts) =
            match self
                .policy_map
                .map_call_exact(self.engine.actor_key(), tool_name, arguments)
            {
                Ok(mapped) => mapped,
                Err(err) => {
                    let denial_req = build_mapping_denial_request(
                        self.engine.actor_key(),
                        self.policy_map.policy_map(),
                        tool_name,
                        arguments,
                    );
                    return self.record_denial_and_respond(
                        &req_id,
                        &denial_req,
                        now,
                        err.to_string(),
                        ctx.client_out,
                    );
                }
            };

        self.ensure_upstream_alive(&req_id, ctx)?;

        let decision = match self.engine.authorize_at(&request, &facts, now) {
            Ok(outcome) => outcome,
            Err(err) => return answer_failed_authorize(err, &req_id, ctx.client_out),
        };

        match decision {
            GateDecision::Permit { .. } => {
                self.dispatch_to_upstream(req_id, PendingKind::Normal, raw_frame, ctx)
            }
            GateDecision::Deny { reason, receipt } => write_denied_response(
                ctx.client_out,
                &req_id,
                &reason,
                &receipt.receipt_hash().to_string(),
            ),
        }
    }

    pub(crate) fn relay_filtered_tools_list<CW: Write>(
        &mut self,
        req_id: &JsonRpcId,
        mut resp_obj: BTreeMap<String, ExactJson>,
        raw_line: Option<&str>,
        client_out: &mut CW,
    ) -> Result<(), ProxyError> {
        // `classify_upstream_frame` already proved `result` XOR valid `error` object.
        if resp_obj.contains_key("error") {
            return match raw_line {
                Some(raw) => write_raw_line(client_out, raw),
                None => write_raw_line(client_out, &ExactJson::Object(resp_obj).to_json_string()),
            };
        }

        let Some(result_obj) = resp_obj
            .get_mut("result")
            .and_then(ExactJson::as_object_mut)
        else {
            return fail_upstream_protocol(
                client_out,
                Some(req_id),
                "malformed upstream tools/list response: missing result object".to_string(),
            );
        };

        if let Err(detail) = validate_tools_list_result_fields(result_obj) {
            return fail_upstream_protocol(client_out, Some(req_id), detail);
        }

        let Some(tools) = result_obj
            .get_mut("tools")
            .and_then(ExactJson::as_array_mut)
        else {
            return fail_upstream_protocol(
                client_out,
                Some(req_id),
                "malformed upstream tools/list response: missing result.tools array".to_string(),
            );
        };

        if let Err(detail) = validate_tools_list_entries(tools) {
            return fail_upstream_protocol(client_out, Some(req_id), detail);
        }

        let reload_healthy =
            self.refresh_chain_if_changed().is_ok() && self.chain_reload_error.is_none();
        let evaluated_at = self.engine.now_unix();
        let chain_active = if reload_healthy {
            match self.engine.is_chain_active(evaluated_at) {
                Ok(active) => active,
                Err(PepError::Ledger(err)) => {
                    write_jsonrpc_error(
                        client_out,
                        Some(req_id),
                        JSONRPC_INTERNAL_ERROR,
                        &format!("handfest ledger revocation verification failed: {err}"),
                        None,
                    )?;
                    return Err(ProxyError::Ledger(err));
                }
                Err(err) => return Err(err.into()),
            }
        } else {
            false
        };

        if !chain_active {
            tools.clear();
        } else {
            tools.retain(|entry| {
                entry
                    .as_object()
                    .and_then(|obj| obj.get("name"))
                    .and_then(ExactJson::as_str)
                    .is_some_and(|name| self.is_tool_permitted(name, evaluated_at))
            });
        }

        write_raw_line(client_out, &ExactJson::Object(resp_obj).to_json_string())
    }

    fn record_denial_and_respond<CW: Write>(
        &mut self,
        req_id: &JsonRpcId,
        denial_request: &ActionRequest,
        now: i64,
        mapping_reason: String,
        client_out: &mut CW,
    ) -> Result<(), ProxyError> {
        let denial = match self
            .engine
            .record_pre_gate_denial(denial_request, mapping_reason, now)
        {
            Ok(denial) => denial,
            Err(PepError::Ledger(err)) => {
                write_jsonrpc_error(
                    client_out,
                    Some(req_id),
                    JSONRPC_INTERNAL_ERROR,
                    &format!("handfest ledger denial recording failed: {err}"),
                    None,
                )?;
                return Err(ProxyError::Ledger(err));
            }
            Err(err) => return Err(err.into()),
        };
        write_denied_response(
            client_out,
            req_id,
            &denial.reason,
            &denial.receipt.receipt_hash().to_string(),
        )
    }

    fn record_chain_unavailable_and_respond<CW: Write>(
        &mut self,
        req_id: &JsonRpcId,
        denial_request: &ActionRequest,
        now: i64,
        reason: &str,
        client_out: &mut CW,
    ) -> Result<(), ProxyError> {
        let receipt = match self
            .engine
            .record_chain_unavailable_denial(denial_request, reason, now)
        {
            Ok(receipt) => receipt,
            Err(PepError::Ledger(err)) => {
                write_jsonrpc_error(
                    client_out,
                    Some(req_id),
                    JSONRPC_INTERNAL_ERROR,
                    &format!("handfest ledger denial recording failed: {err}"),
                    None,
                )?;
                return Err(ProxyError::Ledger(err));
            }
            Err(err) => return Err(err.into()),
        };
        write_denied_response(
            client_out,
            req_id,
            reason,
            &receipt.receipt_hash().to_string(),
        )
    }

    fn is_tool_permitted(&self, tool_name: &str, evaluated_at: i64) -> bool {
        let Some(policy) = self.policy_map.policy_map().get(tool_name) else {
            return false;
        };
        let Some(static_facts) = self.policy_map.static_facts_for(tool_name) else {
            return false;
        };
        if self.engine.trust_forecloses(
            &policy.action,
            &policy.resource_kind,
            policy.static_resource_id.as_deref(),
        ) {
            return false;
        }
        self.engine.verified_chain().iter().all(|vm| {
            let action_allowed = vm.ast.allow().iter().any(|pat| pat.matches(&policy.action));
            let resource_allowed = match policy.static_resource_id.as_deref() {
                Some(static_id) => vm
                    .ast
                    .on()
                    .iter()
                    .any(|sel| sel.kind() == policy.resource_kind && sel.matches(static_id)),
                None => vm
                    .ast
                    .on()
                    .iter()
                    .any(|sel| sel.kind() == policy.resource_kind),
            };
            let predicates_allowed = vm.ast.where_clauses().iter().all(|pred| {
                evaluate_predicate_if_known(pred, static_facts, evaluated_at).unwrap_or(true)
            });
            action_allowed && resource_allowed && predicates_allowed
        })
    }
}

/// Builds an [`ActionRequest`] for pre-gate mapping denials, preserving the configured mapped
/// action and resource metadata when the tool is present in `policy_map`.
/// Builds an [`ActionRequest`] for hot-reload denial receipts, preserving the mapped action and
/// resource when `params` parses and maps, or falling back to `"mcp.tools.call"`.
fn build_reload_denial_request(
    actor_key: &KeyId,
    policy_map: &ToolPolicyMap,
    obj: &BTreeMap<String, ExactJson>,
) -> ActionRequest {
    match extract_tool_call_params(obj) {
        Ok((tool_name, arguments)) => match policy_map.get(tool_name) {
            Some(policy) => ActionRequest {
                actor_key: actor_key.clone(),
                action: policy.action.clone(),
                resource_kind: policy.resource_kind.clone(),
                resource_id: denial_resource_id(policy, arguments),
            },
            None => ActionRequest {
                actor_key: actor_key.clone(),
                action: "mcp.tools.call".to_string(),
                resource_kind: "mcp_tool".to_string(),
                resource_id: tool_name.to_string(),
            },
        },
        Err(_) => ActionRequest {
            actor_key: actor_key.clone(),
            action: "mcp.tools.call".to_string(),
            resource_kind: "mcp_tool".to_string(),
            resource_id: "invalid_params".to_string(),
        },
    }
}

fn build_mapping_denial_request(
    actor_key: &KeyId,
    policy_map: &ToolPolicyMap,
    tool_name: &str,
    arguments: Option<&ExactJson>,
) -> ActionRequest {
    match policy_map.get(tool_name) {
        Some(policy) => ActionRequest {
            actor_key: actor_key.clone(),
            action: policy.action.clone(),
            resource_kind: policy.resource_kind.clone(),
            resource_id: denial_resource_id(policy, arguments),
        },
        None => ActionRequest {
            actor_key: actor_key.clone(),
            action: format!("mcp.unmapped:{tool_name}"),
            resource_kind: "mcp_tool".to_string(),
            resource_id: tool_name.to_string(),
        },
    }
}

fn validate_tools_list_result_fields(
    result_obj: &BTreeMap<String, ExactJson>,
) -> Result<(), String> {
    reject_unknown_keys(
        result_obj,
        &["tools", "nextCursor", "_meta"],
        "upstream tools/list result",
    )
    .map_err(|err| err.to_string())?;
    if let Some(cursor) = result_obj.get("nextCursor") {
        if cursor.as_str().is_none() {
            return Err(
                "malformed upstream tools/list response: result.nextCursor must be a string"
                    .to_string(),
            );
        }
    }
    validate_optional_meta(
        result_obj,
        "malformed upstream tools/list response: result._meta",
    )?;
    Ok(())
}

fn validate_tools_list_entries(tools: &[ExactJson]) -> Result<(), String> {
    for entry in tools {
        let Some(obj) = entry.as_object() else {
            return Err("malformed upstream tools/list entry: expected JSON object".to_string());
        };
        if let Some(key) = obj
            .keys()
            .find(|k| k.as_str() != "name" && k.eq_ignore_ascii_case("name"))
        {
            return Err(format!(
                "malformed upstream tools/list entry: key '{key}' collides case-insensitively with 'name'"
            ));
        }
        validate_json_keys_recursive(entry)
            .map_err(|err| err.format_with_context("malformed upstream tools/list entry"))?;
        let Some(name) = obj.get("name").and_then(ExactJson::as_str) else {
            return Err(
                "malformed upstream tools/list entry: missing or non-string 'name'".to_string(),
            );
        };
        if name.is_empty() {
            return Err(
                "malformed upstream tools/list entry: 'name' must not be empty".to_string(),
            );
        }
    }
    Ok(())
}

fn extract_tool_call_params(
    obj: &BTreeMap<String, ExactJson>,
) -> Result<(&str, Option<&ExactJson>), String> {
    let Some(params) = obj.get("params").and_then(ExactJson::as_object) else {
        return Err("tools/call params must be a JSON object".to_string());
    };
    reject_unknown_keys(params, &["name", "arguments", "_meta"], "tools/call params")
        .map_err(|err| err.to_string())?;
    validate_optional_meta(params, "tools/call params._meta")?;
    let Some(name) = params.get("name").and_then(ExactJson::as_str) else {
        return Err("tools/call params.name must be a string".to_string());
    };
    if name.is_empty() {
        return Err("tools/call params.name must not be empty".to_string());
    }
    Ok((name, params.get("arguments")))
}

/// Answers a call that has no usable ruling. An error ends the proxy, which a record that is only
/// too large does not.
fn answer_failed_authorize<CW: Write>(
    err: PepError,
    req_id: &JsonRpcId,
    client_out: &mut CW,
) -> Result<(), ProxyError> {
    match err {
        PepError::Ledger(err) => {
            write_jsonrpc_error(
                client_out,
                Some(req_id),
                JSONRPC_INTERNAL_ERROR,
                &format!("handfest ledger evaluation failed: {err}"),
                None,
            )?;
            Err(ProxyError::Ledger(err))
        }
        PepError::Capture(failure) => {
            write_jsonrpc_error(
                client_out,
                Some(req_id),
                JSONRPC_INTERNAL_ERROR,
                failure.message(),
                Some(&capture_failure_data(&failure)),
            )?;
            if failure.fault().stops_the_program() {
                return Err(ProxyError::Capture(failure));
            }
            Ok(())
        }
        other => Err(other.into()),
    }
}

fn capture_failure_data(failure: &CaptureFailure) -> ExactJson {
    let code = ExactJson::Str(failure.fault().code().to_string());
    let receipt_hash = ExactJson::Str(failure.receipt_hash().to_string());
    ExactJson::Object(BTreeMap::from([
        ("code".to_string(), code),
        ("receipt_hash".to_string(), receipt_hash),
    ]))
}

pub(crate) fn write_chain_reload_denied<CW: Write>(
    client_out: &mut CW,
    req_id: &JsonRpcId,
    detail: &str,
) -> Result<(), ProxyError> {
    let reason = format!("mandate chain reload failed: {detail}");
    let mut data = BTreeMap::new();
    data.insert("reason".to_string(), ExactJson::Str(reason.clone()));
    write_jsonrpc_error(
        client_out,
        Some(req_id),
        HANDFEST_DENIED_ERROR_CODE,
        &format!("handfest denied: {reason}"),
        Some(&ExactJson::Object(data)),
    )
}

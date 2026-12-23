//! The one case table that every surface applying an HF-108 trust policy is held to.
//!
//! Each test target includes this file by path and gives [`run`] a function that sends one
//! request through its surface. The `P` signer is a disposable software key with a FIDO2
//! envelope; no authenticator and no real gesture is involved.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use handfest_anchors::{
    format_fido2_ed25519_key_id, sign_mandate_with, sign_revocation_with, verify_chain,
    verify_revocation, AnchorError, Ed25519Keypair, Fido2AssertionEnvelope, MandateSigner,
    SignedMandate, SignedRevocation,
};
use handfest_core::ast::{
    parse_rfc3339_utc, ActionPat, ActorDecl, HandfestAstBuilder, KeyId, MandateId, Predicate,
    PredicateOp, Quota, ResourceSel, Scalar,
};
use handfest_core::cnl::render_canonical;
use handfest_core::evidence::{EvidenceBindingError, EvidenceRequirement};
use handfest_core::gate::{
    ActionRequest, DenyReason, QuotaSnapshot, RevocationSnapshot, VerifiedFacts, VerifiedMandate,
};
use handfest_core::receipt::{EvidenceState, RefusalCode, VerdictV2};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::trust::{
    GateInputs, TenantId, TrustBinding, TrustCause, TrustDenial, TrustPolicy,
};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};
use handfest_ledger::{RecordedDecision, SqliteLedger};
use serde_json::{json, Value};
use tempfile::TempDir;

/// Evaluation time of every request, for surfaces that take text.
pub(crate) const NOW_RFC3339: &str = "2025-10-09T09:01:40Z";
pub(crate) const NOW: i64 = 1_760_000_500;

/// Tool, command or route name with the action and resource kind it must map to. The resource ID
/// is a caller argument named `id`.
pub(crate) const TOOLS: [(&str, &str, &str); 3] = [
    ("merge-repo", MERGE, "repo"),
    ("merge-board", MERGE, "board"),
    ("close-repo", CLOSE, "repo"),
];

/// The altered-result cases. They need a supplied chain, so no run on files can reach them.
pub(crate) const ALTERED: [&str; 5] = [
    "binding_altered",
    "binding_unselected",
    "binding_no_requirement",
    "binding_before_unmet",
    "owner_before_binding",
];

const MERGE: &str = "git.pr.merge";
const CLOSE: &str = "git.pr.close";
/// Key seeds: hop `n` is signed by `n + 1`.
const AGENT: u8 = 0x40;
const OTHER: u8 = 0x50;

pub(crate) enum Revocation {
    /// Recorded in the ledger.
    Recorded(SignedRevocation),
    /// Given to the surface as a file or snapshot only.
    Supplied(SignedRevocation),
}

enum Expected {
    Permit,
    Refused(TrustCause),
    /// A denial that exists without a policy.
    Denied(String),
}

pub(crate) struct Case {
    pub(crate) name: &'static str,
    /// Name in [`TOOLS`] of the request.
    pub(crate) tool: &'static str,
    pub(crate) request: ActionRequest,
    pub(crate) tenant: Option<&'static str>,
    grants: Vec<SignedMandate>,
    policy: Value,
    /// Permitted calls of the same request before the judged one.
    earlier_calls: u64,
    revocation: Option<Revocation>,
    altered_hop: Option<usize>,
    expected: Expected,
}

/// Software signer: a plain Ed25519 key, or the same key behind a FIDO2 assertion with the
/// presence and verification flags set.
struct Signer {
    keypair: Ed25519Keypair,
    fido2: bool,
}

impl Signer {
    fn new(seed: u8, fido2: bool) -> Self {
        let keypair = Ed25519Keypair::from_secret_bytes([seed; 32]);
        Self { keypair, fido2 }
    }
}

impl MandateSigner for Signer {
    fn key_id(&self) -> KeyId {
        if self.fido2 {
            format_fido2_ed25519_key_id(&self.keypair.public_key_bytes()).unwrap()
        } else {
            self.keypair.key_id()
        }
    }

    fn assurance(&self) -> AssuranceLevel {
        if self.fido2 {
            AssuranceLevel::Passkey
        } else {
            AssuranceLevel::LocalKey
        }
    }

    fn sign_payload(&self, payload: &[u8]) -> Result<Vec<u8>, AnchorError> {
        if !self.fido2 {
            return self.keypair.sign_payload(payload);
        }
        let rp_id = "handfest.test";
        let mut auth_data = MandateId::sha256(rp_id.as_bytes()).as_bytes().to_vec();
        auth_data.extend([0x05, 0, 0, 0, 1]);
        let mut message = auth_data.clone();
        message.extend(MandateId::sha256(payload).as_bytes());
        let signature = self.keypair.sign_payload(&message)?;
        Fido2AssertionEnvelope {
            rp_id: rp_id.into(),
            auth_data,
            signature: signature.try_into().unwrap(),
        }
        .encode()
    }
}

/// What the grants of a case allow. `signers` has one letter per hop: `E` or `P`.
struct Grants<'a> {
    signers: &'a str,
    allow: &'a [&'a str],
    calls: u64,
    needs_fact: bool,
}

impl<'a> Grants<'a> {
    const fn signed_by(signers: &'a str) -> Self {
        Self {
            signers,
            allow: &[MERGE, CLOSE],
            calls: 5,
            needs_fact: false,
        }
    }

    fn sign(&self) -> Vec<SignedMandate> {
        let signers: Vec<Signer> = (1..)
            .zip(self.signers.chars())
            .map(|(seed, letter)| Signer::new(seed, letter == 'P'))
            .collect();
        let mut parent = None;
        let mut signed = Vec::new();
        for (hop, signer) in signers.iter().enumerate() {
            let to = signers.get(hop + 1).map_or_else(
                || actor(ActorKind::Agent, "Agent", agent_key()),
                |next| actor(ActorKind::Human, "Delegate", next.key_id()),
            );
            let green = PredicateOp::Eq(Scalar::Str("green".into()));
            let ast = HandfestAstBuilder {
                profile: None,
                parent,
                from: actor(ActorKind::Human, "Issuer", signer.key_id()),
                to,
                max_hops: u32::try_from(signers.len() - hop - 1).unwrap(),
                allow: self
                    .allow
                    .iter()
                    .map(|a| ActionPat::parse(a).unwrap())
                    .collect(),
                on: ["repo", "board"]
                    .map(|kind| ResourceSel::new(kind, "acme-*").unwrap())
                    .into(),
                where_clauses: if self.needs_fact {
                    vec![Predicate::new("ci.status", green).unwrap()]
                } else {
                    vec![]
                },
                limits: vec![Quota::Calls(self.calls)],
            }
            .build()
            .unwrap();
            parent = Some(ast.mandate_id());
            let words = render_canonical(&ast);
            signed.push(sign_mandate_with(signer, &words, "anchor", NOW - 500, NOW + 500).unwrap());
        }
        signed
    }
}

fn actor(kind: ActorKind, name: &str, key: KeyId) -> ActorDecl {
    ActorDecl::new(kind, name, key, BTreeMap::new()).unwrap()
}

fn agent_key() -> KeyId {
    Signer::new(AGENT, false).key_id()
}

fn other_key() -> String {
    Signer::new(OTHER, false).key_id().to_string()
}

fn document(tenancy: &str, rules: &[Value]) -> Value {
    json!({ "schema": "handfest.trust-policy/v1", "tenancy": tenancy, "rules": rules })
}

/// A rule for merging every `acme-*` repository.
fn rule(owners: &[&str], require: &[(&str, &str)]) -> Value {
    let require: Vec<Value> = require
        .iter()
        .map(|(evidence, hop)| json!({ "evidence": evidence, "hop": hop }))
        .collect();
    json!({
        "resource_kind": "repo",
        "resource_pattern": "acme-*",
        "actions": [MERGE],
        "owners": owners,
        "require": require
    })
}

fn with(mut rule: Value, field: &str, value: &str) -> Value {
    rule[field] = if field == "actions" {
        json!([value])
    } else {
        json!(value)
    };
    rule
}

fn unmet(hop: usize, requirement: EvidenceRequirement) -> Expected {
    Expected::Refused(TrustCause::UnmetEvidence { hop, requirement })
}

fn unbound(hop: usize) -> Expected {
    Expected::Refused(TrustCause::EvidenceBinding {
        hop,
        source: EvidenceBindingError::InconsistentProof,
    })
}

impl Case {
    /// A permitted merge of `acme-app` under a single-tenant rule for the root signer. The rows
    /// below state only what differs from it.
    fn admitted(name: &'static str, grants: &Grants<'_>) -> Self {
        let grants = grants.sign();
        let policy = document("single", &[rule(&[&grants[0].signer_key], &[])]);
        Self {
            name,
            tool: "merge-repo",
            request: request("merge-repo", "acme-app"),
            tenant: None,
            grants,
            policy,
            earlier_calls: 0,
            revocation: None,
            altered_hop: None,
            expected: Expected::Permit,
        }
    }

    fn signed(name: &'static str, signers: &str) -> Self {
        Self::admitted(name, &Grants::signed_by(signers))
    }

    fn root(&self) -> &str {
        &self.grants[0].signer_key
    }

    /// Replaces the single-tenant rules.
    fn rules(self, rules: impl Fn(&str) -> Vec<Value>) -> Self {
        let policy = document("single", &rules(self.root()));
        Self { policy, ..self }
    }

    /// Chooses `tenant` under one rule for `acme` and one for `globex`.
    fn tenants(self, tenant: &'static str, rules: impl Fn(&str) -> [Value; 2]) -> Self {
        let [acme, globex] = rules(self.root());
        let rules = [
            with(acme, "tenant", "acme"),
            with(globex, "tenant", "globex"),
        ];
        Self {
            tenant: Some(tenant),
            policy: document("multi", &rules),
            ..self
        }
    }

    fn calls(self, tool: &'static str, id: &str) -> Self {
        let request = request(tool, id);
        Self {
            tool,
            request,
            ..self
        }
    }

    fn altered(self, hop: usize) -> Self {
        Self {
            altered_hop: Some(hop),
            ..self
        }
    }

    fn expect(self, expected: Expected) -> Self {
        Self { expected, ..self }
    }

    fn uncovered(self) -> Self {
        self.expect(Expected::Refused(TrustCause::NoApplicableRule))
    }

    fn untrusted(self) -> Self {
        self.expect(Expected::Refused(TrustCause::UntrustedOwnerRoot))
    }

    fn denied(self, reason: impl Into<String>) -> Self {
        self.expect(Expected::Denied(reason.into()))
    }

    /// Revokes the root grant by its signer, active before the evaluation time.
    fn revoked(self, route: fn(SignedRevocation) -> Revocation) -> Self {
        let root = &verify_chain(&self.grants).unwrap()[0].ast;
        let mandate_id = root.mandate_id();
        let target = RevocationTarget::Mandate(mandate_id);
        let ast = RevocationAst::new(root.from().clone(), target, NOW - 100, None).unwrap();
        let reason = DenyReason::MandateRevoked {
            hop: 0,
            mandate_id,
            revocation_id: ast.revocation_id(),
        };
        let words = render_canonical_revocation(&ast);
        let signer = Signer::new(1, false);
        let signed = sign_revocation_with(&signer, &words, "anchor", NOW - 200, NOW + 500).unwrap();
        Self {
            revocation: Some(route(signed)),
            ..self.denied(reason.to_string())
        }
    }
}

fn request(tool: &str, id: &str) -> ActionRequest {
    let (_, action, kind) = TOOLS
        .into_iter()
        .find(|(name, _, _)| *name == tool)
        .unwrap();
    ActionRequest {
        actor_key: agent_key(),
        action: action.into(),
        resource_kind: kind.into(),
        resource_id: id.into(),
    }
}

fn plain(root: &str) -> Value {
    rule(&[root], &[])
}

fn only_app(rule: Value) -> Value {
    with(rule, "resource_pattern", "acme-app")
}

fn coverage_and_owner_cases() -> Vec<Case> {
    let other = other_key();
    let two_owners = |root: &str| [plain(root), plain(&other)];
    vec![
        Case::signed("permit_one", "E"),
        Case::signed("permit_two_tenants", "EE").tenants("acme", two_owners),
        Case::signed("permit_three_overlap", "EEE")
            .rules(|root| vec![rule(&[root, &other], &[]), only_app(plain(root))]),
        Case::signed("uncovered_resource", "E")
            .calls("merge-repo", "acme-web")
            .rules(|root| vec![only_app(plain(root))])
            .uncovered(),
        Case::signed("uncovered_kind", "E")
            .calls("merge-board", "acme-app")
            .uncovered(),
        Case::signed("uncovered_action", "EE")
            .calls("close-repo", "acme-app")
            .uncovered(),
        Case::signed("uncovered_tenant", "EEE")
            .calls("merge-repo", "acme-web")
            .tenants("acme", |root| [only_app(plain(root)), plain(root)])
            .uncovered(),
        Case::signed("other_owner", "E")
            .rules(|_| vec![plain(&other)])
            .untrusted(),
        Case::signed("other_tenant_owner", "EE")
            .tenants("globex", two_owners)
            .untrusted(),
        Case::signed("later_hop_owner", "EEE")
            .rules(|_| vec![plain(&Signer::new(2, false).key_id().to_string())])
            .untrusted(),
        Case::signed("overlap_owner", "E")
            .rules(|root| vec![rule(&[root, &other], &[]), only_app(plain(&other))])
            .untrusted(),
    ]
}

fn evidence_cases() -> Vec<Case> {
    let presence = EvidenceRequirement::UserPresence;
    let needs =
        |hop: &'static str| move |root: &str| vec![rule(&[root], &[("user_presence", hop)])];
    vec![
        Case::signed("root_met", "PEE").rules(needs("root")),
        Case::signed("root_unmet", "EPP")
            .rules(needs("root"))
            .expect(unmet(0, presence)),
        Case::signed("leaf_met", "EEP").rules(needs("leaf")),
        Case::signed("leaf_unmet", "PPE")
            .rules(needs("leaf"))
            .expect(unmet(2, presence)),
        Case::signed("every_met", "PPP").rules(needs("every")),
        Case::signed("every_unmet", "PEP")
            .rules(needs("every"))
            .expect(unmet(1, presence)),
        Case::signed("claimed_only", "P")
            .rules(|root| vec![rule(&[root], &[("user_verification", "root")])])
            .expect(unmet(0, EvidenceRequirement::UserVerification)),
        Case::signed("tenant_unmet", "EP")
            .tenants("acme", |root| {
                [rule(&[root], &[("user_presence", "root")]), plain(root)]
            })
            .expect(unmet(0, presence)),
        Case::signed("binding_altered", "P")
            .rules(needs("root"))
            .altered(0)
            .expect(unbound(0)),
        Case::signed("binding_unselected", "PPP")
            .rules(needs("root"))
            .altered(1)
            .expect(unbound(1)),
        Case::signed("binding_no_requirement", "PP")
            .altered(1)
            .expect(unbound(1)),
        Case::signed("binding_before_unmet", "EP")
            .rules(needs("root"))
            .altered(1)
            .expect(unbound(1)),
        Case::signed("owner_before_binding", "P")
            .rules(|_| vec![plain(&other_key())])
            .altered(0)
            .untrusted(),
    ]
}

fn existing_denial_cases() -> Vec<Case> {
    let merge_only = |signers| Grants {
        allow: &[MERGE],
        ..Grants::signed_by(signers)
    };
    let needs_fact = Grants {
        needs_fact: true,
        ..Grants::signed_by("E")
    };
    let one_call = Grants {
        calls: 1,
        ..Grants::signed_by("EE")
    };
    let closes = |owner: &str| vec![with(plain(owner), "actions", CLOSE)];
    let no_close = "hop 0: action 'git.pr.close' not allowed";
    let limited = Case::admitted("limit_used", &one_call);
    let root_id = verify_chain(&limited.grants).unwrap()[0].ast.mandate_id();
    let mut wrong_actor = Case::signed("wrong_actor", "EEE");
    let stranger = Signer::new(OTHER, false).key_id();
    let mismatch = format!(
        "request actor key {stranger} does not match leaf mandate TO key {}",
        agent_key()
    );
    wrong_actor.request.actor_key = stranger;
    vec![
        Case::admitted("grant_action", &merge_only("EE"))
            .calls("close-repo", "acme-app")
            .rules(closes)
            .denied(no_close),
        Case::admitted("missing_fact", &needs_fact)
            .denied("hop 0: missing required verified fact 'ci.status'"),
        Case {
            earlier_calls: 1,
            ..limited.denied(format!("hop 0 ({root_id}): call quota exhausted (1/1)"))
        },
        Case::admitted("denied_and_untrusted", &merge_only("E"))
            .calls("close-repo", "acme-app")
            .rules(|_| closes(&other_key()))
            .denied(no_close),
        wrong_actor.denied(mismatch),
        Case::signed("revoked_ledger", "EE").revoked(Revocation::Recorded),
        Case::signed("revoked_static", "EE").revoked(Revocation::Supplied),
    ]
}

pub(crate) fn cases() -> Vec<Case> {
    assert_eq!(parse_rfc3339_utc(NOW_RFC3339).unwrap(), NOW);
    let mut cases = coverage_and_owner_cases();
    cases.extend(evidence_cases());
    cases.extend(existing_denial_cases());
    let altered = cases.iter().filter(|case| case.altered_hop.is_some());
    assert!(altered.map(|case| case.name).eq(ALTERED));
    cases
}

/// The named case, for a test that varies one row.
pub(crate) fn case(name: &str) -> Case {
    cases().into_iter().find(|case| case.name == name).unwrap()
}

/// One case on disk, as an operator would give it to a binary.
pub(crate) struct Files {
    pub(crate) dir: TempDir,
    /// Root first.
    pub(crate) chain: Vec<PathBuf>,
    pub(crate) policy: PathBuf,
    pub(crate) ledger: PathBuf,
    /// The supplied revocation, which the ledger does not hold.
    pub(crate) revocation: Option<PathBuf>,
}

impl Files {
    fn receipts(&self) -> Vec<RecordedDecision> {
        let ledger = SqliteLedger::open_existing(&self.ledger).unwrap();
        let receipts = ledger.list_receipts().unwrap();
        // The audit also requires each counter to equal the recorded permits.
        assert_eq!(ledger.verify_integrity().unwrap(), receipts.len());
        receipts
    }

    /// The options that give `case` to a binary, except its policy map and what it is asked to do.
    pub(crate) fn options(&self, case: &Case) -> Vec<String> {
        let mut options = vec![
            option("ledger", &self.ledger),
            format!("--actor-key={}", case.request.actor_key),
            format!("--now={NOW_RFC3339}"),
            option("trust-policy", &self.policy),
        ];
        options.extend(self.chain.iter().map(|path| option("chain", path)));
        options.extend(case.tenant.map(|tenant| format!("--tenant={tenant}")));
        options.extend(
            self.revocation
                .iter()
                .map(|path| option("revocation", path)),
        );
        options
    }

    /// Caller text that names the admitted tenant, the listed owner and a policy that permits.
    pub(crate) fn untrusted_inputs(&self, case: &Case) -> [(&'static str, String); 3] {
        let permitting = document("single", &[plain(case.root())]).to_string();
        let path = write(self.dir.path(), "permitting.json", &permitting);
        [
            ("tenant", "acme".into()),
            ("owner", other_key()),
            ("trust_policy", path.to_str().unwrap().into()),
        ]
    }
}

fn option(name: &str, path: &Path) -> String {
    format!("--{name}={}", path.display())
}

fn write(dir: &Path, name: &str, text: impl AsRef<[u8]>) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, text).unwrap();
    path
}

impl Case {
    /// The verified chain, with the named hop altered after its verification.
    pub(crate) fn chain(&self) -> Vec<VerifiedMandate> {
        let mut chain = verify_chain(&self.grants).unwrap();
        if let Some(hop) = self.altered_hop {
            assert!(chain[hop].has_evidence_attachment());
            chain[hop].proof.anchor_id = "another-anchor".into();
        }
        chain
    }

    pub(crate) fn binding(&self) -> TrustBinding {
        let tenant = self.tenant.map(|raw| TenantId::parse(raw).unwrap());
        self.trust_policy().bind(tenant).unwrap()
    }

    fn trust_policy(&self) -> TrustPolicy {
        TrustPolicy::from_json_bytes(self.policy.to_string().as_bytes()).unwrap()
    }

    /// The revocation that the surface itself must be given.
    pub(crate) fn supplied_revocations(&self) -> RevocationSnapshot {
        let mut snapshot = RevocationSnapshot::new();
        if let Some(Revocation::Supplied(signed)) = &self.revocation {
            snapshot.insert(verify_revocation(signed).unwrap()).unwrap();
        }
        snapshot
    }

    /// The policy's cause, when the policy is what refuses.
    pub(crate) fn cause(&self) -> Option<&TrustCause> {
        match &self.expected {
            Expected::Refused(cause) => Some(cause),
            Expected::Permit | Expected::Denied(_) => None,
        }
    }

    /// The denial reason that every surface must give, or `None` for a permit.
    pub(crate) fn reason(&self) -> Option<String> {
        match &self.expected {
            Expected::Permit => None,
            Expected::Denied(reason) => Some(reason.clone()),
            Expected::Refused(cause) => Some(
                TrustDenial {
                    policy: self.trust_policy().id(),
                    tenant: self.tenant.map(|raw| TenantId::parse(raw).unwrap()),
                    cause: cause.clone(),
                }
                .to_string(),
            ),
        }
    }

    fn verdict(&self) -> Verdict {
        self.reason()
            .map_or(Verdict::Permit, |reason| Verdict::Deny { reason })
    }

    /// Requires the core rule to give the expected verdict and exact cause.
    fn assert_core_rule(&self) {
        let chain = self.chain();
        let mut usage = QuotaSnapshot::new();
        for grant in &chain {
            usage.set_calls(grant.ast.mandate_id(), self.earlier_calls);
        }
        let mut revocations = self.supplied_revocations();
        if let Some(Revocation::Recorded(signed)) = &self.revocation {
            revocations
                .insert(verify_revocation(signed).unwrap())
                .unwrap();
        }
        let ruling = self.binding().authorize(GateInputs {
            chain: &chain,
            request: &self.request,
            facts: &VerifiedFacts::new(),
            usage: &usage,
            revocations: &revocations,
            now: NOW,
            prev_receipt_hash: None,
        });
        let ruled = ruling.denial.as_ref().map(|denial| &denial.cause);
        assert_eq!(ruled, self.cause(), "{}: core cause", self.name);
        assert_eq!(ruling.verdict, self.verdict(), "{}: core rule", self.name);
    }

    /// Writes the case to disk with a ledger that holds its recorded revocation, if any.
    pub(crate) fn files(&self) -> Files {
        let dir = TempDir::new().unwrap();
        let chain = (0..)
            .zip(&self.grants)
            .map(|(hop, grant)| {
                let text = serde_json::to_string(grant).unwrap();
                write(dir.path(), &format!("grant-{hop}.json"), &text)
            })
            .collect();
        let policy = write(dir.path(), "trust-policy.json", self.policy.to_string());
        let path = dir.path().join("ledger.sqlite");
        let mut ledger = SqliteLedger::open(&path).unwrap();
        let mut revocation = None;
        match &self.revocation {
            None => {}
            Some(Revocation::Recorded(signed)) => {
                let verified = verify_revocation(signed).unwrap();
                ledger
                    .record_revocation(&verified, &signed.signature_hex)
                    .unwrap();
            }
            Some(Revocation::Supplied(signed)) => {
                assert_eq!(ledger.list_stored_revocations().unwrap(), []);
                let text = serde_json::to_string(signed).unwrap();
                revocation = Some(write(dir.path(), "revocation.json", &text));
            }
        }
        Files {
            dir,
            chain,
            policy,
            ledger: path,
            revocation,
        }
    }

    /// Sends this case through a surface. `decide` makes one call and returns the denial reason,
    /// or `None` for a permit.
    pub(crate) fn judge(&self, mut decide: impl FnMut(&Self, &Files) -> Option<String>) {
        let ActionRequest {
            action,
            resource_kind,
            ..
        } = &self.request;
        assert!(TOOLS.contains(&(self.tool, action, resource_kind)));
        self.assert_core_rule();
        let files = self.files();
        for _ in 0..self.earlier_calls {
            assert_eq!(decide(self, &files), None, "{}: earlier call", self.name);
        }
        let before = files.receipts();
        let reason = decide(self, &files);
        assert_eq!(reason, self.reason(), "{}", self.name);
        let after = files.receipts();
        let (last, earlier) = after.split_last().unwrap();
        assert_eq!(earlier, before, "{}: one new receipt", self.name);
        self.assert_recorded(last);
    }

    /// Requires a v2 record of the expected verdict and reason, in which the policy's refusal has
    /// its own code.
    fn assert_recorded(&self, decision: &RecordedDecision) {
        let name = self.name;
        assert_eq!(decision.reason(), self.reason().as_deref(), "{name}");
        let receipt = decision.receipt().as_v2().expect("a v2 record");
        assert!(matches!(receipt.evidence(), EvidenceState::Evaluated(_)));
        match receipt.verdict() {
            VerdictV2::Permit => assert_eq!(self.reason(), None, "{name}"),
            VerdictV2::Deny(code) => {
                assert!(self.reason().is_some(), "{name}");
                let by_policy = code == RefusalCode::TrustPolicy;
                assert_eq!(by_policy, self.cause().is_some(), "{name}: {code}");
                assert_eq!(receipt.charges(), [], "{name}");
            }
        }
        assert_eq!(receipt.action(), self.request.action);
    }
}

/// Runs every case but `left_out` through a surface.
pub(crate) fn run(left_out: &[&str], mut decide: impl FnMut(&Case, &Files) -> Option<String>) {
    let (skipped, reached): (Vec<Case>, Vec<Case>) = cases()
        .into_iter()
        .partition(|case| left_out.contains(&case.name));
    assert_eq!(skipped.len(), left_out.len(), "every name is a case");
    for case in reached {
        case.judge(&mut decide);
    }
}

type RefusedDocument = (&'static str, Vec<u8>, &'static str, &'static str);

/// Faults of the document itself, made from the `good` one.
fn refused_documents(good: &str) -> [RefusedDocument; 7] {
    let invalid = "trust_policy_invalid";
    let owned_by = |owner: &str| document("single", &[plain(owner)]).to_string();
    [
        (
            "large",
            vec![b' '; (1 << 20) + 1],
            "trust_policy_too_large",
            "trust policy exceeds 1048576 bytes",
        ),
        (
            "version",
            good.replace("policy/v1", "policy/v2").into(),
            "trust_policy_version",
            "unsupported trust policy schema 'handfest.trust-policy/v2'; expected \
             'handfest.trust-policy/v1'",
        ),
        (
            "bytes",
            vec![0xff],
            invalid,
            "trust policy is not valid UTF-8",
        ),
        (
            "twice",
            good.replacen('{', r#"{"tenancy":"single","#, 1).into(),
            invalid,
            "invalid trust policy JSON: duplicate JSON object key 'tenancy'",
        ),
        (
            "unknown",
            good.replacen('{', r#"{"default":"permit","#, 1).into(),
            invalid,
            "unexpected trust policy key 'default'",
        ),
        (
            "wildcard",
            owned_by("ed25519:*").into(),
            invalid,
            "rule 0: an owner must be one exact key, without '*'",
        ),
        (
            "empty",
            document("single", &[]).to_string().into(),
            invalid,
            "trust policy must declare at least one rule",
        ),
    ]
}

/// Trust options that every binary must refuse, each with its code and message.
fn refused_choices(dir: &Path) -> Vec<(Vec<String>, &'static str, String)> {
    let neither = "choose one of --trust-policy <PATH> and --unpinned; neither was given";
    let both = "choose one of --trust-policy <PATH> and --unpinned; both were given";
    let unreadable = "trust_policy_unreadable";
    let tenant = || "--tenant=acme".to_string();
    let unpinned = || "--unpinned".to_string();
    let file = |name: &str, text: &[u8]| option("trust-policy", &write(dir, name, text));

    let good = document("single", &[plain(&other_key())]).to_string();
    let single = file("single.json", good.as_bytes());
    let tenant_rule = with(plain(&other_key()), "tenant", "acme");
    let multi_text = document("multi", &[tenant_rule]).to_string();
    let multi = file("multi.json", multi_text.as_bytes());
    let mut faults = vec![
        (vec![], "trust_choice_missing", neither.to_string()),
        (vec![tenant()], "trust_choice_missing", neither.into()),
        (
            vec![single.clone(), unpinned()],
            "trust_choice_conflict",
            both.into(),
        ),
        (
            vec![unpinned(), tenant()],
            "trust_tenant_forbidden",
            "--tenant needs a trust policy, not --unpinned".into(),
        ),
        (
            vec![single, tenant()],
            "trust_tenant_forbidden",
            "a single-tenant trust policy does not accept a tenant".into(),
        ),
        (
            vec![multi.clone()],
            "trust_tenant_required",
            "a multi-tenant trust policy requires a tenant".into(),
        ),
        (
            vec![multi, "--tenant=ac/me".into()],
            "trust_tenant_invalid",
            "tenant must be 1 to 128 ASCII letters, digits, '.', '_' or '-', starting with a \
             letter or digit"
                .into(),
        ),
    ];
    let absent = dir.join("absent.json");
    for (path, detail) in [
        (absent.as_path(), "No such file or directory (os error 2)"),
        (dir, "not a regular file"),
    ] {
        let message = format!("cannot read trust policy '{}': {detail}", path.display());
        faults.push((vec![option("trust-policy", path)], unreadable, message));
    }
    for (name, text, code, message) in refused_documents(&good) {
        faults.push((vec![file(name, &text)], code, message.into()));
    }
    faults
}

/// Requires a surface to refuse each bad choice of trust options before it touches the ledger,
/// existing or absent. `start` gives the options to the surface and returns the code and message
/// of its refusal.
pub(crate) fn refuse_bad_choices(start: impl Fn(&Case, &Files, &[String]) -> (String, String)) {
    let case = case("permit_one");
    let files = case.files();
    let ledger = fs::read(&files.ledger).unwrap();
    for (options, code, message) in refused_choices(files.dir.path()) {
        let refusal = (code.to_string(), message);
        assert_eq!(start(&case, &files, &options), refusal, "{options:?}");
        assert!(
            fs::read(&files.ledger).unwrap() == ledger,
            "{options:?}: ledger changed"
        );
        fs::remove_file(&files.ledger).unwrap();
        assert_eq!(start(&case, &files, &options), refusal, "{options:?}");
        assert!(!files.ledger.exists(), "{options:?}: ledger created");
        fs::write(&files.ledger, &ledger).unwrap();
    }
}

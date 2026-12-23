//! Proofs of the HF-205 choice of one grant chain in the ledger's write transaction: what it
//! records and charges, what it skips and refuses, and that concurrent requests keep every limit.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::cell::Cell;
use std::fs;
use std::path::Path;
use std::rc::Rc;
use std::sync::Barrier;
use std::thread;

use common::{
    amounts, copy_fixture, key, raw, request, revocation, revocation_of, rows, verified, Site,
    UnverifiedStandIn, LEAF, MIDDLE, NOW, ROOT,
};
use handfest_core::ast::{MandateId, Scalar, MAX_RFC3339_TIMESTAMP, MIN_RFC3339_TIMESTAMP};
use handfest_core::cnl::render_canonical;
use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::evidence::{
    attach_mandate, seal_mandate_evidence, AuthenticatedClaims, CheckedMandateEnvelopeView,
    EnvelopeProofView, VerifiedProperties,
};
use handfest_core::gate::{
    ActionRequest, RevocationSnapshot, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::{EvidenceState, RefusalCode, VerdictV2};
use handfest_core::revocation::RevocationTarget;
use handfest_core::revocation_auth::{RevocationAuthError, RevocationAuthenticator};
use handfest_core::select::{CandidateSet, RefusedCandidate, Selection, SelectionError};
use handfest_core::trust::{TrustBinding, TrustPolicy, TrustRuling};
use handfest_core::Verdict;
use handfest_ledger::{
    AnchoredLedger, AtomicEvalRequest, AtomicSelectRequest, LedgerError, RecordedDecision,
    SelectError, SelectionLedger, SqliteLedger, TrustPolicyLedger, WitnessPolicy,
};

type Chain = Vec<VerifiedMandate>;

/// Terms of a grant that permits [`request`] with [`facts`] once.
const ONCE: &str = "LIMIT 1 calls\n  AND 100.0 USD sum(resource.amount)\n";
/// The same twice.
const TWICE: &str = "LIMIT 2 calls\n  AND 100.0 USD sum(resource.amount)\n";

/// A root of the holder of `signer` to the holder of `to`. `name` alone tells roots with equal
/// terms apart.
fn root(signer: &str, to: &str, name: &str, terms: &str) -> VerifiedMandate {
    root_over(
        signer,
        to,
        name,
        "ALLOW pay.transfer\nON account \"ops-*\"\n",
        terms,
    )
}

fn root_over(signer: &str, to: &str, name: &str, scope: &str, terms: &str) -> VerifiedMandate {
    verified(&format!(
        "HANDFEST v1\nFROM org \"{name}\" (key: {signer})\nTO agent \"holder\" (key: {to})\nDELEGATION max 1 hop\n{scope}{terms}"
    ))
}

/// A grant below `parent` to the actor of [`request`].
fn child(parent: &VerifiedMandate, name: &str, terms: &str) -> VerifiedMandate {
    let (id, from) = (parent.ast.mandate_id(), parent.ast.to().key());
    verified(&format!(
        "HANDFEST v1\nPARENT {id}\nFROM agent \"holder\" (key: {from})\nTO agent \"{name}\" (key: {LEAF})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\n{terms}"
    ))
}

fn facts() -> VerifiedFacts {
    amounts("20.0", "1.0")
}

fn ids(chain: &[VerifiedMandate]) -> Vec<MandateId> {
    chain.iter().map(|hop| hop.ast.mandate_id()).collect()
}

fn set(chains: &[Chain]) -> CandidateSet {
    CandidateSet::new(key(LEAF), chains.to_vec()).unwrap()
}

/// A policy whose one rule gives every account to `owner` and asks `require` of the root.
fn policy(owner: &str, require: &str) -> TrustBinding {
    let policy = format!(
        r#"{{"schema":"handfest.trust-policy/v1","tenancy":"single","rules":[{{"resource_kind":"account","resource_pattern":"ops-*","actions":["pay.transfer"],"owners":["{owner}"],"require":[{require}]}}]}}"#
    );
    let policy = TrustPolicy::from_json_bytes(policy.as_bytes()).unwrap();
    policy.bind(None).unwrap()
}

const PRESENCE: &str = r#"{"evidence":"user_presence","hop":"root"}"#;

/// Disposable test verifier: attaches verified user presence to `grant`.
fn with_presence(grant: &VerifiedMandate) -> VerifiedMandate {
    let words = render_canonical(&grant.ast);
    let proof = EnvelopeProofView::from_proof(&grant.proof);
    let view = CheckedMandateEnvelopeView::new(&words, proof, "aa").unwrap();
    let verified = VerifiedProperties {
        user_presence: Some(grant.ast.from().clone()),
        ..VerifiedProperties::default()
    };
    let claims = AuthenticatedClaims::default();
    let token = seal_mandate_evidence(&view, grant.clone(), verified, claims).unwrap();
    attach_mandate(&view, token).unwrap()
}

/// Everything beside the candidates that a decision takes.
struct Inputs {
    request: ActionRequest,
    facts: VerifiedFacts,
    extra: RevocationSnapshot,
    trust: Option<TrustBinding>,
    now: i64,
}

impl Inputs {
    fn new() -> Self {
        Self {
            request: request(),
            facts: facts(),
            extra: RevocationSnapshot::new(),
            trust: None,
            now: NOW,
        }
    }

    fn under(trust: Option<TrustBinding>) -> Self {
        Self {
            trust,
            ..Self::new()
        }
    }

    fn select(
        &self,
        ledger: &mut impl SelectionLedger,
        chains: &[Chain],
    ) -> Result<Selection, SelectError> {
        ledger.select_and_record(AtomicSelectRequest {
            candidates: &set(chains),
            request: &self.request,
            facts: &self.facts,
            extra_revocations: &self.extra,
            trust: self.trust.as_ref(),
            now: self.now,
        })
    }

    /// The decision of the single-chain path on `chain`.
    fn alone(&self, ledger: &mut impl TrustPolicyLedger, chain: &Chain) -> TrustRuling {
        let eval = AtomicEvalRequest {
            chain,
            request: &self.request,
            facts: &self.facts,
            extra_revocations: &self.extra,
            now: self.now,
        };
        if let Some(trust) = &self.trust {
            return ledger.evaluate_and_record_with_trust(eval, trust).unwrap();
        }
        let (verdict, receipt) = ledger
            .evaluate_and_record_with_revocations(
                chain,
                &self.request,
                &self.facts,
                &self.extra,
                self.now,
            )
            .unwrap();
        TrustRuling {
            verdict,
            receipt,
            denial: None,
        }
    }
}

/// A second site with the ledger of `site`.
fn copy_of(site: &Site) -> Site {
    let copy = Site::new();
    fs::copy(&site.ledger, &copy.ledger).unwrap();
    copy
}

/// The counters of a ledger: every row of both quota tables.
fn counters(path: &Path) -> Vec<String> {
    let rows = rows(path).into_iter();
    rows.filter(|row| row.starts_with("quota_")).collect()
}

fn calls_of(path: &Path, id: MandateId) -> Option<i64> {
    let sql = "SELECT calls FROM quota_calls WHERE mandate_id = ?1";
    let conn = raw(path);
    let mut found = conn.prepare(sql).unwrap();
    let mut rows = found.query([id.to_string()]).unwrap();
    rows.next().unwrap().map(|row| row.get(0).unwrap())
}

fn last(site: &Site) -> RecordedDecision {
    let ledger = SqliteLedger::open_read_only(&site.ledger).unwrap();
    ledger.list_receipts().unwrap().pop().unwrap()
}

#[track_caller]
fn permitted(selection: Selection) -> TrustRuling {
    match selection {
        Selection::Ruled(ruling) if ruling.verdict == Verdict::Permit => ruling,
        other => panic!("no candidate was chosen: {other:?}"),
    }
}

#[track_caller]
fn no_match(selection: Selection) -> (TrustRuling, Vec<RefusedCandidate>) {
    let Selection::NoMatch { ruling, refused } = selection else {
        panic!("a candidate was chosen: {selection:?}");
    };
    (ruling, refused)
}

/// `chains` in both orders.
fn both_orders(chains: [&Chain; 2]) -> [Vec<Chain>; 2] {
    let [first, second] = chains.map(Clone::clone);
    [vec![first.clone(), second.clone()], vec![second, first]]
}

/// The whole ledger after a selection permit is that after the single-chain permit of the chosen
/// chain: frame, reason, entry hash and every counter of every candidate.
#[test]
fn hf205_permit_equals_single_chain_permit() {
    let top = root(ROOT, MIDDLE, "two hops", TWICE);
    let candidates = [
        vec![root(ROOT, LEAF, "one", TWICE)],
        vec![top.clone(), child(&top, "worker", TWICE)],
        vec![root(ROOT, LEAF, "three", TWICE)],
    ];
    // It would be the first choice without a policy, which gives the accounts to another owner.
    let foreign = |at: u32| vec![root(MIDDLE, LEAF, &format!("foreign {at}"), TWICE)];
    let comes_first = |chain: &Chain| candidates.iter().all(|other| ids(chain) < ids(other));
    let foreign = (0..).map(foreign).find(comes_first).unwrap();
    let with_foreign = [&candidates[..], &[foreign]].concat();
    for (inputs, offered) in [
        (Inputs::new(), &candidates[..]),
        (Inputs::under(Some(policy(ROOT, ""))), &with_foreign),
    ] {
        let site = Site::new();
        for chain in &candidates {
            let earlier = inputs.alone(&mut site.plain(), chain);
            assert_eq!(earlier.verdict, Verdict::Permit);
        }
        let copy = copy_of(&site);
        let mut order: Vec<_> = candidates.iter().collect();
        order.sort_by_key(|chain| ids(chain));
        // Each limit has room for one more call, so each candidate is chosen in turn.
        for expected in order {
            let ruling = permitted(inputs.select(&mut site.plain(), offered).unwrap());
            assert_eq!(ruling, inputs.alone(&mut copy.plain(), expected));
            assert_eq!(ruling.receipt.chain_ids(), ids(expected));
            assert_eq!(rows(&site.ledger), rows(&copy.ledger));
            assert_eq!(last(&site).reason(), None);
        }
        let selection = inputs.select(&mut site.plain(), offered).unwrap();
        assert_eq!(no_match(selection).1.len(), offered.len());
        assert_eq!(counters(&site.ledger), counters(&copy.ledger));
        assert_eq!(site.plain().verify_integrity().unwrap(), 7);
    }
}

#[test]
fn hf205_shared_ancestor_charged_once() {
    let terms = "LIMIT 9 calls\n";
    let top = root(ROOT, LEAF, "shared", terms);
    let siblings = ["left", "right"].map(|name| vec![top.clone(), child(&top, name, terms)]);
    let site = Site::new();
    let ruling = permitted(Inputs::new().select(&mut site.plain(), &siblings).unwrap());
    let first = siblings.iter().min_by_key(|chain| ids(chain)).unwrap();
    assert_eq!(ruling.receipt.chain_ids(), ids(first));
    assert_eq!(calls_of(&site.ledger, top.ast.mandate_id()), Some(1));
    for chain in &siblings {
        let expected = (ids(chain) == ids(first)).then_some(1);
        assert_eq!(calls_of(&site.ledger, ids(chain)[1]), expected);
    }

    // The root alone is a candidate too. It comes first and charges no child.
    let site = Site::new();
    let [longer, _] = &siblings;
    for chains in both_orders([longer, &vec![top.clone()]]) {
        let ruling = permitted(Inputs::new().select(&mut site.plain(), &chains).unwrap());
        assert_eq!(ruling.receipt.chain_ids(), [top.ast.mandate_id()]);
    }
    assert_eq!(calls_of(&site.ledger, top.ast.mandate_id()), Some(2));
    assert_eq!(calls_of(&site.ledger, ids(longer)[1]), None);
}

/// A site in shared memory where the system has it. A writer waits 5 seconds for the lock, which a
/// stalled disk can exceed.
fn site_off_the_disk() -> Site {
    let Ok(dir) = tempfile::tempdir_in("/dev/shm") else {
        return Site::new();
    };
    let ledger = dir.path().join("ledger.sqlite");
    Site {
        log: handfest_ledger::default_checkpoint_sidecar_path(&ledger),
        ledger,
        dir,
        witness: common::MockWitness::default(),
    }
}

/// Two requests over `chains` at one moment, each on a connection of its own.
fn race(chains: &[Chain]) -> (Site, Vec<Selection>) {
    let site = site_off_the_disk();
    drop(site.plain());
    let (path, start) = (&site.ledger, &Barrier::new(2));
    let selections = thread::scope(|scope| {
        let attempts = [0, 1].map(|_| {
            scope.spawn(move || {
                let mut ledger = SqliteLedger::open(path).unwrap();
                let inputs = Inputs::new();
                start.wait();
                inputs.select(&mut ledger, chains).unwrap()
            })
        });
        attempts.map(|attempt| attempt.join().unwrap()).to_vec()
    });
    (site, selections)
}

#[test]
fn hf205_concurrent_last_calls() {
    let alone = vec![root(ROOT, LEAF, "one", ONCE)];
    let second = vec![root(ROOT, LEAF, "two", ONCE)];
    let mut expired = second.clone();
    expired[0].proof.valid_until = NOW;
    let top = root(ROOT, LEAF, "shared", ONCE);
    let siblings = ["left", "right"].map(|name| vec![top.clone(), child(&top, name, ONCE)]);
    for _ in 0..5 {
        // One last call on each of two chains: both requests are served, one by each.
        let (site, both) = race(&[alone.clone(), second.clone()]);
        let mut chosen: Vec<_> = both
            .into_iter()
            .map(|one| permitted(one).receipt.chain_ids().to_vec())
            .collect();
        chosen.sort();
        let mut expected = [ids(&alone), ids(&second)];
        expected.sort();
        assert_eq!(chosen, expected);
        assert_eq!(site.plain().verify_integrity().unwrap(), 2);

        // One last call on the only eligible chain, or on the root that both chains share.
        for chains in [vec![alone.clone(), expired.clone()], siblings.to_vec()] {
            let (site, both) = race(&chains);
            let permits = both
                .iter()
                .filter(|one| one.ruling().verdict == Verdict::Permit);
            assert_eq!(permits.count(), 1);
            assert_eq!(calls_of(&site.ledger, ids(&chains[0])[0]), Some(1));
            assert_eq!(site.plain().verify_integrity().unwrap(), 2);
        }
    }
}

/// Stores `total` as the sum of a mandate that `site` has charged.
fn corrupt_total(site: &Site, id: MandateId, total: &str) {
    let sql = "UPDATE quota_sums SET total = ?2 WHERE mandate_id = ?1";
    let changed = raw(&site.ledger).execute(sql, [&id.to_string(), total]);
    assert_eq!(changed.unwrap(), 1);
}

/// A counter that cannot be read stops a judgment and not a request that is never judged.
#[test]
fn hf205_mismatch_judges_nothing() {
    let one = vec![root(ROOT, LEAF, "one", TWICE)];
    let two = vec![root(ROOT, LEAF, "two", TWICE)];
    let site = Site::new();
    let mut inputs = Inputs::new();
    inputs.alone(&mut site.plain(), &one);
    corrupt_total(&site, ids(&one)[0], "broken");
    let before = counters(&site.ledger);
    for chains in both_orders([&one, &two]) {
        inputs.request.actor_key = key(LEAF);
        let judged = inputs.select(&mut site.plain(), &chains).unwrap_err();
        assert!(matches!(
            judged,
            SelectError::Ledger(LedgerError::QuotaAccounting(_))
        ));

        inputs.request.actor_key = key(MIDDLE);
        let selection = inputs.select(&mut site.plain(), &chains).unwrap();
        let Selection::ActorMismatch(ruling) = selection else {
            panic!("the request was judged: {selection:?}");
        };
        let receipt = &ruling.receipt;
        assert_eq!(receipt.verdict(), VerdictV2::Deny(RefusalCode::PreGate));
        assert_eq!(
            (receipt.actor_key(), receipt.chain_ids()),
            (&key(LEAF), &[][..])
        );
        let reason =
            format!("request actor_key '{MIDDLE}' does not match engine actor_key '{LEAF}'");
        let stored = "SELECT detail FROM receipts_v2 ORDER BY seq DESC LIMIT 1";
        let stored: String = raw(&site.ledger)
            .query_row(stored, [], |row| row.get(0))
            .unwrap();
        assert_eq!(stored, reason);
        assert_eq!(ruling.verdict, Verdict::Deny { reason });
    }
    assert_eq!(counters(&site.ledger), before);
}

/// Counts the records it is asked about and accepts only signatures that start with `accepted`.
#[derive(Clone)]
struct Counting {
    asked: Rc<Cell<usize>>,
    accepted: &'static str,
}

impl Counting {
    fn accepting(accepted: &'static str) -> Self {
        Self {
            asked: Rc::default(),
            accepted,
        }
    }
}

impl RevocationAuthenticator for Counting {
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        self.asked.set(self.asked.get() + 1);
        if !signature_hex.starts_with(self.accepted) {
            return Err(RevocationAuthError::Refused("not listed".into()));
        }
        UnverifiedStandIn.authenticate_revocation(fields, signature_hex)
    }
}

fn record_revocations(site: &Site, revocations: &[VerifiedRevocation]) {
    let mut ledger = site.plain();
    for revocation in revocations {
        let signature = "ab".repeat(64);
        ledger.record_revocation(revocation, &signature).unwrap();
    }
}

#[test]
fn hf205_one_authentication_pass() {
    let chains = ["one", "two", "three"].map(|name| vec![root(ROOT, LEAF, name, ONCE)]);
    let site = Site::new();
    let unrelated = ["first", "second"].map(|seed| revocation(seed, NOW));
    record_revocations(&site, &unrelated);
    let counting = Counting::accepting("ab");
    let mut ledger = SqliteLedger::open(&site.ledger)
        .unwrap()
        .with_revocation_authenticator(counting.clone());
    // The last selection judges every candidate.
    for selections in 1..=4 {
        let selection = Inputs::new().select(&mut ledger, &chains).unwrap();
        let permits = selection.ruling().verdict == Verdict::Permit;
        assert_eq!(permits, selections < 4);
        assert_eq!(counting.asked.get(), 2 * selections);
    }
}

/// One way in which a chain cannot serve a request that a sound chain can.
struct Skip {
    name: &'static str,
    chain: Chain,
    code: RefusalCode,
    inputs: Inputs,
    /// A revocation to store before the request.
    stored: Option<VerifiedRevocation>,
    /// The chain has already permitted one request.
    used: bool,
}

fn skip(name: &'static str, chain: Chain, code: RefusalCode) -> Skip {
    let inputs = Inputs::new();
    Skip {
        name,
        chain,
        code,
        inputs,
        stored: None,
        used: false,
    }
}

/// Validity windows, signers, actors, scopes and revocations.
fn skips_for_authority() -> Vec<Skip> {
    let plain = |name| root(ROOT, LEAF, name, ONCE);
    let mut expired = plain("expired");
    expired.proof.valid_until = NOW;
    let mut early = plain("early");
    early.proof.valid_from = NOW + 1;
    let mut signer = plain("signer");
    signer.proof.signer_key = key(MIDDLE);
    let scoped = |scope| vec![root_over(ROOT, LEAF, "scope", scope, ONCE)];
    let revoked = plain("revoked");
    let top = root(ROOT, MIDDLE, "revoked key", ONCE);
    let below = child(&top, "worker", ONCE);
    let by_mandate = revocation_of(RevocationTarget::Mandate(revoked.ast.mandate_id()), NOW);
    let by_key = revocation_of(RevocationTarget::Key(key(MIDDLE)), NOW);
    let mut rows = vec![
        skip("expired", vec![expired], RefusalCode::InvalidProof),
        skip("not yet valid", vec![early], RefusalCode::InvalidProof),
        skip("other signer", vec![signer], RefusalCode::InvalidProof),
        skip(
            "another actor",
            vec![root(ROOT, MIDDLE, "actor", ONCE)],
            RefusalCode::ActorMismatch,
        ),
        skip(
            "action",
            scoped("ALLOW pay.refund\nON account \"ops-*\"\n"),
            RefusalCode::ActionOutsideMandate,
        ),
        skip(
            "resource",
            scoped("ALLOW pay.transfer\nON account \"dev-*\"\n"),
            RefusalCode::ResourceOutsideMandate,
        ),
    ];
    for (name, chain, code, revocation) in [
        (
            "revoked mandate",
            vec![revoked],
            RefusalCode::RevokedMandate,
            by_mandate,
        ),
        (
            "revoked key",
            vec![top, below],
            RefusalCode::RevokedKey,
            by_key,
        ),
    ] {
        let mut stored = skip(name, chain.clone(), code);
        stored.stored = Some(revocation.clone());
        let mut supplied = skip(name, chain, code);
        supplied.inputs.extra.insert(revocation).unwrap();
        rows.extend([stored, supplied]);
    }
    rows
}

/// Conditions, quotas and the trust policy.
fn skips_for_terms() -> Vec<Skip> {
    let mut rows = Vec::new();
    for (name, terms, code) in [
        (
            "condition",
            "WHERE resource.owner == \"x\"\n",
            RefusalCode::PredicateFailed,
        ),
        (
            "no fact",
            "WHERE resource.none == \"x\"\n",
            RefusalCode::MissingPredicateFact,
        ),
        (
            "fact type",
            "WHERE resource.owner == 7\n",
            RefusalCode::InvalidPredicateFactType,
        ),
        (
            "fact time",
            "WHERE resource.at < 2030-01-01T00:00:00Z\n",
            RefusalCode::InvalidPredicateTimestamp,
        ),
        (
            "sum",
            "LIMIT 19.9 USD sum(resource.amount)\n",
            RefusalCode::SumQuotaExceeded,
        ),
        (
            "no sum",
            "LIMIT 9.0 USD sum(resource.none)\n",
            RefusalCode::MissingSumFact,
        ),
        (
            "sum type",
            "LIMIT 9.0 USD sum(resource.owner)\n",
            RefusalCode::InvalidSumFactType,
        ),
        (
            "negative",
            "LIMIT 9.0 USD sum(resource.debt)\n",
            RefusalCode::NegativeSumFact,
        ),
    ] {
        let mut row = skip(name, vec![root(ROOT, LEAF, name, terms)], code);
        for (field, value) in [
            ("resource.owner", Scalar::Str("someone".into())),
            ("resource.at", Scalar::Timestamp(MAX_RFC3339_TIMESTAMP + 1)),
            ("resource.debt", Scalar::Decimal(common::dec("-1.0"))),
        ] {
            row.inputs.facts.insert(field, value);
        }
        rows.push(row);
    }
    let used = "LIMIT 1 calls\n";
    let used_sum = "LIMIT 39.0 USD sum(resource.amount)\n";
    for (name, terms, code) in [
        ("calls used", used, RefusalCode::CallQuotaExhausted),
        ("sum used", used_sum, RefusalCode::SumQuotaExceeded),
    ] {
        let mut row = skip(name, vec![root(ROOT, LEAF, name, terms)], code);
        row.used = true;
        rows.push(row);
    }
    let owner = vec![with_presence(&root(MIDDLE, LEAF, "owner", ONCE))];
    let evidence = vec![root(ROOT, LEAF, "evidence", ONCE)];
    for (name, chain) in [("policy owner", owner), ("policy evidence", evidence)] {
        let mut row = skip(name, chain, RefusalCode::TrustPolicy);
        row.inputs.trust = Some(policy(ROOT, PRESENCE));
        rows.push(row);
    }
    rows
}

/// A chain that permits one request and comes after `first` in selection order.
fn sound_after(first: &Chain) -> Chain {
    let named = |at: u32| {
        vec![with_presence(&root(
            ROOT,
            LEAF,
            &format!("sound {at}"),
            ONCE,
        ))]
    };
    let mut sound = (0..).map(named);
    sound.find(|chain| ids(chain) > ids(first)).unwrap()
}

#[test]
fn hf205_each_skip_row() {
    let table = skips_for_authority().into_iter().chain(skips_for_terms());
    for row in table {
        let (name, inputs) = (row.name, &row.inputs);
        let sound = sound_after(&row.chain);
        let site = Site::new();
        record_revocations(&site, row.stored.as_slice());
        if row.used {
            let used = inputs.alone(&mut site.plain(), &row.chain);
            assert_eq!(used.verdict, Verdict::Permit, "{name}");
        }
        let copy = copy_of(&site);
        let [first, second] = both_orders([&row.chain, &sound]);
        let ruling = permitted(inputs.select(&mut site.plain(), &first).unwrap());
        assert_eq!(ruling, inputs.alone(&mut copy.plain(), &sound), "{name}");
        assert_eq!(rows(&site.ledger), rows(&copy.ledger), "{name}");

        // The sound chain is used up now, so both candidates fail.
        let (_, refused) = no_match(inputs.select(&mut site.plain(), &second).unwrap());
        let codes: Vec<_> = refused.iter().map(|one| one.code).collect();
        assert_eq!(codes, [row.code, RefusalCode::CallQuotaExhausted], "{name}");
        let denied = refused[0].denial.is_some();
        assert_eq!(denied, row.code == RefusalCode::TrustPolicy, "{name}");
        assert_eq!(refused[0].chain_ids, ids(&row.chain), "{name}");
        assert_eq!(refused[1].chain_ids, ids(&sound), "{name}");
        assert_eq!(counters(&site.ledger), counters(&copy.ledger), "{name}");
    }
}

/// A request that no grant can match, and one that the grants allow but no policy rule covers, refuse
/// every candidate.
#[test]
fn hf205_request_faults_refuse_every_candidate() {
    let chains = ["one", "two"].map(|name| vec![root(ROOT, LEAF, name, ONCE)]);
    let site = Site::new();
    let assert_both = |inputs: &Inputs, chains: &[Chain], code| {
        let (_, refused) = no_match(inputs.select(&mut site.plain(), chains).unwrap());
        assert_eq!(
            refused.iter().map(|one| one.code).collect::<Vec<_>>(),
            [code; 2]
        );
    };
    let mut inputs = Inputs::new();
    inputs.request.action = "not an action".into();
    assert_both(&inputs, &chains, RefusalCode::InvalidAction);
    let mut inputs = Inputs::new();
    inputs.request.resource_id = "line\nbreak".into();
    assert_both(&inputs, &chains, RefusalCode::InvalidResourceId);
    let mut inputs = Inputs::under(Some(policy(ROOT, "")));
    inputs.request.resource_id = "dev-1".into();
    assert_both(&inputs, &chains, RefusalCode::ResourceOutsideMandate);
    let scope = "ALLOW pay.transfer\nON account \"dev-*\"\n";
    let wide = ["three", "four"].map(|name| vec![root_over(ROOT, LEAF, name, scope, ONCE)]);
    assert_both(&inputs, &wide, RefusalCode::TrustPolicy);
    assert!(counters(&site.ledger).is_empty());
}

/// Requires every order of two candidates to be refused with every file and row as before.
#[track_caller]
fn assert_refused<L: SelectionLedger>(
    site: &Site,
    inputs: &Inputs,
    chains: [&Chain; 2],
    mut open: impl FnMut() -> L,
    expected: impl Fn(&SelectError) -> bool,
) {
    let before = site.state();
    for order in both_orders(chains) {
        let refused = inputs.select(&mut open(), &order).unwrap_err();
        assert!(expected(&refused), "{refused:?}");
        let source = std::error::Error::source(&refused).unwrap();
        assert_eq!(source.to_string(), refused.to_string());
        assert_eq!(site.state(), before);
    }
}

#[test]
fn hf205_each_refusal_row() {
    let [one, two] = ["one", "two"].map(|name| vec![root(ROOT, LEAF, name, TWICE)]);
    let (one, two) = if ids(&one) < ids(&two) {
        (one, two)
    } else {
        (two, one)
    };
    let chains = [&one, &two];
    let site = Site::new();
    Inputs::new().alone(&mut site.plain(), &one);
    Inputs::new().alone(&mut site.plain(), &two);

    for timestamp in [MIN_RFC3339_TIMESTAMP - 1, MAX_RFC3339_TIMESTAMP + 1] {
        let mut inputs = Inputs::new();
        inputs.now = timestamp;
        assert_refused(
            &site,
            &inputs,
            chains,
            || site.plain(),
            |err| matches!(err, SelectError::Refused(SelectionError::TimeOutOfRange { timestamp: at }) if *at == timestamp),
        );
    }

    // The first candidate would be chosen, and the second one has the broken counter.
    let inputs = Inputs::new();
    for total in ["broken", "-1.0"] {
        let broken = copy_of(&site);
        corrupt_total(&broken, ids(&two)[0], total);
        assert_refused(
            &broken,
            &inputs,
            chains,
            || broken.plain(),
            |err| matches!(err, SelectError::Ledger(LedgerError::QuotaAccounting(_))),
        );
    }

    // A stored revocation that has nothing to do with either candidate.
    let revoked = copy_of(&site);
    record_revocations(&revoked, &[revocation("unrelated", NOW)]);
    let unauthenticated = |err: &SelectError| {
        matches!(
            err,
            SelectError::Ledger(LedgerError::RevocationAuthentication { seq: 1, .. })
        )
    };
    let without_verifier = || SqliteLedger::open(&revoked.ledger).unwrap();
    assert_refused(&revoked, &inputs, chains, without_verifier, unauthenticated);
    let refusing = || without_verifier().with_revocation_authenticator(Counting::accepting("cd"));
    assert_refused(&revoked, &inputs, chains, refusing, unauthenticated);
    let mut other_actor = Inputs::new();
    other_actor.request.actor_key = key(MIDDLE);
    assert_refused(&revoked, &other_actor, chains, refusing, unauthenticated);

    // A ledger that became one of an older layout, or that another program locks.
    let older = Site::new();
    let mut handles = vec![older.plain(), older.plain()];
    copy_fixture("v1_calls.sqlite", older.ledger.clone());
    let open = || handles.pop().unwrap();
    assert_refused(&older, &inputs, chains, open, |err| {
        matches!(err, SelectError::Ledger(LedgerError::TransitionRequired(_)))
    });
    let mut handles = vec![site.plain(), site.plain()];
    let before = rows(&site.ledger);
    let holder = raw(&site.ledger);
    holder.execute_batch("BEGIN EXCLUSIVE").unwrap();
    for order in both_orders(chains) {
        let busy = inputs
            .select(&mut handles.pop().unwrap(), &order)
            .unwrap_err();
        let SelectError::Ledger(LedgerError::Storage(text)) = &busy else {
            panic!("{busy:?}");
        };
        assert!(text.contains("locked"), "{text}");
    }
    holder.execute_batch("ROLLBACK").unwrap();
    assert_eq!(rows(&site.ledger), before);
}

/// The one denial names no chain, charges nothing and carries the list in its stored reason, which
/// audit and track record accept.
#[test]
fn hf205_no_match_is_one_uncharged_denial() {
    let used = vec![root(ROOT, LEAF, "used", ONCE)];
    let foreign = vec![root(MIDDLE, LEAF, "foreign", ONCE)];
    let inputs = Inputs::under(Some(policy(ROOT, "")));
    let site = Site::new();
    inputs.alone(&mut site.plain(), &used);
    let before = counters(&site.ledger);
    assert_eq!(before.len(), 2);
    let copy = copy_of(&site);
    let [first, second] = both_orders([&used, &foreign]);
    let (ruling, refused) = no_match(inputs.select(&mut site.plain(), &first).unwrap());
    let other = inputs.select(&mut copy.plain(), &second).unwrap();
    assert_eq!(no_match(other), (ruling.clone(), refused.clone()));
    assert_eq!(rows(&site.ledger), rows(&copy.ledger));

    let receipt = &ruling.receipt;
    assert_eq!(receipt.verdict(), VerdictV2::Deny(RefusalCode::PreGate));
    assert_eq!(receipt.chain_ids(), []);
    assert_eq!(receipt.charges(), []);
    assert_eq!(receipt.evidence(), EvidenceState::NotEvaluated);
    assert_eq!(receipt.actor_key(), &key(LEAF));
    assert_eq!(
        (receipt.action(), receipt.timestamp()),
        ("pay.transfer", NOW)
    );
    assert_eq!(
        (receipt.resource_kind(), receipt.resource_id()),
        ("account", "ops-main")
    );

    let recorded = last(&site);
    assert_eq!(recorded.receipt().as_v2(), Some(receipt));
    let reason = recorded.reason().unwrap();
    assert_eq!(
        ruling.verdict,
        Verdict::Deny {
            reason: reason.into()
        }
    );
    let mut expected = [
        (ids(&used)[0], r#""code":"CallQuotaExhausted"}"#.to_string()),
        (
            ids(&foreign)[0],
            format!(
                r#""code":"TrustPolicy","denial":"trust-policy {} cause=untrusted_owner_root"}}"#,
                refused
                    .iter()
                    .find_map(|one| one.denial.as_ref())
                    .unwrap()
                    .policy
            ),
        ),
    ];
    expected.sort_by_key(|(id, _)| *id);
    let [first, second] = expected.map(|(id, rest)| format!(r#"{{"chain_ids":["{id}"],{rest}"#));
    assert_eq!(reason, format!("no_eligible_grant [{first},{second}]"));

    assert_eq!(counters(&site.ledger), before);
    let (receipts, record) = site.plain().audit_snapshot(Some(&key(LEAF))).unwrap();
    let record = record.unwrap();
    assert_eq!((receipts, record.permits, record.denies), (2, 1, 1));
    assert_eq!(record.distinct_mandates, 1, "a no match names no mandate");
}

/// Values and terms that the single-chain reason of each candidate quotes stay out of everything a
/// selection returns and stores.
#[test]
fn hf205_no_match_leaks_no_value() {
    let mut inputs = Inputs::new();
    let text = Scalar::Str("canary-text".into());
    inputs.facts.insert("resource.owner", text);
    let amount = Scalar::Decimal(common::dec("616161.25"));
    inputs.facts.insert("resource.amount", amount);
    let candidates = [
        ("WHERE resource.owner == \"canary-wanted\"\n", "canary-text"),
        ("WHERE resource.canaryabsent == \"x\"\n", "canaryabsent"),
        ("LIMIT 414141.5 USD sum(resource.amount)\n", "616161.25"),
        ("LIMIT 414141.5 USD sum(resource.canaryfee)\n", "canaryfee"),
    ]
    .map(|(terms, quoted)| {
        let chain = vec![root(ROOT, LEAF, "canary holder", terms)];
        let reason = match inputs.alone(&mut Site::new().plain(), &chain).verdict {
            Verdict::Deny { reason } => reason,
            Verdict::Permit => panic!("{terms} permits"),
        };
        assert!(reason.contains(quoted), "{reason} does not quote {quoted}");
        chain
    });
    let site = Site::new();
    let selection = inputs.select(&mut site.plain(), &candidates).unwrap();
    let mut texts = rows(&site.ledger);
    let recorded = last(&site);
    texts.push(recorded.reason().unwrap().to_string());
    let frame = recorded.receipt().as_v2().unwrap().encode();
    texts.push(String::from_utf8_lossy(&frame).into_owned());
    texts.extend([format!("{recorded:?}"), format!("{selection:?}")]);

    inputs.now = MAX_RFC3339_TIMESTAMP + 1;
    let refused = inputs.select(&mut site.plain(), &candidates).unwrap_err();
    texts.extend([refused.to_string(), format!("{refused:?}")]);
    for text in texts {
        for canary in ["canary", "616161", "414141", "holder"] {
            assert!(!text.contains(canary), "{canary} in {text}");
        }
    }
}

#[test]
fn hf205_set_of_one_equals_single_chain() {
    let once = vec![root(ROOT, LEAF, "one", ONCE)];
    let mut late = Inputs::new();
    late.now = MAX_RFC3339_TIMESTAMP;
    for (inputs, code) in [
        (Inputs::new(), None),
        (late, Some(RefusalCode::InvalidProof)),
        (
            Inputs::under(Some(policy(MIDDLE, ""))),
            Some(RefusalCode::TrustPolicy),
        ),
    ] {
        let (site, copy) = (Site::new(), Site::new());
        let selection = inputs.select(&mut site.plain(), std::slice::from_ref(&once));
        let alone = inputs.alone(&mut copy.plain(), &once);
        let verdict = code.map_or(VerdictV2::Permit, VerdictV2::Deny);
        assert_eq!(alone.receipt.verdict(), verdict);
        assert_eq!(selection.unwrap(), Selection::Ruled(alone));
        assert_eq!(rows(&site.ledger), rows(&copy.ledger));
    }
}

#[test]
fn hf205_witnesses_a_permit_and_not_a_no_match() {
    let chains = ["one", "two"].map(|name| vec![root(ROOT, LEAF, name, ONCE)]);
    let inputs = Inputs::new();
    let site = Site::new();
    for expected in 1..=2 {
        permitted(inputs.select(&mut site.strict(), &chains).unwrap());
        assert_eq!(
            (site.witness.calls(), site.log_lines().len()),
            (expected, expected)
        );
    }
    let (_, refused) = no_match(inputs.select(&mut site.strict(), &chains).unwrap());
    assert_eq!(refused.len(), 2);
    assert_eq!((site.witness.calls(), site.log_lines().len()), (2, 2));
    assert_eq!(site.audit().unwrap().0.verified_receipts, 3);

    // The log kept in memory settles the same way, and without a witness nothing is anchored.
    let memory = Site::new();
    let policy = WitnessPolicy::SyncStrict;
    let mut ledger = AnchoredLedger::new(memory.plain(), memory.witness.clone(), policy).unwrap();
    permitted(inputs.select(&mut ledger, &chains).unwrap());
    assert_eq!(ledger.verify_witness_checkpoints().unwrap(), 1);
    let off = Site::new();
    permitted(
        inputs
            .select(&mut off.writer(WitnessPolicy::Disabled), &chains)
            .unwrap(),
    );
    assert_eq!((off.witness.calls(), off.log.exists()), (0, false));
    assert_eq!(off.plain().verify_integrity().unwrap(), 1);

    // An unpublished record stops a witnessed selection. Without a witness it is left as it is.
    let unpublished = Site::with_permit();
    unpublished.unpublish_last(false);
    let mut writer = unpublished.writer(WitnessPolicy::Disabled);
    permitted(inputs.select(&mut writer, &chains).unwrap());
    assert_eq!(unpublished.witness.calls(), 1);
}

/// A lost record or an unpublished one refuses a selection that would permit and one that would
/// not, before anything is recorded.
#[test]
fn hf205_witness_faults_refuse_a_selection() {
    let [one, two] = ["one", "two"].map(|name| vec![root(ROOT, LEAF, name, TWICE)]);
    let mut outside = Inputs::new();
    outside.request.resource_id = "dev-1".into();
    for inputs in [Inputs::new(), outside] {
        let site = Site::with_permit();
        site.unpublish_last(false);
        assert_refused(
            &site,
            &inputs,
            [&one, &two],
            || site.strict(),
            |err| matches!(err, SelectError::Ledger(LedgerError::RepairRequired { log }) if *log == site.log),
        );

        let site = Site::with_permit();
        common::revoke(&mut site.strict(), "covered").unwrap();
        fs::write(&site.log, site.log_lines()[0].clone()).unwrap();
        assert_refused(
            &site,
            &inputs,
            [&one, &two],
            || site.strict(),
            |err| matches!(err, SelectError::Ledger(LedgerError::PublishedRecordLost { records }) if records.len() == 1),
        );
    }
}

//! `authorize_v2_with_reason` agrees with the version 1 evaluator for every refusal class that it
//! can reach.

use super::*;
use handfest_core::profile::{ProfileDigest, ProfileRef};

/// Every input of one decision, so that a case changes only what its refusal class needs.
struct ReasonCase {
    chain: Vec<VerifiedMandate>,
    req: ActionRequest,
    facts: VerifiedFacts,
    usage: QuotaSnapshot,
    revoked: RevocationSnapshot,
    now: i64,
}

impl ReasonCase {
    fn new() -> Self {
        let sum = Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap();
        let limits = vec![Quota::Calls(5), sum];
        let (chain, _, _, req, _, now) = make_two_hop_sum_chain(limits.clone(), limits);
        Self {
            chain,
            req,
            facts: VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec("1.0"))),
            usage: QuotaSnapshot::new(),
            revoked: RevocationSnapshot::new(),
            now,
        }
    }

    /// Leaves the root alone with one predicate, and gives the request that fact or none.
    fn probe(&mut self, predicate: Predicate, fact: Option<Scalar>) {
        let mut root = self.chain[0].ast.clone().into_builder();
        root.where_clauses = vec![predicate];
        root.to = self.chain[1].ast.to().clone();
        self.chain[0].ast = root.build().unwrap();
        self.chain.truncate(1);
        self.facts = VerifiedFacts::new();
        if let Some(fact) = fact {
            self.facts.insert("resource.probe", fact);
        }
    }

    /// Pins one definition on both hops, with nothing that supplies it to the gate.
    fn pin(&mut self) {
        let digest = ProfileDigest::sha256(b"definition");
        let profile = Some(ProfileRef::new("ops.v1", digest).unwrap());
        for hop in 0..2 {
            let mut grant = self.chain[hop].ast.clone().into_builder();
            grant.profile = profile.clone();
            if hop == 1 {
                grant.parent = Some(self.chain[0].ast.mandate_id());
            }
            self.chain[hop].ast = grant.build().unwrap();
        }
    }

    fn usage(&mut self, calls: u64, prior: &str, amount: Scalar) {
        let root = self.chain[0].ast.mandate_id();
        self.usage.set_calls(root, calls);
        let (unit, field) = ("USD", "resource.amount");
        self.usage.set_sum(root, unit, field, dec(prior));
        self.facts = VerifiedFacts::new().with(field, amount);
    }

    fn revoke(&mut self, target: RevocationTarget) {
        let root = &self.chain[0];
        let ast = RevocationAst::new(root.ast.from().clone(), target, self.now - 60, None).unwrap();
        let verified = VerifiedRevocation::legacy(ast, root.proof.clone());
        self.revoked.insert(verified).unwrap();
    }

    /// Returns the refusal code after requiring that the three entry points agree.
    fn agreed_code(&self) -> Option<RefusalCode> {
        let (c, r, f, u) = (&self.chain, &self.req, &self.facts, &self.usage);
        let (v, now, prev) = (&self.revoked, self.now, Some(MandateId([0x7a; 32])));
        let (verdict, receipt) = authorize_v2_with_reason(c, r, f, u, v, now, prev);
        assert_eq!(
            verdict,
            authorize_with_revocations(c, r, f, u, v, now, prev).0
        );
        let frame = authorize_v2_with_revocations(c, r, f, u, v, now, prev);
        assert_eq!(receipt.encode(), frame.encode());
        match receipt.verdict() {
            VerdictV2::Permit => assert_eq!(verdict, Verdict::Permit),
            VerdictV2::Deny(code) => {
                assert!(matches!(verdict, Verdict::Deny { reason } if !reason.is_empty()));
                return Some(code);
            }
        }
        None
    }
}

#[test]
fn authorize_v2_with_reason_agrees_with_v1_for_every_reachable_class_and_permits() {
    use RefusalCode as R;
    const LATE: Scalar = Scalar::Timestamp(MAX_RFC3339_TIMESTAMP + 1);
    let five = || Predicate::eq("resource.probe", Scalar::Int(5)).unwrap();
    let after = |at| Predicate::gte("resource.probe", Scalar::Timestamp(at)).unwrap();
    let one = Scalar::Decimal(dec("1.0"));
    for (code, class) in (3..=47).filter_map(|byte| Some((byte, R::from_u8(byte)?))) {
        let mut c = ReasonCase::new();
        assert_eq!(c.agreed_code(), None);
        match class {
            R::EmptyChain => c.chain.clear(),
            R::InvalidTime => c.now = MAX_RFC3339_TIMESTAMP + 1,
            R::InvalidRoot => drop(c.chain.remove(0)),
            R::InvalidProof => c.chain[1].proof.valid_until = 0,
            R::Attenuation => {
                let mut child = c.chain[1].ast.clone().into_builder();
                child.limits = vec![Quota::Calls(6)];
                c.chain[1].ast = child.build().unwrap();
            }
            R::ActorMismatch => c.req.actor_key = k("ed25519:00ff"),
            R::RevokedMandate => c.revoke(RevocationTarget::Mandate(c.chain[0].ast.mandate_id())),
            R::RevokedKey => c.revoke(RevocationTarget::Key(c.chain[1].ast.from().key().clone())),
            R::InvalidAction => c.req.action = "Not An Action".into(),
            R::InvalidResourceKind => c.req.resource_kind = "Bad Kind".into(),
            R::InvalidResourceId => c.req.resource_id = "a\nb".into(),
            R::ActionOutsideMandate => c.req.action = "git.branch.delete".into(),
            R::ResourceOutsideMandate => c.req.resource_id = "elsewhere/app".into(),
            R::MissingPredicateFact => c.probe(five(), None),
            R::InvalidPredicateFactType => c.probe(five(), Some(Scalar::Bool(true))),
            R::InvalidPredicateTimestamp => c.probe(after(c.now), Some(LATE)),
            R::PredicateFailed => c.probe(five(), Some(Scalar::Int(4))),
            R::CallCounterOverflow => c.usage(u64::MAX, "0.0", one.clone()),
            R::CallQuotaExhausted => c.usage(5, "0.0", one.clone()),
            R::MissingSumFact => c.facts = VerifiedFacts::new(),
            R::InvalidSumFactType => c.usage(0, "0.0", Scalar::Int(2)),
            R::NegativeSumFact => c.usage(0, "0.0", Scalar::Decimal(dec("-1.0"))),
            R::NegativePriorSum => c.usage(0, "-0.5", one.clone()),
            R::SumOverflow => c.usage(
                0,
                "1.0",
                Scalar::Decimal(Decimal::new(i128::MAX, 0).unwrap()),
            ),
            R::SumQuotaExceeded => c.usage(0, "9.5", one.clone()),
            R::ProfileContextRequired => c.pin(),
            // These need an invalid mandate or sum limit, a pre-gate denial or a trust policy.
            R::PreGate | R::InvalidMandate | R::InvalidSumLimit | R::TrustPolicy => continue,
            // Only the profiled evaluator, which holds the definition, gives these.
            R::ProfileUndeclaredAction
            | R::ProfileUndeclaredResourceKind
            | R::ProfileIncompatibleActionResource
            | R::ProfileResourceOutOfScope
            | R::ProfileFactMissing
            | R::ProfileDuplicateObservation
            | R::ProfileFactUnverified
            | R::ProfileFactUnknown
            | R::ProfileFactProducer
            | R::ProfileFactProfile
            | R::ProfileFactResource
            | R::ProfileFactValue
            | R::ProfileFactType
            | R::ProfileFactUnit
            | R::ProfileFactFuture
            | R::ProfileFactStale
            | R::ProfileFactConflict => continue,
        }
        assert_eq!(c.agreed_code(), Some(class), "class {code}");
    }
}

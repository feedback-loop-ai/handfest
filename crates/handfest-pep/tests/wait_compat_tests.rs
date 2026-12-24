//! HF-208 compatibility: what a single call decided, recorded and counted at the planning base
//! `0c6879fb957f544b66edcb10811ffd7184ab5341`.
//!
//! The constants were taken from a program built at that base, before the first source edit of the
//! story, and must not be taken again from a later one. This file uses only calls that exist there.

use handfest_core::ast::{Decimal, MandateId, Scalar};
use handfest_core::gate::{
    ActionRequest, QuotaSnapshot, RevocationSnapshot, VerifiedFacts, VerifiedMandate,
};
use handfest_core::profile::{resolve_profiled_chain, ProfileRegistry};
use handfest_core::receipt::EvidenceBlinding;
use handfest_pep::{
    decide_profiled, verify_mandate_chain, FactProvider, FactQuery, FixedClock, GateDecision,
    GateEngine, GateOutcome, HostState, ResourceGate,
};

#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/resource_gate.rs"]
mod support;

use support::{
    call, caller, delegated, key, operation, policy, reference, sound, Answer, Site, BLINDING,
    DEFINITION, END, NOW, START,
};

const GATE: &str = r#"verdict Permit
reason None
frame 48414e44464553542d524543454950542d7632000000000000000000023b048df523fdfecea9c8a8d6b90795185a759c6e7a8f188937eec31d24cc8360ea340718f2dc375c9b9e6c54e11587b0e110687414e33dc08b26ffc536e5b51d00000000000000076564323535313900000000000000406564343932386336323864316332633665616539303333383930353939353631323935393237336135633633663933363336633134363134616338373337643100000000000000096d61696c2e73656e6400000000000000076d61696c626f7800000000000000056f72672f61000000006b06ae800000000000000000023b048df523fdfecea9c8a8d6b90795185a759c6e7a8f188937eec31d24cc836000000000000000010000000000000001000000000000000355534400000000000000066d2e636f73740000000000000003312e35ea340718f2dc375c9b9e6c54e11587b0e110687414e33dc08b26ffc536e5b51d00000000000000010000000000000001000000000000000355534400000000000000066d2e636f73740000000000000003312e350107ebf3e86ec30eeb59998515710925f9c784e9a0719b7e7a274eac19d84d8c25aaab9f743a4fc520cab6efc6db52e88815026850a496f476d90a9487c47f6fbb
entry sha256:302ff9c157ad90f0838d74da05a6f13be206ec41b7dc3928f3b7edcd810e494e
verdict Deny(ResourceOutsideMandate)
reason Some("profile_resource_not_matched")
frame 48414e44464553542d524543454950542d76320001aaab9f743a4fc520cab6efc6db52e88815026850a496f476d90a9487c47f6fbb00000000000000023b048df523fdfecea9c8a8d6b90795185a759c6e7a8f188937eec31d24cc8360ea340718f2dc375c9b9e6c54e11587b0e110687414e33dc08b26ffc536e5b51d00000000000000076564323535313900000000000000406564343932386336323864316332633665616539303333383930353939353631323935393237336135633633663933363336633134363134616338373337643100000000000000096d61696c2e73656e6400000000000000076d61696c626f7800000000000000056f72672f62000000006b06ae80010f000000000000000001f60ffbb70fefaafb163eeac9b6768d5596a73839c7f6b9d7b8bbf7019d5d07528db42b2aeb57cd7630254078684f9699aa7deeebe5e6e19b2653335b08e89012
entry sha256:8dea5230b9f83259acf8630f16fc5f433766d45e8ece229facd2cb37012dacde
calls sha256:3b048df523fdfecea9c8a8d6b90795185a759c6e7a8f188937eec31d24cc8360 1
calls sha256:ea340718f2dc375c9b9e6c54e11587b0e110687414e33dc08b26ffc536e5b51d 1
sum sha256:3b048df523fdfecea9c8a8d6b90795185a759c6e7a8f188937eec31d24cc8360 1.5 USD m.cost
sum sha256:ea340718f2dc375c9b9e6c54e11587b0e110687414e33dc08b26ffc536e5b51d 1.5 USD m.cost"#;
const ENGINE: &str = r#"verdict Permit
reason None
frame 48414e44464553542d524543454950542d763200000000000000000001a59c2beab10f9f231023f33be823188bb80a9af6b4379fb8476c89ff76b64fe9000000000000000765643235353139000000000000004038313339373730656138376431373566353661333534363663333463376563636362386438613931623465653337613235646636306635623866633962333934000000000000000c7061792e7472616e7366657200000000000000076163636f756e7400000000000000086f70732d6d61696e000000006b06ae80000000000000000001a59c2beab10f9f231023f33be823188bb80a9af6b4379fb8476c89ff76b64fe9000000000000000100000000000000010000000000000003555344000000000000000f7265736f757263652e616d6f756e74000000000000000431322e350178918515a6907251eba9decce4075eb9a92747f432b6cfe20274a63566ec423ece1fec04ce33a63a57cfedad6819b78f2c6c50ccf2441e1c423b1cf0ecb643e3
entry sha256:a275b7c18bb878ff70079af6586c95137e3a8184bbc0cae576bfeb14efaf1918
verdict Deny(ActionOutsideMandate)
reason Some("hop 0: action 'pay.close' not allowed")
frame 48414e44464553542d524543454950542d76320001ce1fec04ce33a63a57cfedad6819b78f2c6c50ccf2441e1c423b1cf0ecb643e30000000000000001a59c2beab10f9f231023f33be823188bb80a9af6b4379fb8476c89ff76b64fe900000000000000076564323535313900000000000000403831333937373065613837643137356635366133353436366333346337656363636238643861393162346565333761323564663630663562386663396233393400000000000000097061792e636c6f736500000000000000076163636f756e7400000000000000086f70732d6d61696e000000006b06ae80010e00000000000000000153c4806f9d45daf8661fe07d93b1dc079dd10e030c6ae42ac7bc9187aae6e15c2e5eb125ce6398beeaca1aa1ccc81d72704e02b049f43687e07d44e75dd508ae
entry sha256:3af1ef679a06637c862e981bdf71aabe540256f6b7a61fa3afccc3e5d4f68a29
calls sha256:a59c2beab10f9f231023f33be823188bb80a9af6b4379fb8476c89ff76b64fe9 1
sum sha256:a59c2beab10f9f231023f33be823188bb80a9af6b4379fb8476c89ff76b64fe9 12.5 USD resource.amount"#;
const RECORDED: &str = r#"verdict Permit
reason None
frame 48414e44464553542d524543454950542d763200000000000000000001a59c2beab10f9f231023f33be823188bb80a9af6b4379fb8476c89ff76b64fe9000000000000000765643235353139000000000000004038313339373730656138376431373566353661333534363663333463376563636362386438613931623465653337613235646636306635623866633962333934000000000000000c7061792e7472616e7366657200000000000000076163636f756e7400000000000000086f70732d6d61696e000000006b06ae81000000000000000001a59c2beab10f9f231023f33be823188bb80a9af6b4379fb8476c89ff76b64fe9000000000000000100000000000000010000000000000003555344000000000000000f7265736f757263652e616d6f756e74000000000000000431322e3501653592306c5bad288f33831b68102c6acce2f4dc0fbcc9d3b25d326f7f7fe513dc9aa0a1a5349cbc692c4d2020d66a40c28ae13077921ce31652127300f41e0c
entry sha256:8778cda1c6ac67ab6f89908babedd4ec84c958ea01ea8e82a172d511005371f7
verdict Deny(InvalidProof)
reason Some("hop 0: timestamp 4000000000 outside anchor proof validity window [1700000000..4000000000)")
frame 48414e44464553542d524543454950542d76320001dc9aa0a1a5349cbc692c4d2020d66a40c28ae13077921ce31652127300f41e0c0000000000000001a59c2beab10f9f231023f33be823188bb80a9af6b4379fb8476c89ff76b64fe9000000000000000765643235353139000000000000004038313339373730656138376431373566353661333534363663333463376563636362386438613931623465653337613235646636306635623866633962333934000000000000000c7061792e7472616e7366657200000000000000076163636f756e7400000000000000086f70732d6d61696e00000000ee6b2800010600000000000000000166f278e66867778d0705c2e09c4f70cbaeec5712567910a4fed80276859bcc2126f59fcc361d8252675ccf854b3fadbbac8af6be0d3790f4c17ca2242e82abde
entry sha256:57db1c2bf422cfbfa0b0d97835d000de532a6af081ddd8ef2649af3f35e3cc7c
calls sha256:a59c2beab10f9f231023f33be823188bb80a9af6b4379fb8476c89ff76b64fe9 1
sum sha256:a59c2beab10f9f231023f33be823188bb80a9af6b4379fb8476c89ff76b64fe9 12.5 USD resource.amount"#;
const PROFILED: &str = r#"Permit None
frame 48414e44464553542d524543454950542d7632000000000000000000023b048df523fdfecea9c8a8d6b90795185a759c6e7a8f188937eec31d24cc8360ea340718f2dc375c9b9e6c54e11587b0e110687414e33dc08b26ffc536e5b51d00000000000000076564323535313900000000000000406564343932386336323864316332633665616539303333383930353939353631323935393237336135633633663933363336633134363134616338373337643100000000000000096d61696c2e73656e6400000000000000076d61696c626f7800000000000000056f72672f61000000006b06ae800000000000000000023b048df523fdfecea9c8a8d6b90795185a759c6e7a8f188937eec31d24cc836000000000000000010000000000000001000000000000000355534400000000000000066d2e636f73740000000000000003312e35ea340718f2dc375c9b9e6c54e11587b0e110687414e33dc08b26ffc536e5b51d00000000000000010000000000000001000000000000000355534400000000000000066d2e636f73740000000000000003312e350107ebf3e86ec30eeb59998515710925f9c784e9a0719b7e7a274eac19d84d8c25aaab9f743a4fc520cab6efc6db52e88815026850a496f476d90a9487c47f6fbb
Deny(ResourceOutsideMandate) Some(ProfileRefusal { code: ResourceNotMatched, hop: Some(1), field: None })
frame 48414e44464553542d524543454950542d7632000000000000000000023b048df523fdfecea9c8a8d6b90795185a759c6e7a8f188937eec31d24cc8360ea340718f2dc375c9b9e6c54e11587b0e110687414e33dc08b26ffc536e5b51d00000000000000076564323535313900000000000000406564343932386336323864316332633665616539303333383930353939353631323935393237336135633633663933363336633134363134616338373337643100000000000000096d61696c2e73656e6400000000000000076d61696c626f7800000000000000056f72672f62000000006b06ae80010f00000000000000000196895fc1791478082d0786eeece5a406fa8fd51f1e010f11bd1c61b8ba60442d8ffba107302c50507a3e99bdac6b8fca7eac63e26d7ebce6f8c7fec5ce3b0b55"#;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Every record of the ledger of `site` with its verdict, reason, frame and entry hash, then every
/// counter, after a full audit of both.
fn recorded(site: &Site) -> String {
    let ledger = site.open();
    let snapshot = ledger.audit_full_snapshot(None, true).unwrap();
    let hashes = snapshot.chain_hashes.unwrap().v2.unwrap().entry_hashes;
    let stored = ledger.list_receipts().unwrap();
    assert_eq!(stored.len(), hashes.len());
    let mut lines = Vec::new();
    for (decision, hash) in stored.iter().zip(hashes) {
        let receipt = decision.receipt().as_v2().unwrap();
        lines.push(format!("verdict {:?}", receipt.verdict()));
        lines.push(format!("reason {:?}", decision.reason()));
        lines.push(format!("frame {}", hex(&receipt.encode())));
        lines.push(format!("entry {}", MandateId(hash)));
    }
    for total in &snapshot.coverage.calls {
        lines.push(format!("calls {} {}", total.mandate_id, total.stored));
    }
    for sum in &snapshot.coverage.sums {
        let (id, amount) = (sum.mandate_id, sum.stored);
        lines.push(format!("sum {id} {amount} {} {}", sum.unit, sum.field));
    }
    lines.join("\n")
}

/// A view that answers with every needed fact, read at [`NOW`].
struct Sound;

impl FactProvider for Sound {
    fn observe(&mut self, query: &FactQuery<'_>) -> Answer {
        Ok(sound(query, NOW))
    }
}

#[test]
fn a_call_of_the_resource_gate_keeps_its_verdict_record_and_counters() {
    let site = Site::new();
    let (ledger, clock) = (site.open(), FixedClock::new(NOW));
    let definition = DEFINITION.as_bytes();
    let gate = ResourceGate::new(policy(1, "[]"), reference(), definition, ledger, clock);
    let mut gate = gate.unwrap();
    let (chain, caller) = (delegated(), caller());
    let mut outside = operation();
    outside.resource_id = "org/b".into();
    let mut uses = 0;
    for (operation, permits) in [(&operation(), true), (&outside, false)] {
        let outcome = gate.enforce(
            call(&chain, &caller, operation),
            |_| Ok(Sound),
            |_, _| {
                uses += 1;
                Ok::<(), ()>(())
            },
        );
        let permitted = matches!(outcome.unwrap(), GateOutcome::Permitted { .. });
        assert_eq!(permitted, permits);
    }
    assert_eq!(uses, 1);
    assert_eq!(recorded(&site), GATE);
}

/// A grant without a profile, from key 1 to key 2.
fn plain() -> Vec<VerifiedMandate> {
    let [issuer, actor] = [1, 2].map(|seed| key(seed).key_id());
    let words = format!(
        "HANDFEST v1\nFROM org \"A1\" (key: {issuer})\nTO agent \"A2\" (key: {actor})\nDELEGATION max 0 hops\nALLOW pay.transfer\nON account \"ops-*\"\nLIMIT 9 calls\n  AND 100.0 USD sum(resource.amount)\n"
    );
    let signed = key(1).sign_mandate(&words, "local-ed25519", START, END);
    verify_mandate_chain(&[signed.unwrap()]).unwrap()
}

/// A request for `action` under [`plain`], with the amount of the transfer.
fn transfer(action: &str) -> (ActionRequest, VerifiedFacts) {
    let request = ActionRequest {
        actor_key: key(2).key_id(),
        action: action.into(),
        resource_kind: "account".into(),
        resource_id: "ops-main".into(),
    };
    let amount = Scalar::Decimal(Decimal::parse("12.50").unwrap());
    (
        request,
        VerifiedFacts::new().with("resource.amount", amount),
    )
}

#[test]
fn a_decision_of_the_engine_keeps_its_verdict_record_and_counters() {
    let site = Site::new();
    let clock = FixedClock::new(NOW);
    let mut engine = GateEngine::new(plain(), key(2).key_id(), site.open(), clock).unwrap();
    for (action, permits) in [("pay.transfer", true), ("pay.close", false)] {
        let (request, facts) = transfer(action);
        let decision = engine.authorize(&request, &facts).unwrap();
        assert_eq!(matches!(decision, GateDecision::Permit { .. }), permits);
    }
    assert_eq!(recorded(&site), ENGINE);
}

#[test]
fn a_recorded_evaluation_keeps_its_verdict_record_and_counters() {
    let site = Site::new();
    let mut ledger = site.open();
    let chain = plain();
    let (request, facts) = transfer("pay.transfer");
    for now in [NOW + 1, END] {
        let evaluated = ledger.evaluate_and_record(&chain, &request, &facts, now);
        evaluated.unwrap();
    }
    assert_eq!(recorded(&site), RECORDED);
}

#[test]
fn a_profiled_decision_without_a_ledger_keeps_its_verdict_and_bytes() {
    let registry = ProfileRegistry::build(&[(reference(), DEFINITION.as_bytes())]).unwrap();
    let chain = delegated();
    let resolved = resolve_profiled_chain(&chain, &registry).unwrap();
    let (usage, revocations) = (QuotaSnapshot::new(), RevocationSnapshot::new());
    let lines = ["org/a", "org/b"].map(|resource| {
        let request = ActionRequest {
            actor_key: key(3).key_id(),
            action: "mail.send".into(),
            resource_kind: "mailbox".into(),
            resource_id: resource.into(),
        };
        let state = HostState {
            usage: &usage,
            revocations: &revocations,
            prev_receipt_hash: None,
            blinding: EvidenceBlinding::new(BLINDING),
        };
        let clock = FixedClock::new(NOW);
        let decided = decide_profiled(&resolved, &request, &mut Sound, &clock, state);
        let receipt = decided.decision.receipt;
        let refusal = decided.decision.refusal;
        let frame = hex(&receipt.encode());
        format!("{:?} {refusal:?}\nframe {frame}", receipt.verdict())
    });
    assert_eq!(lines.join("\n"), PROFILED);
}

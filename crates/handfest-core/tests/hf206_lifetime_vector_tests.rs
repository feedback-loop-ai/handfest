//! Values of lifetime limits, taken with the program from before limits over a period of time.
//!
//! Every literal was recorded at revision `7853add27e31511707a8bcc7044b64c310ae45e0`. A difference
//! means that an existing mandate, receipt or evidence digest has changed. Never take the values
//! again from a later program.

use handfest_core::ast::{encode_lower_hex, Decimal, HandfestAst, KeyId, MandateId, Scalar};
use handfest_core::cnl::{parse_canonical, parse_mandate, render_canonical};
use handfest_core::gate::{
    authorize, authorize_v2, ActionRequest, QuotaSnapshot, VerifiedAnchorProof, VerifiedFacts,
    VerifiedMandate,
};
use handfest_core::lattice::subsumes;
use handfest_core::receipt::{EvidenceState, ReceiptV2};
use handfest_core::{AssuranceLevel, Verdict};

const NOW: i64 = 1_764_000_000;
const FIELD: &str = "payment.amount";
const PREVIOUS: MandateId = MandateId([0x5a; 32]);

/// A root grant with `limits` after its `ON` line.
fn root_text(limits: &str) -> String {
    format!(
        "HANDFEST v1\nFROM org \"acme\" (key: ed25519:aaaa)\nTO agent \"lead\" (key: ed25519:bbbb)\nDELEGATION max 1 hop\nALLOW pay.send\nON account \"ops-*\"\n{limits}"
    )
}

fn child_text(parent: MandateId, limits: &str) -> String {
    format!(
        "HANDFEST v1\nPARENT {parent}\nFROM agent \"lead\" (key: ed25519:bbbb)\nTO agent \"bot\" (key: ed25519:cccc)\nDELEGATION max 0 hops\nALLOW pay.send\nON account \"ops-*\"\n{limits}"
    )
}

fn verified(ast: HandfestAst) -> VerifiedMandate {
    let proof = VerifiedAnchorProof {
        anchor_id: "test-anchor".into(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: ast.from().key().clone(),
        actor_kind: ast.from().kind(),
        valid_from: NOW - 1_000,
        valid_until: NOW + 1_000,
    };
    VerifiedMandate::legacy(ast, proof)
}

/// Draft limits, their canonical lines and the ID of the root grant that holds them.
const TEXTS: [(&str, &str, &str); 5] = [
    (
        "",
        "",
        "sha256:e2ab4e832474f21f30684e651d4718a7338849bdb5e0ca0075ea843b01b6ae76",
    ),
    (
        "LIMIT 1 calls\n",
        "LIMIT 1 call\n",
        "sha256:f55813561c022199656d28c64d6d5832ff131adf69a93f6497d75102e44e9730",
    ),
    (
        "LIMIT 50.0 USD sum(payment.amount)\n  AND 100 calls\n  AND 007 calls\n  AND 50.00 USD sum(payment.amount)\n",
        "LIMIT 7 calls\n  AND 100 calls\n  AND 50.0 USD sum(payment.amount)\n",
        "sha256:cb8793fb6e1b790c00a30659c8c5e0ffcfc80a4e8aa84f516fd6c18d528faf11",
    ),
    (
        "LIMIT 0 calls\n  AND 0.0 USD sum(payment.amount)\n",
        "LIMIT 0 calls\n  AND 0.0 USD sum(payment.amount)\n",
        "sha256:1e46c4edcfffb9f379e3d17e14964e1a1952469165ea89eae086a5f271f4b619",
    ),
    (
        "LIMIT 2.50 USD sum(payment.fee)\n  AND 2.5 EUR sum(payment.fee)\n  AND 1.0 USD sum(payment.fee)\n",
        "LIMIT 1.0 USD sum(payment.fee)\n  AND 2.5 EUR sum(payment.fee)\n  AND 2.5 USD sum(payment.fee)\n",
        "sha256:204bdbfda10f3c5fffc7fd635dd154bd9f1d1eb9baf5196941973e4c1e87eae2",
    ),
];

/// Parent limits, child limits, and the refusal of the pair where there is one.
const NARROWING: [(&str, &str, &str); 9] = [
    ("LIMIT 5 calls\n", "LIMIT 5 calls\n", ""),
    (
        "LIMIT 5 calls\n",
        "LIMIT 6 calls\n",
        "parent quota Calls(5) is not tightened by child LIMIT clauses",
    ),
    (
        "LIMIT 5 calls\n",
        "",
        "parent quota Calls(5) is not tightened by child LIMIT clauses",
    ),
    ("", "LIMIT 6 calls\n", ""),
    (
        "LIMIT 0.3 USD sum(payment.amount)\n",
        "LIMIT 0.30 USD sum(payment.amount)\n",
        "",
    ),
    (
        "LIMIT 0.3 USD sum(payment.amount)\n",
        "LIMIT 0.31 USD sum(payment.amount)\n",
        SUM_WIDENING,
    ),
    (
        "LIMIT 0.3 USD sum(payment.amount)\n",
        "LIMIT 0.1 EUR sum(payment.amount)\n",
        SUM_WIDENING,
    ),
    (
        "LIMIT 0.3 USD sum(payment.amount)\n",
        "LIMIT 0.1 USD sum(payment.fee)\n",
        SUM_WIDENING,
    ),
    (
        "LIMIT 0.3 USD sum(payment.amount)\n",
        "LIMIT 1 call\n",
        SUM_WIDENING,
    ),
];
const SUM_WIDENING: &str = "parent quota Sum { max: Decimal { mantissa: 3, scale: 1 }, unit: \"USD\", field: \"payment.amount\" } is not tightened by child LIMIT clauses";

/// One decision over a root and a child that both have both lifetime measures.
struct Ruled {
    name: &'static str,
    /// Empty for a permit.
    reason: &'static str,
    receipt_v1: &'static str,
    evidence: &'static str,
    frame: &'static str,
}

const ROOT_LIMITS: &str = "LIMIT 5 calls\n  AND 0.3 USD sum(payment.amount)\n";
const CHILD_LIMITS: &str = "LIMIT 3 calls\n  AND 0.2 USD sum(payment.amount)\n";

fn dec(text: &str) -> Decimal {
    Decimal::parse(text).unwrap()
}

/// The fact and the usage of each case, in the order of [`RULED`].
fn inputs(root: MandateId, child: MandateId) -> Vec<(&'static str, Option<Scalar>, QuotaSnapshot)> {
    let usage = |mandate: MandateId, calls: u64, sum: &str| {
        let mut usage = QuotaSnapshot::new();
        usage.set_calls(mandate, calls);
        usage.set_sum(mandate, "USD", FIELD, dec(sum));
        usage
    };
    let amount = |text: &str| Some(Scalar::Decimal(dec(text)));
    let max = Decimal::new(i128::MAX, 0).unwrap();
    let mut both = usage(root, 4, "0.1");
    both.per_mandate.extend(usage(child, 2, "0.1").per_mandate);
    let mut huge = QuotaSnapshot::new();
    huge.set_sum(root, "USD", FIELD, max);
    vec![
        ("absent usage", amount("0.1"), QuotaSnapshot::new()),
        ("zero usage", amount("0.1"), usage(root, 0, "0.0")),
        ("the last of both", amount("0.1"), both),
        ("root calls used up", amount("0.1"), usage(root, 5, "0.3")),
        ("child calls used up", amount("0.1"), usage(child, 3, "0.0")),
        (
            "call counter overflow",
            amount("0.1"),
            usage(root, u64::MAX, "0.0"),
        ),
        ("root sum used up", amount("0.1"), usage(root, 1, "0.25")),
        ("child sum used up", amount("0.21"), QuotaSnapshot::new()),
        ("missing fact", None, QuotaSnapshot::new()),
        ("mistyped fact", Some(Scalar::Int(1)), QuotaSnapshot::new()),
        ("negative fact", amount("-0.1"), QuotaSnapshot::new()),
        ("negative usage", amount("0.1"), usage(root, 0, "-0.1")),
        ("sum overflow", Some(Scalar::Decimal(max)), huge),
    ]
}

const RULED: [Ruled; 13] = [
    Ruled {
        name: "absent usage",
        reason: "",
        receipt_v1: "sha256:6b2a84130fa482bbd2659d57dba3ed60e5af02c5986f3a1029f16752f6a140b8",
        evidence: "690bc35978faf0e8660882392b97a265b0b3ad3b9716e309b36ce18697d97b32",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d31000000006924810000000000000000000248e6dc820fd4e7\
         e9392b08aa8d2305aea966dffde9697854c3e842d72682682600000000000000010000000000000001000000\
         0000000003555344000000000000000e7061796d656e742e616d6f756e740000000000000003302e318c8c17\
         b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce000000000000000100000000000000\
         010000000000000003555344000000000000000e7061796d656e742e616d6f756e740000000000000003302e\
         3101690bc35978faf0e8660882392b97a265b0b3ad3b9716e309b36ce18697d97b328584951419082c1cddfe\
         adf4f06cd22488e154f0ecb28ac4c1f8b0e15cc3da6c",
    },
    Ruled {
        name: "zero usage",
        reason: "",
        receipt_v1: "sha256:6b2a84130fa482bbd2659d57dba3ed60e5af02c5986f3a1029f16752f6a140b8",
        evidence: "631f73ad82194a2854530ec13c3988ebe31975d7dba56b9d16ca5187e2c7140f",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d31000000006924810000000000000000000248e6dc820fd4e7\
         e9392b08aa8d2305aea966dffde9697854c3e842d72682682600000000000000010000000000000001000000\
         0000000003555344000000000000000e7061796d656e742e616d6f756e740000000000000003302e318c8c17\
         b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce000000000000000100000000000000\
         010000000000000003555344000000000000000e7061796d656e742e616d6f756e740000000000000003302e\
         3101631f73ad82194a2854530ec13c3988ebe31975d7dba56b9d16ca5187e2c7140fb2a0590cf08e79817a16\
         d5c1ed002477da0e84709cc9a61e7192a391e53dc9d8",
    },
    Ruled {
        name: "the last of both",
        reason: "",
        receipt_v1: "sha256:6b2a84130fa482bbd2659d57dba3ed60e5af02c5986f3a1029f16752f6a140b8",
        evidence: "81eb3a6483d3bc0b2ca4557673f27db052f158adea4d80180e50ec7be7e22b9d",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d31000000006924810000000000000000000248e6dc820fd4e7\
         e9392b08aa8d2305aea966dffde9697854c3e842d72682682600000000000000010000000000000001000000\
         0000000003555344000000000000000e7061796d656e742e616d6f756e740000000000000003302e318c8c17\
         b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce000000000000000100000000000000\
         010000000000000003555344000000000000000e7061796d656e742e616d6f756e740000000000000003302e\
         310181eb3a6483d3bc0b2ca4557673f27db052f158adea4d80180e50ec7be7e22b9d2dfe4977ac191ac694f4\
         607715ff01cce207227e782f211560951f47a02a1066",
    },
    Ruled {
        name: "root calls used up",
        reason: "hop 0 (sha256:48e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842d726826826): call quota exhausted (5/5)",
        receipt_v1: "sha256:5c97b27c39acbf65e4a6d5953fc94d6eae005e9d8a768cf8150395328d68664a",
        evidence: "e46ff65273976304f4aa72911da70652f66f1a59bce66a8250fb9c47ee8f3c8c",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d3100000000692481000115000000000000000001e46ff65273\
         976304f4aa72911da70652f66f1a59bce66a8250fb9c47ee8f3c8cbd219f8059252c073caadf304f89c9ab78\
         bc54fa769a37a94056f68a99265273",
    },
    Ruled {
        name: "child calls used up",
        reason: "hop 1 (sha256:8c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce): call quota exhausted (3/3)",
        receipt_v1: "sha256:54f196601dd100ee09e742d48480f526ff79bc60617e33e10491e3f344fe868d",
        evidence: "987a2cd8c7e818b6d93efa8fb38b676ef825e99f7063f20302e63b26d32b5d6c",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d3100000000692481000115000000000000000001987a2cd8c7\
         e818b6d93efa8fb38b676ef825e99f7063f20302e63b26d32b5d6cab1239483f1f0d02c3b48228dd93dd3a5e\
         986b45c56953e1e7734fa83003177e",
    },
    Ruled {
        name: "call counter overflow",
        reason: "hop 0 (sha256:48e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842d726826826): call counter overflow",
        receipt_v1: "sha256:6f0fdaeeab7498d14a7760cb3a1dfea0ce174506ac5d1810b3a9f59ac3455b2b",
        evidence: "4617dee4a8c32cafae251df8452d6e17a81206a2f366965021586b1328d495e3",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d31000000006924810001140000000000000000014617dee4a8\
         c32cafae251df8452d6e17a81206a2f366965021586b1328d495e32d99534e902c6a862a949cdbe233a61dad\
         9c02bfae1f49cc1a25293f7ce54db4",
    },
    Ruled {
        name: "root sum used up",
        reason: "hop 0 (sha256:48e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842d726826826): sum quota exceeded for 'payment.amount' (0.35 USD > 0.3 USD)",
        receipt_v1: "sha256:ff9b78b84b8b5209210db9b1081d942633f5062cfe7f2be9c7be1ebde72cece9",
        evidence: "999fffe2a03437e77427971bb731530005993d12c5cc8455e926e9ff9a390b01",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d310000000069248100011c000000000000000001999fffe2a0\
         3437e77427971bb731530005993d12c5cc8455e926e9ff9a390b0134e91d40f45a694d4cc143111d1bd428f4\
         058582c04a50a09e1291ca6ec4a9ce",
    },
    Ruled {
        name: "child sum used up",
        reason: "hop 1 (sha256:8c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce): sum quota exceeded for 'payment.amount' (0.21 USD > 0.2 USD)",
        receipt_v1: "sha256:c2d8d26def31b47982eb6143dcc070f1d1b13ec856e39a69e9bdf83a28a4b165",
        evidence: "07cd22b7c45755383d1fde4fe7e9b7eb3456db621b498c5e8ba9766f4913c0dc",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d310000000069248100011c00000000000000000107cd22b7c4\
         5755383d1fde4fe7e9b7eb3456db621b498c5e8ba9766f4913c0dcb0ec8d4c9b6de2a37c37c103b359b7f14b\
         ae31234821102bf69ea812fadeafe3",
    },
    Ruled {
        name: "missing fact",
        reason: "hop 0 (sha256:48e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842d726826826): missing required fact 'payment.amount' for sum quota",
        receipt_v1: "sha256:d15279a30c603ddcad0385847ca226abd025c40c4b6ab99d3e4ac945396cd4f1",
        evidence: "f95bfb5e7e2f51e919a7c79333703e391399d36bf3c2daed07caf52b9a39d149",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d3100000000692481000117000000000000000001f95bfb5e7e\
         2f51e919a7c79333703e391399d36bf3c2daed07caf52b9a39d149c25d7ff49ce8799c06d4912755ec8e479e\
         b5fd66f1c4209c6871066f5f9c60cd",
    },
    Ruled {
        name: "mistyped fact",
        reason: "hop 0 (sha256:48e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842d726826826): type mismatch for sum quota fact 'payment.amount': expected Decimal, got Int",
        receipt_v1: "sha256:6179385355027cfe8efd603420528943f3a0f2932c7a48d922f992dea7c782a3",
        evidence: "850487fa8e522b21edae7fd4be49f30b15b9a95d4737ff73da56573657329f4c",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d3100000000692481000118000000000000000001850487fa8e\
         522b21edae7fd4be49f30b15b9a95d4737ff73da56573657329f4c09a1f5ba885ca56d1165c265cc932f49c0\
         bc4174a57598d434553a5cf06ef3f6",
    },
    Ruled {
        name: "negative fact",
        reason: "hop 0 (sha256:48e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842d726826826): negative value for sum quota fact 'payment.amount'",
        receipt_v1: "sha256:c25778be36c6aaedb04dc382a8800da70ac9e5d0f2164520e6c7d5663c2cfee7",
        evidence: "725164378c8f6672d71de5f6584514ce828d7d50031ff79d637b76a4e3d5c873",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d3100000000692481000119000000000000000001725164378c\
         8f6672d71de5f6584514ce828d7d50031ff79d637b76a4e3d5c87351ca13a071c798e8eceda461ae698ae8d0\
         a519c0acc2b75169e3d50c1e49ef2c",
    },
    Ruled {
        name: "negative usage",
        reason: "hop 0 (sha256:48e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842d726826826): negative prior sum quota usage for 'payment.amount'",
        receipt_v1: "sha256:c69641b24fb6e0807153b02ab1a0635e9cf1fa65679c1959050202ef25b3207d",
        evidence: "5801f3fd08222fb9e0a56d9041de1865ced19fe7372181bd8346e5f6377feb60",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d310000000069248100011a0000000000000000015801f3fd08\
         222fb9e0a56d9041de1865ced19fe7372181bd8346e5f6377feb602e1aac1a9d6db3decf783a72d17c13e2d5\
         258974453dd6805256086b8cdef6ec",
    },
    Ruled {
        name: "sum overflow",
        reason: "hop 0 (sha256:48e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842d726826826): sum quota arithmetic overflow",
        receipt_v1: "sha256:27a7d59f77387e44edf48d7c312de4f48faa8d2c4bd456fe8fd7210e140f3f83",
        evidence: "27cc948603f4d30f7dab2659f16c74e021fca8bbd1f2e8588ec94b578ecabc9c",
        frame: "\
         48414e44464553542d524543454950542d763200015a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
         5a5a5a5a5a5a5a5a5a000000000000000248e6dc820fd4e7e9392b08aa8d2305aea966dffde9697854c3e842\
         d7268268268c8c17b09771ab5a77b83bbbd28ab5acb577dff3fb3df481912c34681403d1ce00000000000000\
         076564323535313900000000000000046363636300000000000000087061792e73656e640000000000000007\
         6163636f756e7400000000000000056f70732d310000000069248100011b00000000000000000127cc948603\
         f4d30f7dab2659f16c74e021fca8bbd1f2e8588ec94b578ecabc9cff2d910e2a0a06a315901f2fd464df37b3\
         8eb8719bb7014bce17e7ac0776325a",
    },
];

#[test]
fn hf206_lifetime_values_are_the_bases() {
    for (draft, canonical, id) in TEXTS {
        let ast = parse_mandate(&root_text(draft)).unwrap();
        assert_eq!(render_canonical(&ast), root_text(canonical), "{draft}");
        assert_eq!(ast.mandate_id().to_string(), id, "{draft}");
        assert_eq!(parse_canonical(&root_text(canonical)).unwrap(), ast);
    }

    for (parent, child, refusal) in NARROWING {
        let parent = parse_mandate(&root_text(parent)).unwrap();
        let child = parse_mandate(&child_text(parent.mandate_id(), child)).unwrap();
        let found = subsumes(&parent, &child).err().map(|err| err.to_string());
        assert_eq!(found.unwrap_or_default(), refusal);
    }

    let root = parse_canonical(&root_text(ROOT_LIMITS)).unwrap();
    let child = parse_canonical(&child_text(root.mandate_id(), CHILD_LIMITS)).unwrap();
    let cases = inputs(root.mandate_id(), child.mandate_id());
    let chain = [verified(root), verified(child)];
    let request = ActionRequest {
        actor_key: KeyId::parse("ed25519:cccc").unwrap(),
        action: "pay.send".into(),
        resource_kind: "account".into(),
        resource_id: "ops-1".into(),
    };
    assert_eq!(cases.len(), RULED.len());
    for ((name, fact, usage), ruled) in cases.into_iter().zip(RULED) {
        assert_eq!(name, ruled.name);
        let facts = fact.map_or_else(VerifiedFacts::new, |fact| {
            VerifiedFacts::new().with(FIELD, fact)
        });
        let (verdict, first) = authorize(&chain, &request, &facts, &usage, NOW, Some(PREVIOUS));
        let reason = match verdict {
            Verdict::Permit => String::new(),
            Verdict::Deny { reason } => reason,
        };
        assert_eq!(reason, ruled.reason, "{name}");
        assert_eq!(first.receipt_hash.to_string(), ruled.receipt_v1, "{name}");

        let receipt = authorize_v2(&chain, &request, &facts, &usage, NOW, Some(PREVIOUS));
        let EvidenceState::Evaluated(evidence) = receipt.evidence() else {
            panic!("{name}: the gate evaluated this request");
        };
        assert_eq!(encode_lower_hex(&evidence.0), ruled.evidence, "{name}");
        let frame = receipt.encode();
        assert_eq!(encode_lower_hex(&frame), ruled.frame, "{name}");
        assert_eq!(ReceiptV2::decode(&frame).unwrap(), receipt);
    }
}

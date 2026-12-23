extern crate std;

use super::super::{ReceiptCursor, ReceiptInput, ReceiptVersion};
use super::oracle;
use super::*;
use alloc::vec;
use core::mem::size_of;

#[test]
fn protected_refusal_variants_retain_their_wire_codes() {
    use crate::ast::AstError;
    use crate::gate::ChainStructureError;

    // A validated AST cannot trigger these defensive paths through authorize.
    // Check the typed projections separately from their public wire decoding.
    let error = ChainStructureError::InvalidMandateAst {
        hop: 1,
        source: AstError::EmptyActions,
    };
    let invalid = error.to_v2_refusal_code();
    assert_eq!(invalid, EvaluatedRefusalCode::InvalidMandate);
    for (classified, expected, byte) in [
        (invalid, RefusalCode::InvalidMandate, 2),
        (
            EvaluatedRefusalCode::InvalidSumLimit,
            RefusalCode::InvalidSumLimit,
            22,
        ),
    ] {
        assert_eq!(classified.into_refusal_code(), expected);
        assert_eq!(expected.as_u8(), byte);
        assert_eq!(RefusalCode::from_u8(byte), Some(expected));
    }
}

/// Every reason of a profile-aware refusal with its byte, those no built mandate can reach included.
#[test]
fn every_profiled_reason_has_the_code_of_the_same_failure() {
    use crate::gate::ChainStructureError;
    use crate::profile::ProfileRefusalCode as Reason;

    let table = super::support::codes::REFUSAL_TABLE;
    let named = |byte: u8| table.iter().find(|row| row.0 == byte).unwrap();
    for (reason, byte) in [
        (Reason::UndeclaredAction, 31),
        (Reason::UndeclaredResourceKind, 32),
        (Reason::IncompatibleActionResource, 33),
        (Reason::ResourceOutOfScope, 34),
        (Reason::FactMissing, 35),
        (Reason::DuplicateObservation, 36),
        (Reason::FactUnverified, 37),
        (Reason::FactUnknown, 38),
        (Reason::FactProducer, 39),
        (Reason::FactProfile, 40),
        (Reason::FactResource, 41),
        (Reason::FactValue, 42),
        (Reason::FactType, 43),
        (Reason::FactUnit, 44),
        (Reason::FactFuture, 45),
        (Reason::FactStale, 46),
        (Reason::FactConflict, 47),
        (Reason::ActionNotAllowed, 14),
        (Reason::ResourceNotMatched, 15),
        (Reason::PredicateFailed, 19),
        (Reason::CallsOverflow, 20),
        (Reason::CallsExhausted, 21),
        (Reason::SumNegativeLimit, 22),
        (Reason::SumNegativeDelta, 25),
        (Reason::SumNegativeUsage, 26),
        (Reason::SumOverflow, 27),
        (Reason::SumExceeded, 28),
    ] {
        let evaluated = reason.to_v2_refusal_code();
        assert_eq!(evaluated as u8, byte, "{reason:?}");
        assert_eq!(evaluated.into_refusal_code(), named(byte).1, "{reason:?}");
        // A code of its own spells the version 1 reason in its name.
        if byte >= 30 {
            let words = reason.as_str().split('_').map(|word| {
                let (first, rest) = word.split_at(1);
                first.to_uppercase() + rest
            });
            assert_eq!(words.collect::<String>(), named(byte).2, "{reason:?}");
        }
    }
    let context = ChainStructureError::ProfileContextRequired { hop: 0 }.to_v2_refusal_code();
    assert_eq!(context as u8, 30);
    assert_eq!(context.into_refusal_code(), named(30).1);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    CountConv(CountSite, u64, Option<usize>),
    MinSize(CountSite, usize, usize, Option<usize>),
    StrLen(StrField, usize, u64, Option<usize>),
    Layout(LayoutSite, usize, usize, usize, bool),
    Reserve(CollKind, usize, usize),
    StrAlloc(StrField, usize, usize),
    StrCopy(StrField, usize, usize),
}

#[derive(Default)]
struct TraceHook {
    events: Vec<Event>,
    inject_fail: Option<(LayoutSite, usize)>,
}

impl TraceHook {
    fn with_layout_fail(site: LayoutSite, occ: usize) -> Self {
        Self {
            events: Vec::new(),
            inject_fail: Some((site, occ)),
        }
    }
}

impl DecodeHook for TraceHook {
    fn count_conv(&mut self, s: CountSite, raw: u64, conv: Option<usize>) {
        self.events.push(Event::CountConv(s, raw, conv));
    }

    fn min_size(&mut self, s: CountSite, n: usize, w: usize, total: Option<usize>) {
        self.events.push(Event::MinSize(s, n, w, total));
    }

    fn str_len(&mut self, f: StrField, occ: usize, raw: u64, conv: Option<usize>) {
        self.events.push(Event::StrLen(f, occ, raw, conv));
    }

    fn layout<T>(&mut self, s: LayoutSite, occ: usize, n: usize) -> Result<(), ReceiptError> {
        let res = if self.inject_fail == Some((s, occ)) {
            let first_invalid = (isize::MAX as usize / size_of::<T>()) + 1;
            NoopHook.layout::<T>(s, occ, first_invalid)
        } else {
            NoopHook.layout::<T>(s, occ, n)
        };
        self.events
            .push(Event::Layout(s, occ, n, size_of::<T>(), res.is_ok()));
        res
    }

    fn reserve(&mut self, k: CollKind, occ: usize, n: usize) {
        self.events.push(Event::Reserve(k, occ, n));
    }

    fn str_alloc(&mut self, f: StrField, occ: usize, len: usize) {
        self.events.push(Event::StrAlloc(f, occ, len));
    }

    fn str_copy(&mut self, f: StrField, occ: usize, len: usize) {
        self.events.push(Event::StrCopy(f, occ, len));
    }
}

fn patch_u64_rehash(frame: &[u8], offset: usize, value: u64) -> (Vec<u8>, [u8; 32]) {
    let mut body = frame[..frame.len() - TRAILER_LEN].to_vec();
    body[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
    oracle::rehash_body(&body)
}

fn assert_cursor_refusal_and_recovery(
    prefix: Option<&[u8]>,
    bad: &[u8],
    good: &[u8],
    expected_err: ReceiptError,
    good_trailer: [u8; 32],
) {
    let mut cursor = ReceiptCursor::new();
    let (init_hash, init_ver) = match prefix {
        Some(p) => {
            let v = cursor.append(ReceiptInput::V2(p)).unwrap();
            (Some(v.receipt_hash()), Some(ReceiptVersion::V2))
        }
        None => (None, None),
    };
    assert_eq!(ReceiptV2::decode(bad), Err(expected_err));
    assert_eq!(cursor.append(ReceiptInput::V2(bad)), Err(expected_err));
    assert_eq!(cursor.last_hash(), init_hash);
    assert_eq!(cursor.last_version(), init_ver);
    let recovered = cursor.append(ReceiptInput::V2(good)).unwrap();
    assert_eq!(recovered.version(), ReceiptVersion::V2);
    assert_eq!(recovered.receipt_hash(), MandateId(good_trailer));
    cursor.verify_tip(Some(MandateId(good_trailer))).unwrap();
}

/// Seals the fixed codec request through the production accumulator and encoder.
fn seal_fixture_permit(
    prev: Option<MandateId>,
    chain: &[MandateId],
    acc: ChargeAccumulator,
) -> ReceiptV2 {
    seal_receipt_v2(SealInput {
        prev_receipt_hash: prev,
        chain_ids: chain.to_vec(),
        actor_key: KeyId::new("ed25519", "fixture").unwrap(),
        action: "repo.read".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "sample".to_string(),
        timestamp: 1_800_000_000,
        outcome: SealOutcome::EvaluatedPermit {
            charges: acc.finalize_permit(chain),
            evidence: EvidenceDigest([0x33; 32]),
        },
    })
}

fn first_group_amount_parts(receipt: &ReceiptV2) -> Vec<(i128, u8)> {
    receipt.charges()[0]
        .sums()
        .iter()
        .map(|sum| (sum.amount().mantissa(), sum.amount().scale()))
        .collect()
}

#[test]
fn private_accumulator_and_sealing_match_oracle_across_scales_and_orders() {
    let prev = Some(MandateId([0x10; 32]));
    let chain = [MandateId([0x22; 32]), MandateId([0x11; 32])];
    let (one_frame, one_hash) =
        oracle::encode_v2_frame(&oracle::one_sum_vector_input(Some([0x10; 32])));
    assert_eq!(one_frame.len(), 448);
    assert_eq!(
        oracle::to_lower_hex(&one_hash),
        "1b8438b30c21ad9b6240fd5246d76bacea48a01773fff35211acf741829f7caa"
    );

    let mut acc1 = ChargeAccumulator::new();
    acc1.stage_sum(
        MandateId([0x11; 32]),
        "USD",
        "resource.amount",
        Decimal::parse("000.0000000000000000000000000001").unwrap(),
    );
    let r1 = seal_fixture_permit(prev, &chain, acc1);
    assert_eq!(r1.encode(), one_frame);
    assert_eq!(r1.receipt_hash(), MandateId(one_hash));

    let (two_frame, two_hash) =
        oracle::encode_v2_frame(&oracle::two_sum_vector_input(Some([0x10; 32])));
    assert_eq!(two_frame.len(), 492);
    assert_eq!(
        oracle::to_lower_hex(&two_hash),
        "0e4c4175c89121db42aac906bca52d733d406cbf369a55a1198e8dce27d413e4"
    );

    // `Decimal::parse` already normalizes its scale. Only `Decimal::new` hands the accumulator
    // unequal representations of the same value.
    let parsed = |text| Decimal::parse(text).unwrap();
    let scaled = |mantissa, scale| Decimal::new(mantissa, scale).unwrap();
    let usd = |amount| ("USD", "resource.amount", amount);
    let eur = |amount| ("EUR", "resource.total", amount);
    for order in [
        [
            usd(parsed("0.0000000000000000000000000001")),
            eur(parsed("2.000")),
        ],
        [
            eur(parsed("02.0")),
            usd(parsed("00.0000000000000000000000000001")),
        ],
        [usd(scaled(1, 28)), eur(scaled(2000, 3))],
        [eur(scaled(2, 0)), usd(scaled(1, 28))],
    ] {
        let mut acc = ChargeAccumulator::new();
        for (u, f, amount) in order {
            acc.stage_sum(MandateId([0x11; 32]), u, f, amount);
        }
        let r = seal_fixture_permit(prev, &chain, acc);
        assert_eq!(r.encode(), two_frame);
        assert_eq!(r.receipt_hash(), MandateId(two_hash));
        let decoded = ReceiptV2::decode(&two_frame).unwrap();
        assert_eq!(decoded, r);
        assert_eq!(first_group_amount_parts(&r), [(20, 1), (1, 28)]);
        assert_eq!(first_group_amount_parts(&decoded), [(20, 1), (1, 28)]);
    }
    check_private_repeated_chain_ids();
}

/// P11 and P12: repeated IDs stay in the ordered chain and are charged once per distinct mandate.
fn check_private_repeated_chain_ids() {
    for (ids, pinned) in [
        (
            [0x22, 0x11, 0x22],
            "6af9b5e18d615227a0442470e5b615946c25dbc80177e32bec854500d3ec8d87",
        ),
        (
            [0x22, 0x22, 0x11],
            "33c7b31403c20afa27d92af0217ee21096630f4757473ba577cc15199d6f3e97",
        ),
    ] {
        let mut expected = oracle::two_sum_vector_input(None);
        expected.chain_ids = ids.map(|byte| [byte; 32]).to_vec();
        let (frame, hash) = oracle::encode_v2_frame(&expected);
        assert_eq!(frame.len(), 492);
        assert_eq!(oracle::to_lower_hex(&hash), pinned);

        let mut acc = ChargeAccumulator::new();
        for (u, f, d) in [
            ("USD", "resource.amount", "0.0000000000000000000000000001"),
            ("EUR", "resource.total", "2.0"),
        ] {
            acc.stage_sum(MandateId([0x11; 32]), u, f, Decimal::parse(d).unwrap());
        }
        let chain = ids.map(|byte| MandateId([byte; 32]));
        let r = seal_fixture_permit(None, &chain, acc);
        assert_eq!(r.chain_ids(), chain);
        let calls: Vec<_> = r
            .charges()
            .iter()
            .map(|group| (group.mandate_id(), group.calls()))
            .collect();
        assert_eq!(
            calls,
            [(MandateId([0x11; 32]), 1), (MandateId([0x22; 32]), 1)]
        );
        assert_eq!((r.encode(), r.receipt_hash()), (frame, MandateId(hash)));

        let mut cursor = ReceiptCursor::new();
        let view = cursor.append(ReceiptInput::V2(&r.encode())).unwrap();
        assert_eq!(view.as_v2(), Some(&r));
        cursor.verify_tip(Some(MandateId(hash))).unwrap();
    }
}

#[test]
fn private_accumulator_unequal_length_keys_and_group_orders() {
    let chain = [MandateId([0x22; 32]), MandateId([0x11; 32])];
    let mut unequal = oracle::one_sum_vector_input(None);
    unequal.charges[0].sums = vec![
        oracle::OracleSum::new("ALPHA", "resource.amount", "3.0"),
        oracle::OracleSum::new("ALPHA", "resource.z", "4.0"),
        oracle::OracleSum::new("USD", "resource.a", "5.0"),
    ];
    let (uq_frame, uq_hash) = oracle::encode_v2_frame(&unequal);
    assert_eq!(uq_frame.len(), 473);
    assert_eq!(
        oracle::to_lower_hex(&uq_hash),
        "9a3110a78293e2af787aa573f53815469c6ff94340ea998251bf6cca7b02942e"
    );
    let rows = [
        ("ALPHA", "resource.amount", "3.00"),
        ("ALPHA", "resource.z", "04.0"),
        ("USD", "resource.a", "5.000"),
    ];
    check_private_group_orders();
    for perm in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut acc = ChargeAccumulator::new();
        for i in perm {
            let (u, f, d) = rows[i];
            acc.stage_sum(MandateId([0x11; 32]), u, f, Decimal::parse(d).unwrap());
        }
        let r = seal_fixture_permit(None, &chain, acc);
        assert_eq!(r.encode(), uq_frame);
        assert_eq!(r.receipt_hash(), MandateId(uq_hash));
    }
}

/// Both groups carry their own sum, so a frame that loses one, swaps them or follows the chain or
/// staging order differs from the pinned bytes.
fn check_private_group_orders() {
    for (ids, pinned) in [
        (
            [0x22, 0x11],
            "78cc9d9fdfae83a38abf8e469a7bb67d02d1ec740567033932396bda43acab9e",
        ),
        (
            [0x11, 0x22],
            "138af9ba416f411194edce48687baa26690796e62fffa1bda89fbd3602a6794e",
        ),
    ] {
        let mut expected = oracle::one_sum_vector_input(None);
        expected.chain_ids = ids.map(|byte| [byte; 32]).to_vec();
        expected.charges[0].sums = vec![oracle::OracleSum::new("USD", "resource.amount", "1.0")];
        expected.charges[1].sums = vec![oracle::OracleSum::new("EUR", "resource.total", "2.0")];
        let (frame, hash) = oracle::encode_v2_frame(&expected);
        assert_eq!(frame.len(), 433);
        assert_eq!(oracle::to_lower_hex(&hash), pinned);

        let first = (MandateId([0x11; 32]), "USD", "resource.amount", "1.0");
        let second = (MandateId([0x22; 32]), "EUR", "resource.total", "2.0");
        for staged in [[first, second], [second, first]] {
            let mut acc = ChargeAccumulator::new();
            for (id, u, f, d) in staged {
                acc.stage_sum(id, u, f, Decimal::parse(d).unwrap());
            }
            let chain = ids.map(|byte| MandateId([byte; 32]));
            let r = seal_fixture_permit(None, &chain, acc);
            assert_eq!(r.charges()[0].mandate_id(), MandateId([0x11; 32]));
            assert_eq!(r.charges()[1].mandate_id(), MandateId([0x22; 32]));
            assert_eq!(r.encode(), frame);
            assert_eq!(r.receipt_hash(), MandateId(hash));
        }
    }
}

fn check_chain_count_conversion_case(
    prefix: Option<&[u8]>,
    good: &[u8],
    good_trailer: [u8; 32],
    offset: usize,
    expected_bad_hex: &str,
) {
    let (bad, bad_trailer) = patch_u64_rehash(good, offset, 4_294_967_296);
    assert_eq!(oracle::to_lower_hex(&bad_trailer), expected_bad_hex);
    let mut hook = TraceHook::default();
    let res = decode_v2_with_hook(&bad, &mut hook);
    #[cfg(target_pointer_width = "32")]
    let expected_err = {
        assert_eq!(
            hook.events,
            vec![Event::CountConv(CountSite::ChainIds, 4_294_967_296, None)]
        );
        ReceiptError::MalformedFraming(FramingError::LengthOverflow)
    };
    #[cfg(target_pointer_width = "64")]
    let expected_err = {
        assert_eq!(
            hook.events,
            vec![
                Event::CountConv(CountSite::ChainIds, 4_294_967_296, Some(4_294_967_296)),
                Event::MinSize(
                    CountSite::ChainIds,
                    4_294_967_296,
                    32,
                    Some(137_438_953_472)
                ),
            ]
        );
        ReceiptError::MalformedFraming(FramingError::Truncated)
    };
    assert_eq!(res, Err(expected_err));
    assert_cursor_refusal_and_recovery(prefix, &bad, good, expected_err, good_trailer);
}

struct CountConvSpec<'a> {
    prefix: Option<&'a [u8]>,
    good: &'a [u8],
    good_trailer: [u8; 32],
    site: CountSite,
    offset: usize,
    wire_count: u64,
    min_width: usize,
    expected_min_64: u64,
    expected_bad_hex: &'a str,
}

fn check_group_or_sum_count_conversion_case(spec: &CountConvSpec<'_>) {
    let (prefix, good, good_trailer, site, offset, wire_count, expected_bad_hex) = (
        spec.prefix,
        spec.good,
        spec.good_trailer,
        spec.site,
        spec.offset,
        spec.wire_count,
        spec.expected_bad_hex,
    );
    #[cfg(target_pointer_width = "64")]
    let (min_width, expected_min_64) = (spec.min_width, spec.expected_min_64);
    #[cfg(target_pointer_width = "32")]
    let _ = (spec.min_width, spec.expected_min_64);
    let mut ctrl = TraceHook::default();
    decode_v2_with_hook(good, &mut ctrl).unwrap();
    let cut = ctrl
        .events
        .iter()
        .position(|e| matches!(e, Event::CountConv(s, _, _) if *s == site))
        .unwrap();
    let prior = &ctrl.events[..cut];

    let (bad, bad_trailer) = patch_u64_rehash(good, offset, wire_count);
    assert_eq!(oracle::to_lower_hex(&bad_trailer), expected_bad_hex);
    let mut hook = TraceHook::default();
    let res = decode_v2_with_hook(&bad, &mut hook);

    #[cfg(target_pointer_width = "32")]
    let expected_err = {
        let mut expected = prior.to_vec();
        expected.push(Event::CountConv(site, wire_count, None));
        assert_eq!(hook.events, expected);
        ReceiptError::MalformedFraming(FramingError::LengthOverflow)
    };
    #[cfg(target_pointer_width = "64")]
    let expected_err = {
        let n = wire_count as usize;
        let mut expected = prior.to_vec();
        expected.push(Event::CountConv(site, wire_count, Some(n)));
        expected.push(Event::MinSize(
            site,
            n,
            min_width,
            Some(expected_min_64 as usize),
        ));
        assert_eq!(hook.events, expected);
        ReceiptError::MalformedFraming(FramingError::Truncated)
    };
    assert_eq!(res, Err(expected_err));
    assert_cursor_refusal_and_recovery(prefix, &bad, good, expected_err, good_trailer);
}

fn check_utf8_len_conversion_case(
    prefix: Option<&[u8]>,
    good: &[u8],
    good_trailer: [u8; 32],
    offset: usize,
    expected_bad_hex: &str,
) {
    let mut ctrl = TraceHook::default();
    decode_v2_with_hook(good, &mut ctrl).unwrap();
    let cut = ctrl
        .events
        .iter()
        .position(|e| matches!(e, Event::StrLen(StrField::Action, 0, _, _)))
        .unwrap();
    let prior = &ctrl.events[..cut];

    let (bad, bad_trailer) = patch_u64_rehash(good, offset, 4_294_967_305);
    assert_eq!(oracle::to_lower_hex(&bad_trailer), expected_bad_hex);
    let mut hook = TraceHook::default();
    let res = decode_v2_with_hook(&bad, &mut hook);

    #[cfg(target_pointer_width = "32")]
    let expected_err = {
        let mut expected = prior.to_vec();
        expected.push(Event::StrLen(StrField::Action, 0, 4_294_967_305, None));
        assert_eq!(hook.events, expected);
        ReceiptError::MalformedFraming(FramingError::LengthOverflow)
    };
    #[cfg(target_pointer_width = "64")]
    let expected_err = {
        let mut expected = prior.to_vec();
        expected.push(Event::StrLen(
            StrField::Action,
            0,
            4_294_967_305,
            Some(4_294_967_305),
        ));
        assert_eq!(hook.events, expected);
        ReceiptError::MalformedFraming(FramingError::Truncated)
    };
    assert_eq!(res, Err(expected_err));
    assert_cursor_refusal_and_recovery(prefix, &bad, good, expected_err, good_trailer);
}

#[test]
fn wire_count_conversion_and_recovery() {
    let (pg_gen, pg_gen_h) = oracle::encode_v2_frame(&oracle::empty_pre_gate_input(None));
    assert_eq!(pg_gen.len(), 153);
    assert_eq!(
        oracle::to_lower_hex(&pg_gen_h),
        "51961cc9efcc96c0e4b66ec20adf89d970abde17beed8d7e1e13b44ea9eb959e"
    );
    let (pg_link, pg_link_h) =
        oracle::encode_v2_frame(&oracle::empty_pre_gate_input(Some(pg_gen_h)));
    assert_eq!(pg_link.len(), 185);
    assert_eq!(
        oracle::to_lower_hex(&pg_link_h),
        "254d5f0096e1221c8ba38b441bd4f307c9c20c5a9c11978555d9dc8210f4243c"
    );
    check_chain_count_conversion_case(
        None,
        &pg_gen,
        pg_gen_h,
        21,
        "8c408f6233a2a0d52cf4ee18f94a48ac361ccf3e038d38876b9fe3483687eb8a",
    );
    check_chain_count_conversion_case(
        Some(&pg_gen),
        &pg_link,
        pg_link_h,
        53,
        "13ea2a5e584efee4bbdc562bd2086b846e52a836b376025cb153985b0d97470c",
    );

    let (two_gen, two_gen_h) = oracle::encode_v2_frame(&oracle::two_sum_vector_input(None));
    assert_eq!(two_gen.len(), 460);
    assert_eq!(
        oracle::to_lower_hex(&two_gen_h),
        "a9ab0b08c00737638d6bf2b39d12784df317c6f382f972d2e760f17eb6128a59"
    );
    let (one_link, one_link_h) =
        oracle::encode_v2_frame(&oracle::one_sum_vector_input(Some(two_gen_h)));
    assert_eq!(one_link.len(), 448);
    assert_eq!(
        oracle::to_lower_hex(&one_link_h),
        "8730918ccbd731ce5c47b49b4f4c836554f574268e04b2bca8cbff892a314930"
    );

    check_group_sum_and_utf8_conversions(&two_gen, two_gen_h, &one_link, one_link_h);
}

fn check_group_sum_and_utf8_conversions(
    two_gen: &[u8],
    two_gen_h: [u8; 32],
    one_link: &[u8],
    one_link_h: [u8; 32],
) {
    let specs = [
        CountConvSpec {
            prefix: None,
            good: two_gen,
            good_trailer: two_gen_h,
            site: CountSite::ChargeGroups,
            offset: 175,
            wire_count: 4_294_967_298,
            min_width: 48,
            expected_min_64: 206_158_430_304,
            expected_bad_hex: "de0b79a01d36afedbc511113eee53afd684c2e1da3719e8d6ac0233f7752e20f",
        },
        CountConvSpec {
            prefix: None,
            good: two_gen,
            good_trailer: two_gen_h,
            site: CountSite::GroupSums(0),
            offset: 223,
            wire_count: 4_294_967_298,
            min_width: 24,
            expected_min_64: 103_079_215_152,
            expected_bad_hex: "35b0624c09a606cb364159b1d1a6fa16c20474d0bffd135f9708c972e150b005",
        },
        CountConvSpec {
            prefix: Some(two_gen),
            good: one_link,
            good_trailer: one_link_h,
            site: CountSite::ChargeGroups,
            offset: 207,
            wire_count: 4_294_967_298,
            min_width: 48,
            expected_min_64: 206_158_430_304,
            expected_bad_hex: "f2b541a98c099063951f0e9fe9fb527d07dc603f3e0b19a7b53c0831f9722798",
        },
        CountConvSpec {
            prefix: Some(two_gen),
            good: one_link,
            good_trailer: one_link_h,
            site: CountSite::GroupSums(0),
            offset: 255,
            wire_count: 4_294_967_297,
            min_width: 24,
            expected_min_64: 103_079_215_128,
            expected_bad_hex: "b79efe777d2e1a50708b1e8e5b755f2d9c93c9e469b146864c050afb2a806450",
        },
    ];
    for spec in &specs {
        check_group_or_sum_count_conversion_case(spec);
    }

    check_utf8_len_conversion_case(
        None,
        two_gen,
        two_gen_h,
        123,
        "7c9ac8c2a46e33d7d2ff0f86d2ec818ac9884882e951580ca32d5ad7f0b1b0d1",
    );
    check_utf8_len_conversion_case(
        Some(two_gen),
        one_link,
        one_link_h,
        155,
        "38e46a9787315ee10289ddba53d7ad2e9a1711297c78a76a6b70496293e41407",
    );
}

#[test]
fn collection_reservation_traces() {
    let (gen, gen_h) = oracle::encode_v2_frame(&oracle::two_sum_vector_input(None));
    let mut ctrl = TraceHook::default();
    decode_v2_with_hook(&gen, &mut ctrl).unwrap();
    assert!(ctrl
        .events
        .contains(&Event::Reserve(CollKind::ChainIds, 0, 2)));
    assert!(ctrl
        .events
        .contains(&Event::Reserve(CollKind::RawGroups, 0, 2)));
    assert!(ctrl
        .events
        .contains(&Event::Reserve(CollKind::RawSums, 0, 2)));
    assert!(ctrl
        .events
        .contains(&Event::StrAlloc(StrField::Action, 0, 9)));

    // Collection pre-reservation bounds: floor(rem / width) + 1 -> Truncated, u64::MAX -> LengthOverflow
    let body_len = gen.len() - TRAILER_LEN;
    let cases = [
        (CountSite::ChainIds, CollKind::ChainIds, 21usize, 32usize),
        (
            CountSite::ChargeGroups,
            CollKind::RawGroups,
            175usize,
            48usize,
        ),
        (
            CountSite::GroupSums(0),
            CollKind::RawSums,
            223usize,
            24usize,
        ),
    ];
    for (site, kind, off, width) in cases {
        let rem = body_len - (off + 8);
        let exact_fit = rem / width;
        assert_eq!(
            preflight_count(&mut NoopHook, site, exact_fit as u64, width, rem),
            Ok(exact_fit)
        );
        let over = (exact_fit + 1) as u64;
        let cut = ctrl
            .events
            .iter()
            .position(|e| matches!(e, Event::CountConv(s, _, _) if *s == site))
            .unwrap();
        let (bad, _) = patch_u64_rehash(&gen, off, over);
        let mut hook = TraceHook::default();
        assert_eq!(
            decode_v2_with_hook(&bad, &mut hook),
            Err(ReceiptError::MalformedFraming(FramingError::Truncated))
        );
        assert_eq!(&hook.events[..cut], &ctrl.events[..cut]);
        assert!(!hook.events[cut..]
            .iter()
            .any(|e| matches!(e, Event::Reserve(k, _, _) if *k == kind)));
        assert_cursor_refusal_and_recovery(
            None,
            &bad,
            &gen,
            ReceiptError::MalformedFraming(FramingError::Truncated),
            gen_h,
        );

        let (ovf, _) = patch_u64_rehash(&gen, off, usize::MAX as u64);
        let mut hook2 = TraceHook::default();
        assert_eq!(
            decode_v2_with_hook(&ovf, &mut hook2),
            Err(ReceiptError::MalformedFraming(FramingError::LengthOverflow))
        );
        assert!(!hook2.events[cut..]
            .iter()
            .any(|e| matches!(e, Event::Reserve(k, _, _) if *k == kind)));
    }
}

#[test]
fn utf8_reader_capacity_and_copy_traces() {
    let (gen, gen_h) = oracle::encode_v2_frame(&oracle::two_sum_vector_input(None));
    let (link, link_h) = oracle::encode_v2_frame(&oracle::one_sum_vector_input(Some(gen_h)));
    let body_len = gen.len() - TRAILER_LEN;
    let mut ctrl = TraceHook::default();
    decode_v2_with_hook(&gen, &mut ctrl).unwrap();
    // UTF-8 string reader: truncated action payload (1 byte short) & invalid UTF-8 action
    let act_cut = ctrl
        .events
        .iter()
        .position(|e| matches!(e, Event::StrLen(StrField::Action, 0, _, _)))
        .unwrap();
    let (trunc_act, _) = oracle::rehash_body(&gen[..123 + 8 + 8]);
    let mut h_trunc = TraceHook::default();
    assert_eq!(
        decode_v2_with_hook(&trunc_act, &mut h_trunc),
        Err(ReceiptError::MalformedFraming(FramingError::Truncated))
    );
    assert_eq!(&h_trunc.events[..act_cut], &ctrl.events[..act_cut]);
    assert!(!h_trunc.events.iter().any(|e| matches!(
        e,
        Event::StrAlloc(StrField::Action, _, _) | Event::StrCopy(StrField::Action, _, _)
    )));
    assert_cursor_refusal_and_recovery(
        None,
        &trunc_act,
        &gen,
        ReceiptError::MalformedFraming(FramingError::Truncated),
        gen_h,
    );
    assert_cursor_refusal_and_recovery(
        Some(&gen),
        &trunc_act,
        &link,
        ReceiptError::MalformedFraming(FramingError::Truncated),
        link_h,
    );

    let mut bad_utf8_body = gen[..body_len].to_vec();
    bad_utf8_body[123 + 8..123 + 8 + 9].copy_from_slice(&[0xff; 9]);
    let (bad_utf8, _) = oracle::rehash_body(&bad_utf8_body);
    let mut h_utf8 = TraceHook::default();
    assert_eq!(
        decode_v2_with_hook(&bad_utf8, &mut h_utf8),
        Err(ReceiptError::MalformedFraming(FramingError::InvalidUtf8))
    );
    assert!(!h_utf8.events.iter().any(|e| matches!(
        e,
        Event::StrAlloc(StrField::Action, _, _) | Event::StrCopy(StrField::Action, _, _)
    )));
    assert_cursor_refusal_and_recovery(
        None,
        &bad_utf8,
        &gen,
        ReceiptError::MalformedFraming(FramingError::InvalidUtf8),
        gen_h,
    );
    assert_cursor_refusal_and_recovery(
        Some(&gen),
        &bad_utf8,
        &link,
        ReceiptError::MalformedFraming(FramingError::InvalidUtf8),
        link_h,
    );

    // The intact control comes last, so an early allocation is caught on the refused inputs above.
    let act_alloc = ctrl
        .events
        .iter()
        .position(|e| *e == Event::StrAlloc(StrField::Action, 0, 9))
        .unwrap();
    assert_eq!(
        ctrl.events.get(act_alloc + 1),
        Some(&Event::StrCopy(StrField::Action, 0, 9))
    );
}

fn assert_layout_bound<T>(site: LayoutSite) {
    let m = (isize::MAX as usize) / size_of::<T>();
    assert_eq!(NoopHook.layout::<T>(site, 0, m), Ok(()));
    assert_eq!(
        NoopHook.layout::<T>(site, 0, m + 1),
        Err(ReceiptError::MalformedFraming(FramingError::LengthOverflow))
    );
}

fn assert_preflight_layout_pair(
    site: CountSite,
    width: usize,
    m: usize,
    check_layout_fn: fn(usize) -> Result<(), ReceiptError>,
) {
    if let Some(m_bytes) = m.checked_mul(width) {
        assert_eq!(
            preflight_count(&mut NoopHook, site, m as u64, width, m_bytes),
            Ok(m)
        );
        assert_eq!(check_layout_fn(m), Ok(()));
        assert_eq!(
            preflight_count(&mut NoopHook, site, m as u64, width, m_bytes - 1),
            Err(ReceiptError::MalformedFraming(FramingError::Truncated))
        );
    } else {
        assert_eq!(
            preflight_count(&mut NoopHook, site, m as u64, width, usize::MAX),
            Err(ReceiptError::MalformedFraming(FramingError::LengthOverflow))
        );
    }
    match (m + 1).checked_mul(width) {
        Some(over_bytes) => {
            assert_eq!(
                preflight_count(&mut NoopHook, site, (m + 1) as u64, width, over_bytes),
                Ok(m + 1)
            );
            assert_eq!(
                check_layout_fn(m + 1),
                Err(ReceiptError::MalformedFraming(FramingError::LengthOverflow))
            );
            assert_eq!(
                preflight_count(&mut NoopHook, site, (m + 1) as u64, width, over_bytes - 1),
                Err(ReceiptError::MalformedFraming(FramingError::Truncated))
            );
        }
        None => {
            assert_eq!(
                preflight_count(&mut NoopHook, site, (m + 1) as u64, width, usize::MAX),
                Err(ReceiptError::MalformedFraming(FramingError::LengthOverflow))
            );
        }
    }
}

#[test]
fn destination_layout_boundaries_and_actual_decode_injection() {
    assert_layout_bound::<MandateId>(LayoutSite::ChainIds);
    assert_layout_bound::<RawGroup>(LayoutSite::RawGroups);
    assert_layout_bound::<MandateChargeGroup>(LayoutSite::TypedGroupsPre);
    assert_layout_bound::<MandateChargeGroup>(LayoutSite::ValidatedGroups);
    assert_layout_bound::<RawSum>(LayoutSite::RawSums);
    assert_layout_bound::<SumCharge>(LayoutSite::TypedSumsPre);
    assert_layout_bound::<SumCharge>(LayoutSite::ValidatedSums);
    assert_layout_bound::<u8>(LayoutSite::StrBytes(StrField::Action));

    let m_id = (isize::MAX as usize) / size_of::<MandateId>();
    let id_check: fn(usize) -> Result<(), ReceiptError> =
        |n| NoopHook.layout::<MandateId>(LayoutSite::ChainIds, 0, n);
    assert_preflight_layout_pair(CountSite::ChainIds, 32, m_id, id_check);
    let m_grp = ((isize::MAX as usize) / size_of::<RawGroup>())
        .min((isize::MAX as usize) / size_of::<MandateChargeGroup>());
    let grp_check: fn(usize) -> Result<(), ReceiptError> = |n| {
        NoopHook.layout::<RawGroup>(LayoutSite::RawGroups, 0, n)?;
        NoopHook.layout::<MandateChargeGroup>(LayoutSite::TypedGroupsPre, 0, n)
    };
    assert_preflight_layout_pair(CountSite::ChargeGroups, 48, m_grp, grp_check);
    let m_sum = ((isize::MAX as usize) / size_of::<RawSum>())
        .min((isize::MAX as usize) / size_of::<SumCharge>());
    let sum_check: fn(usize) -> Result<(), ReceiptError> = |n| {
        NoopHook.layout::<RawSum>(LayoutSite::RawSums, 0, n)?;
        NoopHook.layout::<SumCharge>(LayoutSite::TypedSumsPre, 0, n)
    };
    assert_preflight_layout_pair(CountSite::GroupSums(0), 24, m_sum, sum_check);

    check_actual_decode_layout_injection();
}

fn push_str_events(events: &mut Vec<Event>, field: StrField, occ: usize, len: usize) {
    events.push(Event::StrLen(field, occ, len as u64, Some(len)));
    events.push(Event::Layout(
        LayoutSite::StrBytes(field),
        occ,
        len,
        size_of::<u8>(),
        true,
    ));
    events.push(Event::StrAlloc(field, occ, len));
    events.push(Event::StrCopy(field, occ, len));
}

fn expected_one_sum_events() -> Vec<Event> {
    let mut events = vec![
        Event::CountConv(CountSite::ChainIds, 2, Some(2)),
        Event::MinSize(CountSite::ChainIds, 2, 32, Some(64)),
        Event::Layout(LayoutSite::ChainIds, 0, 2, size_of::<MandateId>(), true),
        Event::Reserve(CollKind::ChainIds, 0, 2),
    ];
    push_str_events(&mut events, StrField::ActorScheme, 0, 7);
    push_str_events(&mut events, StrField::ActorValue, 0, 7);
    push_str_events(&mut events, StrField::Action, 0, 9);
    push_str_events(&mut events, StrField::ResourceKind, 0, 4);
    push_str_events(&mut events, StrField::ResourceId, 0, 6);
    events.extend([
        Event::CountConv(CountSite::ChargeGroups, 2, Some(2)),
        Event::MinSize(CountSite::ChargeGroups, 2, 48, Some(96)),
        Event::Layout(LayoutSite::RawGroups, 0, 2, size_of::<RawGroup>(), true),
        Event::Layout(
            LayoutSite::TypedGroupsPre,
            0,
            2,
            size_of::<MandateChargeGroup>(),
            true,
        ),
        Event::Reserve(CollKind::RawGroups, 0, 2),
        Event::CountConv(CountSite::GroupSums(0), 1, Some(1)),
        Event::MinSize(CountSite::GroupSums(0), 1, 24, Some(24)),
        Event::Layout(LayoutSite::RawSums, 0, 1, size_of::<RawSum>(), true),
        Event::Layout(LayoutSite::TypedSumsPre, 0, 1, size_of::<SumCharge>(), true),
        Event::Reserve(CollKind::RawSums, 0, 1),
    ]);
    push_str_events(&mut events, StrField::SumUnit, 0, 3);
    push_str_events(&mut events, StrField::SumField, 0, 15);
    push_str_events(&mut events, StrField::SumDecimal, 0, 30);
    events.extend([
        Event::CountConv(CountSite::GroupSums(1), 0, Some(0)),
        Event::MinSize(CountSite::GroupSums(1), 0, 24, Some(0)),
        Event::Layout(LayoutSite::RawSums, 1, 0, size_of::<RawSum>(), true),
        Event::Layout(LayoutSite::TypedSumsPre, 1, 0, size_of::<SumCharge>(), true),
        Event::Reserve(CollKind::RawSums, 1, 0),
        Event::Layout(
            LayoutSite::ValidatedGroups,
            0,
            2,
            size_of::<MandateChargeGroup>(),
            true,
        ),
        Event::Reserve(CollKind::TypedGroups, 0, 2),
        Event::Layout(
            LayoutSite::ValidatedSums,
            0,
            1,
            size_of::<SumCharge>(),
            true,
        ),
        Event::Reserve(CollKind::TypedSums, 0, 1),
        Event::Layout(
            LayoutSite::ValidatedSums,
            1,
            0,
            size_of::<SumCharge>(),
            true,
        ),
        Event::Reserve(CollKind::TypedSums, 1, 0),
    ]);
    events
}

fn check_actual_decode_layout_injection() {
    let (frame, trailer) = oracle::encode_v2_frame(&oracle::one_sum_vector_input(None));
    let expected_events = expected_one_sum_events();
    let mut full = TraceHook::default();
    let ok_receipt = decode_v2_with_hook(&frame, &mut full).unwrap();
    assert_eq!(ok_receipt.receipt_hash(), MandateId(trailer));
    assert_eq!(ReceiptV2::decode(&frame), Ok(ok_receipt));

    // Inject before comparing the intact trace, so a bypassed or ignored check is caught by the
    // refusal it should have produced.
    let layout_sites: Vec<_> = expected_events
        .iter()
        .enumerate()
        .filter_map(|(idx, e)| match *e {
            Event::Layout(site, occ, n, sz, true) => Some((idx, site, occ, n, sz)),
            _ => None,
        })
        .collect();
    assert_eq!(layout_sites.len(), 18);

    for (cut, site, occ, n, sz) in layout_sites {
        let mut hook = TraceHook::with_layout_fail(site, occ);
        let mut cursor = ReceiptCursor::new();
        let decoded = decode_v2_with_hook(&frame, &mut hook);
        assert_eq!(
            decoded,
            Err(ReceiptError::MalformedFraming(FramingError::LengthOverflow))
        );
        let mut expected_prefix = expected_events[..cut].to_vec();
        expected_prefix.push(Event::Layout(site, occ, n, sz, false));
        assert_eq!(hook.events, expected_prefix);
        assert_eq!(
            cursor.append_v2_result(decoded),
            Err(ReceiptError::MalformedFraming(FramingError::LengthOverflow))
        );
        assert_eq!(cursor.last_hash(), None);
        assert_eq!(cursor.last_version(), None);
        let recovered = cursor.append(ReceiptInput::V2(&frame)).unwrap();
        assert_eq!(recovered.receipt_hash(), MandateId(trailer));
        cursor.verify_tip(Some(MandateId(trailer))).unwrap();
    }
    assert_eq!(full.events, expected_events);
}

//! The wire assignment of every version 2 refusal code, with its display name.

use super::super::fixture_types as handfest_core;
use handfest_core::receipt::RefusalCode;

// The test inputs specify the wire assignment. Never derive it from a receipt.
pub(crate) const REFUSAL_TABLE: [(u8, RefusalCode, &str); 47] = [
    (1, RefusalCode::PreGate, "PreGate"),
    (2, RefusalCode::InvalidMandate, "InvalidMandate"),
    (3, RefusalCode::EmptyChain, "EmptyChain"),
    (4, RefusalCode::InvalidTime, "InvalidTime"),
    (5, RefusalCode::InvalidRoot, "InvalidRoot"),
    (6, RefusalCode::InvalidProof, "InvalidProof"),
    (7, RefusalCode::Attenuation, "Attenuation"),
    (8, RefusalCode::ActorMismatch, "ActorMismatch"),
    (9, RefusalCode::RevokedMandate, "RevokedMandate"),
    (10, RefusalCode::RevokedKey, "RevokedKey"),
    (11, RefusalCode::InvalidAction, "InvalidAction"),
    (12, RefusalCode::InvalidResourceKind, "InvalidResourceKind"),
    (13, RefusalCode::InvalidResourceId, "InvalidResourceId"),
    (
        14,
        RefusalCode::ActionOutsideMandate,
        "ActionOutsideMandate",
    ),
    (
        15,
        RefusalCode::ResourceOutsideMandate,
        "ResourceOutsideMandate",
    ),
    (
        16,
        RefusalCode::MissingPredicateFact,
        "MissingPredicateFact",
    ),
    (
        17,
        RefusalCode::InvalidPredicateFactType,
        "InvalidPredicateFactType",
    ),
    (
        18,
        RefusalCode::InvalidPredicateTimestamp,
        "InvalidPredicateTimestamp",
    ),
    (19, RefusalCode::PredicateFailed, "PredicateFailed"),
    (20, RefusalCode::CallCounterOverflow, "CallCounterOverflow"),
    (21, RefusalCode::CallQuotaExhausted, "CallQuotaExhausted"),
    (22, RefusalCode::InvalidSumLimit, "InvalidSumLimit"),
    (23, RefusalCode::MissingSumFact, "MissingSumFact"),
    (24, RefusalCode::InvalidSumFactType, "InvalidSumFactType"),
    (25, RefusalCode::NegativeSumFact, "NegativeSumFact"),
    (26, RefusalCode::NegativePriorSum, "NegativePriorSum"),
    (27, RefusalCode::SumOverflow, "SumOverflow"),
    (28, RefusalCode::SumQuotaExceeded, "SumQuotaExceeded"),
    (29, RefusalCode::TrustPolicy, "TrustPolicy"),
    (
        30,
        RefusalCode::ProfileContextRequired,
        "ProfileContextRequired",
    ),
    (
        31,
        RefusalCode::ProfileUndeclaredAction,
        "ProfileUndeclaredAction",
    ),
    (
        32,
        RefusalCode::ProfileUndeclaredResourceKind,
        "ProfileUndeclaredResourceKind",
    ),
    (
        33,
        RefusalCode::ProfileIncompatibleActionResource,
        "ProfileIncompatibleActionResource",
    ),
    (
        34,
        RefusalCode::ProfileResourceOutOfScope,
        "ProfileResourceOutOfScope",
    ),
    (35, RefusalCode::ProfileFactMissing, "ProfileFactMissing"),
    (
        36,
        RefusalCode::ProfileDuplicateObservation,
        "ProfileDuplicateObservation",
    ),
    (
        37,
        RefusalCode::ProfileFactUnverified,
        "ProfileFactUnverified",
    ),
    (38, RefusalCode::ProfileFactUnknown, "ProfileFactUnknown"),
    (39, RefusalCode::ProfileFactProducer, "ProfileFactProducer"),
    (40, RefusalCode::ProfileFactProfile, "ProfileFactProfile"),
    (41, RefusalCode::ProfileFactResource, "ProfileFactResource"),
    (42, RefusalCode::ProfileFactValue, "ProfileFactValue"),
    (43, RefusalCode::ProfileFactType, "ProfileFactType"),
    (44, RefusalCode::ProfileFactUnit, "ProfileFactUnit"),
    (45, RefusalCode::ProfileFactFuture, "ProfileFactFuture"),
    (46, RefusalCode::ProfileFactStale, "ProfileFactStale"),
    (47, RefusalCode::ProfileFactConflict, "ProfileFactConflict"),
];

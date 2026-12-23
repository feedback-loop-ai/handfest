//! Integration test root for HF-107 verified evidence properties, assertion binding,
//! concurrency, and v1 compatibility.

#[expect(
    dead_code,
    reason = "the cutoff cases in this shared test fixture run in the CLI unit and integration targets"
)]
#[path = "verified_evidence/shared_fixtures.rs"]
mod shared_fixtures;

#[path = "verified_evidence/properties.rs"]
mod properties;

#[path = "verified_evidence/assertions.rs"]
mod assertions;

#[path = "verified_evidence/compatibility.rs"]
mod compatibility;

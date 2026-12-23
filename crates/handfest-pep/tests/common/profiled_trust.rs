//! The trust choices every profiled chain is tried under (HF-201 with HF-108).
//!
//! Included by path beside `profiled_chains.rs`. No choice may change how a profiled chain is
//! refused, so every suite runs all of them.

use std::fs;
use std::path::Path;

use serde_json::json;

use super::profiled_chains::{key, REQUEST};

/// Owner in the one rule of the trust policy, or no policy: unpinned, the key that signs every
/// root, and a key that signs nothing. Without a profile the first two permit [`REQUEST`].
pub(crate) const OWNERS: [Option<u8>; 3] = [None, Some(0), Some(9)];

/// A single-tenant policy whose one rule covers [`REQUEST`] and names only `owner`.
pub(crate) fn document(owner: u8) -> String {
    let [action, resource_kind, resource_id] = REQUEST;
    json!({
        "schema": "handfest.trust-policy/v1",
        "tenancy": "single",
        "rules": [{
            "resource_kind": resource_kind,
            "resource_pattern": resource_id,
            "actions": [action],
            "owners": [key(owner).key_id().to_string()],
            "require": [],
        }],
    })
    .to_string()
}

/// Options that make this choice at a command run in `dir`.
pub(crate) fn options(dir: &Path, owner: Option<u8>) -> Vec<&'static str> {
    let Some(owner) = owner else {
        return vec!["--unpinned"];
    };
    fs::write(dir.join("trust.json"), document(owner)).unwrap();
    vec!["--trust-policy", "trust.json"]
}

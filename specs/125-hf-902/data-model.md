# HF-902 data model

## State and constraints

The story adds no type, column or persisted state. It constrains existing values.

### Labels

| Rust value | Canonical text |
| --- | --- |
| `ActorKind::Human`, `Org`, `Agent`, `Service` | `human`, `org`, `agent`, `service` |
| `AssuranceLevel::LocalKey`, `CryptoWallet`, `Passkey`, `SubstantialEidas`, `QualifiedQes` | `local_key`, `crypto_wallet`, `passkey`, `substantial_eidas`, `qualified_qes` |

Both enums are closed. Matching is byte exact, with no trimming, case folding, alias or normalization. The nine spellings, their byte-exact matching, the canonical signature syntax and the order in which faulty fields are reported are all constraints to preserve; none is stored as state of its own.

### Signature text

| Rule | Constraint | Owner |
| --- | --- | --- |
| Canonical syntax | Non-empty, even byte length, bytes `0`–`9` and `a`–`f`. Classified as empty, odd length, then first invalid offset. | `validate_signature_hex` |
| Exact length | 128 characters for `ed25519` and `piv-ed25519`. Length is checked before digits. | `validate_lower_hex_exact` |
| Unbounded variable | Canonical syntax for `ssh-sk-ed25519`, `ssh-sk-p256` and `openpgp-ed25519`. | `validate_signature_hex` through `decode_lower_hex_vec` |
| Bounded variable | At most 16,710 bytes (`fido2-ed25519`) or 20,816 bytes (`webauthn-p256`). Empty, odd, over limit, then digits. | `validate_lower_hex_bounded` |

Syntax says nothing about authenticity.

### Signed envelope

`SignedMandate` and `SignedRevocation` carry `canonical_words`, `anchor_id`, `assurance`, `actor_kind`, `signer_key`, `valid_from`, `valid_until` and `signature_hex`. Unknown JSON members are refused. The v1 signing input is the act's domain prefix, then length-prefixed anchor ID, assurance, actor kind and signer key, the two big-endian `i64` timestamps and the length-prefixed words.

An evidence attachment is transient. It exists only on a result sealed with at least one verified property or claim, and only for such a result do the verifier postconditions read `signature_hex` again, after the labels. Evidence authentication and attachment always read it.

### Stored row

The `revocations` table holds `seq`, `prev_entry_hash`, `entry_hash`, `revocation_id` and the eight envelope values. `assurance`, `actor_kind` and `signature_hex` are `TEXT`. `entry_hash` covers the previous hash, the revocation ID and the stored strings as written, so a changed column text changes the hash. `seq` is contiguous and `revocation_id` and `entry_hash` are unique. The schema, journal mode and hash input are unchanged.

### Transitions

| From | Step | To |
| --- | --- | --- |
| Signed envelope text | Verifier call succeeds | `VerifiedRevocation`, then an optional ledger write |
| Verified value and signature text | `record_revocation` | One new row, the same row on an exact repeat, or an integrity refusal with rows and tip unchanged |
| Stored row | Load | `StoredRevocation` with legacy proof and signature text; structural integrity alone |
| Stored record | Reconstructed envelope and verifier call | Authenticated result, or a typed refusal |

### Transient test state

The drivers read `HF902_WRITE_DB` or `HF902_READ_DB` (public record), `HF902_PAIRS_WRITE_DB` or `HF902_PAIRS_READ_DB` (pairs) and `HF902_FIXTURE` (fixture path on a tree without it). A write path must not exist and a read path must exist. Setting both members of a pair is a test failure. With neither set, the test writes and reads inside its own temporary directory, so normal test runs exercise it. Each run prints its role and path, and the pair run prints all 20 revocation IDs and entry hashes before its first assertion. Databases and archive trees of the cross-revision runs stay in the ignored `.brokkr/state/hf902`, out of every diff and commit.

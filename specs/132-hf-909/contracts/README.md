# HF-909 contracts

## Interface

No public or production interface changes. The delivery appends to [`ssh_sk_tests.rs`](../../../crates/handfest-anchors/tests/ssh_sk_tests.rs). All names below are proposed and private to the test target.

| Item | Input | Output |
| --- | --- | --- |
| `make_signed_revocation` | Software key and a closure over `SshSigSpec`, like `make_signed_mandate` | A `SignedRevocation` with actor `Alice`, a synthetic target and a matching SSHSIG |
| `assert_revocation_counter_is_authenticated` | None | A valid revocation (flags `0x05`, counter 7) verifies. Changing only the encoded counter to 8 returns `Err(AnchorError::InvalidSignature(d))`, where `d` is the diagnostic from `verify_strict` over the changed signed data. |
| `has_strict_ssh_sk_revocation_entry` | Source text | `true` only if the unique `pub fn verify_revocation_ssh_sk_ed25519(` item equals the [pinned text](../data-model.md#new-revocation-text-fr-002-fr-005) without whitespace. A missing or duplicate declaration gives `false`. |
| `assert_revocation_mutant_refused` | Source and mutant | Returns only if the three assertions below hold |
| `ssh_sk_revocation_propagates_strict_verification_errors` | None | Runs the runtime assertion first, then the pin on the included source, then the three controls |

Each control is written as `let NAME = source.replace(..)` and passed to one helper, `assert_revocation_mutant_refused`. The helper asserts that the text changed, that the grant entry and the verifier extracted from the mutant equal those extracted from `source`, and that `has_strict_ssh_sk_revocation_entry` refuses the mutant. The comparison is relative to `source`, so only the revocation entry is shown to change and a grant-side defect does not fail this test through its controls.

| Control | Replacement in the revocation entry |
| --- | --- |
| `revocation_ordinary` | The verifier call after the revocation payload line calls `verify_sshsig_blob_ordinary`. |
| `revocation_early_bypass` | Before the revocation payload line, `anchor_id == "yubikey-ssh-sk"` returns `VerifiedRevocation::legacy` with the six proof fields. |
| `revocation_swallowed` | A `match` on the verifier result which, on an error with user presence set, keeps the unverified parse and continues. |

The exact replacement strings are the `r-ordinary`, `r-early` and `r-swallow` cases of the [quickstart script](../quickstart.md#setup). The script also adds the helper and import that only the build of `r-ordinary` needs.

### Production refusals relied on

| Stage, both acts | Refusal |
| --- | --- |
| Header | The existing typed error, such as `InvalidPublicKey` or `UnsupportedAssurance` |
| Hex decode, framing, namespace, key match, missing presence, strict signature | `AnchorError::InvalidSignature` with the stage's diagnostic |
| Evidence attachment | `AnchorError::EvidenceBinding` for an inconsistent envelope. It checks no signature. |

## Compatibility

- Existing tests, assertions, controls and test names stay byte for byte. One test is added.
- The new code goes at the end of the file, so line links in the HF-901 and HF-105 records keep pointing at the same lines.
- SSH-SK P-256 and WebAuthn test blocks, HF-107 evidence tests, fixtures, the lockfile and earlier specifications are untouched.
- The HF-901 early bypass and its replacement share the insert point, the `yubikey-ssh-sk` condition, the six proof fields and the return before any payload or verification. Only the constructor differs: a struct literal before HF-107, `VerifiedMandate::legacy` after it, because the evidence field is private. The trial `c5` records that the old form no longer builds.

### If another story merges first

| Story | Recheck |
| --- | --- |
| HF-110 | Base and parents, ledger test inventory, all gates |
| HF-910 | The same, plus whether the in-memory temporary file rule still applies. This checkout has no HF-910 brief. |
| HF-907 | Base and parents, approver test inventory, all gates |
| HF-904 | Base and parents, packaging checks, inventory, all gates |

For any of them, compare the three blobs listed in the [specification](../spec.md#assumptions). A change to `ssh_sk.rs` or `evidence.rs` reopens the derivation and every trial. A change to the test file reopens the trials and the inventory.

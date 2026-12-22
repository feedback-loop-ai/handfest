# HF-909 strict SSH-SK verification evidence

The existing guard on the grant path is sufficient, and it is unchanged. The revocation path of the same verifier had no equivalent guard: three defects passed the whole workspace suite. One test, `ssh_sk_revocation_propagates_strict_verification_errors`, closes that gap. Production code is correct and unchanged.

[Specification](../../specs/132-hf-909/spec.md) · [Trial commands](../../specs/132-hf-909/quickstart.md) · [HF-901 record](hf-901-ssh-sk-ed25519-fixture-evidence.md)

## Revisions

| Role | Revision |
| --- | --- |
| Joined baseline, merge of pull request #69 | `77b81c18d7a02b0979e6d5b4a2559ae901d36a36` |
| Its first parent, with HF-105 and HF-901. Inventory parent. | `552f6662922a54398e3e20124a4b0cbf60648f4e` |
| Its second parent, same tree as the baseline | `b2b17411e12abec256ae405cf1fbacb3ab8a1574` |
| Join commit that edited the guard, parents `d019384` and `552f666` | `234570655daa71d234218941154d032058cd1f66` |
| HF-107 line without HF-901. Inventory parent. | `d019384f8c525799eda24d2c3949e63fba760fce` |
| Approved plan, no code change since the baseline | `90233fcab799bca375ef178233d5758034fd3220` |

`b2b1741` already holds the joined tests, so it is not an independent parent for the inventory.

| Baseline file | Git blob |
| --- | --- |
| `crates/handfest-anchors/src/ssh_sk.rs` | `5b459ceaa7eff919b4ac59452d98dba2f9fffae7` |
| `crates/handfest-anchors/src/evidence.rs` | `078a063adcb28e72a3b76ec8693978b0d94ff374` |
| `crates/handfest-anchors/tests/ssh_sk_tests.rs` | `efc823be84195b9cbe05f1592392a8f7ec2100ef` |

Both production blobs are the same at `d019384`. The join changed no production text on this path. It changed only the test's expectation.

## What the contracts require

The obligations were derived and approved in the [data model](../../specs/132-hf-909/data-model.md#required-behavior-fr-001) before this delivery ran any comparison. Sources: [HF-901 contract](../../specs/124-hf-901/contracts/README.md#interface), [HF-901 record C5](hf-901-ssh-sk-ed25519-fixture-evidence.md#c5--strict-verification-and-error-propagation), [HF-107 matrix](../../specs/069-hf-107/contracts/README.md#matrix-for-both-grants-and-revocations), [HF-107 boundaries](../../specs/069-hf-107/contracts/README.md#compatibility-boundaries), [HF-107 wire](../../specs/069-hf-107/contracts/README.md#wire-ledger-and-source) and [HF-107 requirements](../../specs/069-hf-107/spec.md#functional-requirements).

| ID | Required on grants and revocations | Clause |
| --- | --- | --- |
| O1 | Check the act's header for scheme `ssh-sk-ed25519` and passkey rank, and return its refusal. | HF-107 matrix and boundaries |
| O2 | Decode the assertion from lowercase hex. Refuse malformed text before any trusted result exists. | HF-107 boundaries |
| O3 | Verify over the act's own payload. Both signing domains are preserved. | HF-107 wire, HF-901 contract |
| O4 | Give the decoded bytes, signer key and payload to the shared verifier and return its error at once. | HF-901 C5, HF-107 boundaries |
| O5 | The verifier parses SSHSIG under `handfest-v1-envelope`, matches the embedded key, requires user presence, builds the signed data from application, flags, counter and payload, verifies strictly and returns `InvalidSignature` on failure. | HF-107 matrix, HF-901 C5 |
| O6 | Claim user verification only when the signed bit `0x04` is set. | HF-107 matrix |
| O7 | The proof carries the six signed fields. | HF-107 FR-004 |
| O8 | Return the result through evidence attachment for this envelope, with presence verified and user verification never verified. | HF-107 FR-004 and matrix |
| O9 | No other success path and no alternate verifier. | HF-901 C5 |

Revocations differ only in O1 (revocation header) and O3 (revocation payload). HF-105 covers P-256. It requires the strict selector to keep passing by exact name and adds no Ed25519 behavior.

## The changed expectation, line by line

Pinned grant entry, `552f666` to the baseline: 7 lines removed, 5 added, 0 unexplained.

| Change | Line | Plain meaning | Reason |
| --- | --- | --- | --- |
| Removed | `let _parsed = verify_sshsig_blob(..)?;` | The verified assertion was thrown away. | O6 needs its flags |
| Added | `let parsed = verify_sshsig_blob(..)?;` | Same call, same arguments, same `?`. The result is kept. | O4 |
| Added | `let uv_claimed = (parsed.flags & 0x04) != 0;` | Read the user-verification bit from flags that passed verification. | O6 |
| Removed | two blank lines | Layout. The comparison ignores whitespace. | None needed |
| Removed | `Ok(VerifiedMandate {` and its closing `})` | Direct construction. The evidence field is now private. | HF-107 FR-009, evidence-free construction |
| Removed | `ast: header.ast,` | The act moves into the call below. | O8 |
| Removed | `proof,` | The proof moves into the call below. | O7 |
| Added | `crate::evidence::attach_authenticator_flags_mandate(` | Build the result through evidence attachment. | O8 |
| Added | `signed, header.ast, proof, false, uv_claimed,` | This envelope, its checked act, its six-field proof, never verified, claimed per the signed bit. | O6, O7, O8 |
| Added | `)` | The call's outcome is the function's outcome, errors included. | O9 |

The unchanged entry lines meet O1, O2, O3 and O7. The pinned verifier text is identical to `552f666` and meets O5. The function's production text is identical too.

The new revocation pin was taken from the approved, contract-derived text and only then compared with production. All 25 lines agreed.

| Pinned revocation lines | Plain meaning | Obligation |
| --- | --- | --- |
| Signature, 3 lines | Takes a signed revocation. Returns a verified one or a typed refusal. | O1 |
| `let header =` / `validate_revocation_header(..)?;` | Revocation header check for this scheme and rank. | O1 |
| `let sshsig_bytes =` / `decode_lower_hex_vec(..)..?;` | Decode the assertion or refuse. | O2 |
| `let payload = revocation_signing_payload(signed);` | The revocation payload, not the grant payload. | O3 |
| `let parsed = verify_sshsig_blob(..)?;` | Shared strict verifier. Its error is returned. | O4, O5 |
| `let uv_claimed = ..;` | Claim from the verified flags. | O6 |
| `attach_authenticator_flags_revocation(` / `signed,` / `header.ast,` | Result only through attachment, for this envelope and act. | O8 |
| `VerifiedAnchorProof {` to `},`, 8 lines | The six signed proof fields. | O7 |
| `false,` | User verification is never verified. | O8 |
| `uv_claimed,` | It is claimed per the signed bit. | O6 |
| `)` and `}` | The call's outcome is the only outcome. | O9 |

## The existing guard still works

Trials on copies of the approved plan's commit. Each ran the exact strict test with the guard printing its two comparisons. Except for `c5`, every copy built.

| Trial | Altered function | Entry matches | Verifier matches | Result |
| --- | --- | --- | --- | --- |
| `b0`, the `552f666` guard on the joined sources | none | no | yes | Fails at its first assertion, line 1205 |
| `c-original` | none | yes | yes | Passes |
| `c-normal`, `verify` for `verify_strict` | `verify_sshsig_blob` | yes | no | Fails at line 1481 |
| `c-suppressed`, `?` removed | `verify_sshsig_blob` | yes | no | Fails at line 1481 |
| `c-uv_early_ordinary`, ordinary verification for UP+UV | `verify_sshsig_blob` | yes | no | Fails at line 1481 |
| `c-entry_early_bypass`, the rewritten control | `verify_ssh_sk_ed25519` | no | yes | Fails at line 1481 |
| `c5`, the control as written before the join | `verify_ssh_sk_ed25519` | not run | not run | Does not build: `cannot construct VerifiedMandate with struct literal syntax due to private fields` |

Both `b0` comparison values come from a text comparison of the two revisions, because the old guard prints none. Line 1481 is `assert!(has_strict_ssh_sk_verification_path(source))`.

The rewritten control is the same bypass as the original. Insert point, `yubikey-ssh-sk` condition, six proof fields and the return before any payload or verification are unchanged. Only the constructor differs, because the old one no longer compiles.

## The revocation gap at the baseline

Each defect was placed in `verify_revocation_ssh_sk_ed25519` and the whole workspace suite ran with all features.

| Defect | Result before this change |
| --- | --- |
| None | Passes |
| `r-ordinary`, an ordinary-verification copy of the verifier | **Passes: uncaught** |
| `r-early`, success for one anchor ID before verification | **Passes: uncaught** |
| `r-swallow`, a bad signature accepted while missing presence is still refused | **Passes: uncaught** |
| `r-early-all`, unconditional success | Refused by `hf107_ssh_sk_ed25519_human_org_attributed_flags_binding_and_namespaces` (binding is `Err(Unattached)`, expected `Ok(())`) and by `hf107_revocation_adapters_refuse_header_text_and_packet` (undecodable packet accepted) |
| `r-swallow-all`, every verifier error discarded | Refused by `hf107_ssh_sk_ed25519_human_org_attributed_flags_binding_and_namespaces` (missing presence accepted) |

This is a gap in the tests. The production function meets every obligation, so it is not a security hold.

The new test closes the three uncaught cells. It first checks that a valid revocation verifies and that changing only its signed counter returns the exact `InvalidSignature` diagnostic. It then pins the entry and refuses the same three defects in memory.

## Results on the delivered revision

Pending. The trials, inventories and gates run on the commit that adds this section.

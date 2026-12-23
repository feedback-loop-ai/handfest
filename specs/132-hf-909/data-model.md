# HF-909 data model

## State and constraints

Nothing is persisted. The only state is the pinned text in the test and the evidence record.

### Required behavior (FR-001)

Sources: **901C** [HF-901 contract](../124-hf-901/contracts/README.md#interface), **901E** [HF-901 record C5](../../docs/research/hf-901-ssh-sk-ed25519-fixture-evidence.md#c5--strict-verification-and-error-propagation), **901P** [HF-901 plan](../124-hf-901/plan.md), **107M** [HF-107 matrix, `ssh-sk-ed25519` row](../069-hf-107/contracts/README.md#matrix-for-both-grants-and-revocations), **107B** [HF-107 compatibility boundaries](../069-hf-107/contracts/README.md#compatibility-boundaries), **107W** [HF-107 wire](../069-hf-107/contracts/README.md#wire-ledger-and-source), **107S** [HF-107 specification](../069-hf-107/spec.md#functional-requirements).

| ID | Obligation, for grants and revocations | Source |
| --- | --- | --- |
| O1 | Check the act's header first: scheme `ssh-sk-ed25519` and passkey rank. Return the refusal. | 107M, 107B |
| O2 | Decode the assertion from lowercase hex. Malformed text is refused before any trusted result exists. | 107B |
| O3 | Verify over the act's own payload: grant signing payload, or revocation signing payload. The two domains are preserved. | 107W, 901C |
| O4 | Pass the decoded bytes, the signer's key and that payload to the shared verifier, and return its error at once. | 901E, 107B |
| O5 | The verifier parses SSHSIG under `handfest-v1-envelope`, matches the embedded key, requires user presence, builds the signed data from application, flags, counter and payload, verifies strictly and propagates `InvalidSignature`. | 107M, 901E, 901P |
| O6 | Claim user verification only when signed bit `0x04` is set, otherwise absent. | 107M |
| O7 | The proof carries the six signed fields: anchor ID, assurance, signer key, actor kind and both validity bounds. | 107S exact-assertion binding |
| O8 | Return the result through evidence attachment bound to this envelope. Presence is verified. User verification is never verified. | 107S, 107M |
| O9 | There is no other success path and no alternate verifier. | 901E |

The revocation path differs only in O1 and O3.

HF-105 covers P-256 conformance. For this path it requires the strict selector to keep passing by exact name. It states no new Ed25519 behavior.

### Changed grant entry lines since `552f666` (FR-002)

| Change | Line of the pinned text | Plain meaning | Clause |
| --- | --- | --- | --- |
| Removed | `let _parsed = verify_sshsig_blob(&sshsig_bytes, &header.verifying_key, &payload)?;` | The verified assertion was thrown away. | O6 needs its flags |
| Removed | first blank line | Layout. The comparison ignores whitespace. | None needed |
| Added | `let parsed = verify_sshsig_blob(&sshsig_bytes, &header.verifying_key, &payload)?;` | Same call, same arguments, same `?`. The result is kept. | O4 |
| Added | `let uv_claimed = (parsed.flags & 0x04) != 0;` | Read the user-verification bit from the flags that passed verification. | O6 |
| Removed | second blank line | Layout. | None needed |
| Removed | `Ok(VerifiedMandate {` | Direct construction of the result. The evidence field is now private. | 107S evidence-free construction |
| Removed | `ast: header.ast,` | The act moves to the call below. | O8 |
| Removed | `proof,` | The proof moves to the call below. | O7 |
| Removed | `})` | Close of the removed construction. | 107S evidence-free construction |
| Added | `crate::evidence::attach_authenticator_flags_mandate(` | Build the result through evidence attachment. | O8 |
| Added | `signed, header.ast, proof, false, uv_claimed,` | This envelope, its validated act, the six-field proof, verification never verified, claim from the signed bit. | O7, O8, O6 |
| Added | `)` | The call's outcome is the function's outcome, errors included. | O9 |

The unchanged entry lines satisfy O1 (header), O2 (decode), O3 (`signing_payload`) and O7 (the proof block). The pinned verifier text has no difference from `552f666` and satisfies O5.

### New revocation text (FR-002, FR-005)

Write this from O1 to O9 and map it line by line. Compare it with production only afterwards.

```rust
pub fn verify_revocation_ssh_sk_ed25519(                                            //  1
    signed: &SignedRevocation,                                                      //  2
) -> Result<VerifiedRevocation, AnchorError> {                                      //  3
    let header =                                                                    //  4
        validate_revocation_header(signed, SSH_SK_ED25519_SCHEME, AssuranceLevel::Passkey)?; // 5
    let sshsig_bytes =                                                              //  6
        decode_lower_hex_vec(&signed.signature_hex).map_err(AnchorError::InvalidSignature)?; // 7
    let payload = revocation_signing_payload(signed);                               //  8
    let parsed = verify_sshsig_blob(&sshsig_bytes, &header.verifying_key, &payload)?; // 9
    let uv_claimed = (parsed.flags & 0x04) != 0;                                    // 10
    crate::evidence::attach_authenticator_flags_revocation(                         // 11
        signed,                                                                     // 12
        header.ast,                                                                 // 13
        VerifiedAnchorProof {                                                       // 14
            anchor_id: signed.anchor_id.clone(),                                    // 15
            assurance: header.assurance,                                            // 16
            signer_key: header.signer_key,                                          // 17
            actor_kind: header.actor_kind,                                          // 18
            valid_from: signed.valid_from,                                          // 19
            valid_until: signed.valid_until,                                        // 20
        },                                                                          // 21
        false,                                                                      // 22
        uv_claimed,                                                                 // 23
    )                                                                               // 24
}                                                                                   // 25
```

The line numbers are reading aids and are not part of the pinned constant.

| Lines | Meaning | Clause |
| --- | --- | --- |
| 1 to 3 | Takes a signed revocation and returns a verified one or a typed refusal. | O1, 107M |
| 4, 5 | Revocation header check for this scheme and passkey rank, refusal returned. | O1 |
| 6, 7 | Decode the assertion, refusal returned. | O2 |
| 8 | Revocation payload, not the grant payload. | O3 |
| 9 | Strict shared verifier, error returned by `?`. | O4, O5 |
| 10 | Claim from the verified flags. | O6 |
| 11 | Result only through attachment. | O8 |
| 12, 13 | This envelope and its validated act. | O8 |
| 14 to 21 | The six signed proof fields. | O7 |
| 22 | User verification never verified. | O8 |
| 23 | User verification claimed per the signed bit. | O6 |
| 24, 25 | The call's outcome is the only outcome. | O9 |

### Trial record

Each trial stores the source revision, case name, the diff of the copy, the command, exit status, failing test names with message, and the paired unaltered result. A build failure is recorded as a build failure and never counted as a refusal.

The matrix (SC-003), with predicted failing checks. "Mandate" and "revocation" are the two `..._propagates_strict_verification_errors` tests.

| Act | Ordinary verification | Early success | Discarded error |
| --- | --- | --- | --- |
| Grant | `normal` in the verifier, `g-ordinary` in the entry: mandate | `entry_early_bypass`: mandate | `suppressed` in the verifier, `g-swallow` in the entry: mandate |
| Revocation | `normal` in the verifier: mandate. `r-ordinary` in the entry: revocation (new) | `r-early`: revocation (new) | `suppressed` in the verifier: mandate. `r-swallow` in the entry: revocation (new) |

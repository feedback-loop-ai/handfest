# HF-902 contracts

## Interface

No signature, type, command or option is added or changed. The delivery pins these existing contracts.

### Label codecs

| Consumer | Input | Output | Refusal |
| --- | --- | --- | --- |
| `handfest_core::envelope::parse_actor_kind`, `parse_assurance` | Text | `Some(value)` for an exact label | `None` |
| `handfest_anchors::parse_actor_kind`, `parse_assurance`, every envelope verifier, the two postcondition functions and the two evidence attachment functions | Envelope field | Typed value | `AnchorError::InvalidActorKind(raw)`, `AnchorError::InvalidAssurance(raw)` |
| Ledger row load | Stored column | Typed value in the legacy proof | `LedgerError::Integrity("unknown revocation actor_kind '<raw>'")`, `LedgerError::Integrity("unknown revocation assurance '<raw>'")` |
| `handfest revoke --by-kind` | Process argument | Actor kind of the signed revocation | Failure exit, stderr `error: invalid --by-kind: unknown actor kind '<raw>'`, no stdout, output file or ledger |

### Signature text

| Consumer | Refusal |
| --- | --- |
| Core syntax check | `SignatureHexError::Empty`, `OddLength { bytes }`, `InvalidDigit { offset }` |
| Ledger write and load | `LedgerError::Integrity("invalid revocation signature_hex: expected non-empty even lowercase hex")` |
| Core evidence views, grant and revocation | `EvidenceBindingError::InvalidSignatureHex(cause)`, where the cause is the core refusal above. Anchors report it as `AnchorError::EvidenceBinding`. Existing HF-107 tests pin both. |
| Exact-length decoders | `AnchorError::InvalidSignature` with `expected 128 lowercase hex chars, got N` or `expected lowercase hexadecimal digits only` |
| Variable-length decoders | `AnchorError::InvalidSignature` with `expected non-empty lowercase hex string`, `expected even-length lowercase hex string, got N chars` or `expected lowercase hexadecimal digits only` |
| Bounded decoders, over limit | `AnchorError::InvalidSignature` with `hex payload length A bytes exceeds maximum M bytes` |
| At the limit | The decoder passes the text on. An all-zero payload then fails as `unsupported FIDO2 assertion envelope version 0` or `unsupported WebAuthn assertion envelope version 0`. |
| Signing functions, empty signer output | `AnchorError::InvalidSignature("signer returned empty signature")` |

### Check order

Where several fields are faulty, the first one listed is reported. "Signature" means reading the signature text and then verifying it.

| Boundary | Order |
| --- | --- |
| Direct envelope verification, both acts | After canonical words and proof shape: actor kind, assurance, signer key, signature. Each scheme verifier reads the signature itself, after the shared envelope checks. |
| Registry verification (`AnchorRegistry`), both acts | Signer key syntax and scheme support, then the direct order |
| Verifier postconditions (`verify_verifier_postconditions`, `verify_revocation_verifier_postconditions`) | Signer key (it parses, the proof matches it, and the proof matches the key the canonical words name), actor kind, assurance |
| Evidence attachment (`attach_mandate_evidence`, `attach_revocation_evidence`) | Signer key syntax, actor kind, assurance, signature text |
| Evidence binding (`authenticate_mandate_evidence`, `authenticate_revocation_evidence`, and the postconditions of a result with an attachment) | Assurance, then signature text. Authentication always reads the text; the postconditions read it only for a result that carries an attachment. |
| Ledger row load | After the row's chain, identity and words checks: assurance, actor kind, signer key, signature text, entry hash |
| Ledger write | Proof validation, then signature text |
| Exact-length decoder | Length, then digits |
| Bounded decoder | Empty, odd length, limit, digits |
| Canonical syntax check | Empty, odd length, first invalid byte |

Empty text has even length, so the order of the empty and odd-length checks has no observable effect.

### Trust boundary

| Step | Establishes |
| --- | --- |
| Accepted label or signature syntax | Spelling |
| Loaded row and consistent chain | Stored data integrity |
| Successful verifier call | The signature over that envelope under that verifier |

A decoded row has no evidence attachment, and each of the six evidence requirements inspects as absent. Verifier and registry selection for stored records is HF-903 work.

## Compatibility

The v1 signing input of both acts, label spellings, envelope JSON codecs, public encoding functions, row layout, revocation IDs, entry hashes and duplicate and conflict outcomes are unchanged, because shipping sources and manifests are unchanged. Existing databases need no migration and there is nothing to roll back in persisted data.

The evidence covers these pairs. The first two are required by the clarified requirements and the third is the added control.

| Writer and reader | Record set |
| --- | --- |
| Prepared revision and candidate, both directions | Public signed record; duplicate and conflict outcomes on a copy |
| Prepared revision and candidate, both directions | 20 actor and assurance pairs with placeholder signature text, encoding evidence alone |
| `f49a673` and candidate, both directions | Public signed record, so `human` and `local_key` alone. No run of this delivery compares the other seven spellings with that revision; the baseline records earlier codec probes of all nine. |

Accepted text such as `00` remains storable by the ledger although every scheme refuses it at verification. That difference between syntax and scheme rules is existing behavior and is preserved.

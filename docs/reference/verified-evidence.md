# Verified evidence for grants and revocations

Handfest v0.1 separates identity, a human signature, a qualified human signature, an organizational seal, user presence (UP) and user verification (UV). Each report applies to one exact assertion on one act. Re-verifying a signed grant or revocation is the way to recover evidence after loading v1 data.

## 1. Reading a signed act

Both `SignedMandate` and `SignedRevocation` accept an object with exactly eight named fields or an eight-element array in declaration order. The order is `canonical_words`, `anchor_id`, `assurance`, `actor_kind`, `signer_key`, `valid_from`, `valid_until`, `signature_hex`. Serialization emits the named object. An added `evidence` member fails with the serde `unknown field` diagnostic listing the eight allowed fields.

In both JSON forms, strings survive a decode and re-encode literally. This includes malformed signer and assertion strings, `LOCAL_KEY` for assurance and `robot` for actor kind. On otherwise valid Ed25519 examples the direct verifier and default registry refuse those last two values individually with `AnchorError::InvalidAssurance("LOCAL_KEY")` and `AnchorError::InvalidActorKind("robot")`. Valid assurance spellings include `local_key`, `crypto_wallet`, `passkey`, `substantial_eidas` and `qualified_qes`. A scheme can still reject a canonical value with `AnchorError::UnsupportedAssurance`.

`AnchorVerifier::verify` checks grants and `AnchorVerifier::verify_revocation` checks revocations. Verification checks the typed KeyId and scheme, actor, supported assurance, times, canonical words, lowercase hex, binary framing and scheme signature. A signed label alone establishes none of the six properties.

The [shared v1 writer](../../crates/handfest-core/src/envelope.rs) starts a grant with `handfest-v1-envelope\0` and a revocation with `handfest-v1-revoke\0`. It writes `anchor_id`, `assurance`, `actor_kind`, `signer_key`, the two signed 64-bit times in order and finally `canonical_words`. Each string carries an unsigned 64-bit UTF-8 byte length. All integers use big-endian order. The public raw builders preserve the supplied strings.

## 2. What the shipping verifiers establish

The table applies to human and organization actors on both acts. All seven schemes report `Absent` for `Identity`, `HumanSignature`, `QualifiedHumanSignature` and `OrganizationalSeal`. PIV and OpenPGP leave PIN use and touch unobserved.

| KeyId scheme | Accepted assurance | Checks in addition to the v1 header and act | UP | UV |
| --- | --- | --- | --- | --- |
| `ed25519` | `local_key` | Strict Ed25519, 64-byte signature over the act payload | Absent | Absent |
| `piv-ed25519` | `passkey` | Ed25519 verification of the 64-byte signature under the PIV scheme | Absent | Absent |
| `openpgp-ed25519` | `passkey` | One detached v4 binary-document signature packet, tag 2, EdDSA algorithm 22, SHA-256 or SHA-512 digest rules and strict Ed25519 verification | Absent | Absent |
| `fido2-ed25519` | `passkey` | Length-prefixed assertion, RP hash, UP and strict Ed25519 verification over authenticator data and the payload hash | Verified | ClaimedOnly if set, otherwise Absent |
| `ssh-sk-ed25519` | `passkey` | SSHSIG v1, embedded Ed25519 key, signed application, UP and Ed25519 signature. Both grants and revocations use namespace `handfest-v1-envelope` | Verified | ClaimedOnly if set, otherwise Absent |
| `ssh-sk-p256` | `passkey` | SSHSIG v1, embedded P-256 point, signed application, UP and P-256 signature. Grants use `handfest-v1-envelope` and revocations use `handfest-v1-revoke` | Verified | ClaimedOnly if set, otherwise Absent |
| `webauthn-p256` | `passkey` | P-256 signature, RP hash, client data, act challenge, origin and both flags. Touch alone fails | Verified | Verified |

**FIDO2 grants and revocations.** On each act the [verifier](../../crates/handfest-anchors/src/fido2.rs) caps the assertion at 16,710 decoded bytes (33,420 hex characters) before binary parsing. It requires the first 32 signed authenticator-data bytes to equal SHA-256 of the UTF-8 RP ID supplied in the assertion. This comparison provides no independent deployment RP pin.

**SSH grants and revocations.** The [Ed25519](../../crates/handfest-anchors/src/ssh_sk.rs) and [P-256](../../crates/handfest-anchors/src/ssh_sk_p256.rs) verifiers compare the actual embedded key bytes or P-256 point to the signer KeyId checked against `FROM` or `BY`. Both read the application from the assertion's public-key blob, require the `ssh:` prefix and authenticate its SHA-256 hash with the flags, counter and message commitment. The KeyId carries no application pin. Each local signing helper separately compares the returned application to the one in its loaded public key, even when the keys match.

**WebAuthn grants and revocations.** The [binary codec](../../crates/handfest-anchors/src/webauthn_p256.rs) allows 20,816 decoded bytes (41,632 hex characters) before parsing. A version byte precedes four fields, each with a big-endian unsigned 16-bit byte length. RP ID, authenticator data, client data JSON and DER signature have maxima of 255, 16,384, 4,096 and 72 bytes respectively. No trailing bytes are allowed. The verifier checks the RP ID hash, `webauthn.get`, the challenge derived from the act prefix and payload, and the origin. Default policy derives `https://<rp_id>` from the assertion's RP ID. Pinned mode requires the configured RP ID and origin exactly.

### Consumers and binding

* **Legacy callers** use `authorize`, `authorize_with_revocations` and `handfest verify` with the original v1 rulings, receipts, hashes and cutoffs. `SqliteLedger` makes the same rulings and records them as v2 receipts. `authorize`, `authorize_with_revocations` and the `SqliteLedger` methods that take no [trust policy](trust-policy.md) establish no owner binding and no evidence requirement. A caller that enforces against stored revocations must attach an authenticator to its `SqliteLedger`, or the ledger refuses as soon as it holds one ([HF-903](revocation-authentication.md)). An existing v1 ledger needs `handfest transition-ledger` before any write, and its stored v1 receipts stay readable. When the same revocation is supplied more than once, the copy with the earliest cutoff decides and keeps its own evidence. Equal cutoffs keep the first copy. The ledger rejects mismatched attached revocations on write. Reopened v1 rows have no attachment. Fresh verification of the stored signatures recovers evidence in memory.
* **Evidence readers** call `inspect` and `satisfies` and handle binding errors from both. Only `Verified` gives `Satisfied`. Both `ClaimedOnly { source }` and `Absent` give `Unsatisfied`. An ordinary or qualified human signature satisfies `HumanSignature`. Only a qualified one satisfies `QualifiedHumanSignature`. Identity, UP and UV never satisfy either signature requirement or a seal.
* **Binding checks** use `check_mandate_binding` or `check_revocation_binding` with a checked view of the original signed act. The first three schemes return unattached results. All inquiries then report absence and the explicit binding check returns `Unattached`. The last four schemes attach evidence. Their own view succeeds. A different valid assertion on the same payload gives `WrongEnvelope`.

The private binding is SHA-256 over `handfest-v1-verified-evidence\0`, the length-prefixed v1 signing payload and the length-prefixed exact ASCII bytes of `signature_hex`. Lengths are unsigned 64-bit big-endian byte counts. Cloning preserves attachments. Attached values have opaque debug output. Structural equality still compares only the AST and proof. Use the binding checks for assertion identity.

To require evidence for an action on a resource, name it in a [trust policy](trust-policy.md#evidence-and-the-shipping-schemes). The policy also refuses any chain with a grant whose attached evidence does not bind to it.

## 3. What remains external

The UP bit is `0x01` and the UV bit is `0x04`. For FIDO2 and both SSH schemes, UV is optional. When signed and set its source is `ClaimSource::SignedAuthenticatorFlag { signer_key, anchor_id }`. WebAuthn requires and checks both bits. Software fixtures can sign `0x05` without any human gesture. Relying on those flags requires trustworthy device enrollment, signer-key selection, local helpers, presentation of the actual act and the intended device policy for user interaction. Handfest cannot establish those facts from the bits alone.

### Qualified electronic signatures

Under [eIDAS, Articles 3(12) and 26](https://eur-lex.europa.eu/eli/reg/2014/910) and the [definition reproduced in C-302/23, paragraph 5](https://eur-lex.europa.eu/legal-content/en/TXT/?uri=CELEX%3A62023CJ0302), a qualified electronic signature requires all three conditions.

1. The signature is an advanced electronic signature. It links uniquely to the signer, enables identification, uses creation data the signer can control exclusively with high confidence and exposes later changes to the signed data.
2. A qualified electronic signature creation device creates the signature.
3. A qualified certificate for electronic signatures supports it.

These are outside the v0.1 verifiers' conclusions. External checks include identity proofing, issuer trust, certificate qualification and status, trusted lists, qualified devices, hardware or vendor attestation and legal assessment. A verified flag or `qualified_qes` label alone supplies none of that validation. An organizational seal is a separate property.

## 4. Source Migrations & Typed Downstream Examples (FR-009)

> **Versioning note:** Rust crate SemVer and release-numbering choices for these additive/source-migrating API changes are left to the release owner.

Existing callers that only call `verify_ed25519`, `verify_chain`, `authorize`, or `handfest verify` continue to work without wire changes. `SqliteLedger::open` refuses an existing v1 ledger until `handfest transition-ledger` has run, and then records v2 receipts. A caller that decides, denies early, loads revocations, replays an [identified call](operations.md) or checks for fresh authority on a ledger with stored revocations must also attach an authenticator with `with_revocation_authenticator` (HF-903). `SqliteLedger::upgrade` takes the authenticator as its argument. Recording and structural reads need none. Downstream Rust callers that construct `VerifiedMandate` / `VerifiedRevocation` directly or match exhaustively on `AnchorError`, `ClientError`, or `LedgerError` migrate as shown below.

### Legacy Constructor Migration

`VerifiedMandate` and `VerifiedRevocation` now carry a private evidence attachment field; construct unattached legacy values via `VerifiedMandate::legacy` and `VerifiedRevocation::legacy`:

<!-- hf107-example: constructor -->
```rust
fn build_legacy_mandate(
    ast: handfest_core::ast::HandfestAst,
    proof: handfest_core::gate::VerifiedAnchorProof,
) -> handfest_core::gate::VerifiedMandate {
    handfest_core::gate::VerifiedMandate::legacy(ast, proof)
}
```
<!-- /hf107-example: constructor -->

### Evidence Producer Example (`handfest-anchors`)

Verifying the primary `Ed25519` signature authenticates only the signed act; it does not establish `Identity`. An evidence-aware producer attaches `Identity` only after an independent identity premise (such as a pinned issuer statement or attestation) has been authenticated for that exact subject and act. The callback receives the exact envelope so the premise can be bound to it, checks the independently authenticated subject equals the signed `FROM`, and only then seals the token with `attach_mandate_evidence`:

<!-- hf107-example: producer -->
```rust
fn produce_identity_mandate<F>(
    signed: &handfest_anchors::SignedMandate,
    authenticate_identity_premise: F,
) -> Result<handfest_core::gate::VerifiedMandate, handfest_anchors::AnchorError>
where
    F: FnOnce(
        &handfest_anchors::SignedMandate,
        &handfest_core::ast::ActorDecl,
    ) -> Result<handfest_core::ast::ActorDecl, handfest_anchors::AnchorError>,
{
    let token = handfest_anchors::authenticate_mandate_evidence(signed, |envelope| {
        let legacy = handfest_anchors::verify_ed25519(envelope)?;
        let subject = legacy.ast.from();
        let premise_subject = authenticate_identity_premise(envelope, subject)?;
        if &premise_subject != subject {
            return Err(handfest_anchors::AnchorError::InvalidSignature(
                "identity premise does not authenticate this subject and act".to_string(),
            ));
        }
        let verified = handfest_core::evidence::VerifiedProperties {
            identity: Some(premise_subject),
            ..handfest_core::evidence::VerifiedProperties::default()
        };
        Ok((
            legacy,
            verified,
            handfest_core::evidence::AuthenticatedClaims::default(),
        ))
    })?;
    handfest_anchors::attach_mandate_evidence(signed, token)
}
```
<!-- /hf107-example: producer -->

### Exhaustive Result Pattern Migration

`VerifiedMandate` and `VerifiedRevocation` now own a private evidence attachment field. An existing exhaustive two-field destructuring pattern fails because the private `evidence` field cannot be named. Retain `ast` and `proof` with a rest pattern, or read the public fields directly:

<!-- hf107-example: destructuring -->
```rust
fn read_grant_fields(input: &handfest_core::gate::VerifiedMandate) {
    let handfest_core::gate::VerifiedMandate { ast, proof, .. } = input;
    let _ = (ast, proof);
}

fn read_revocation_fields(input: &handfest_core::revocation::VerifiedRevocation) {
    let handfest_core::revocation::VerifiedRevocation { ast, proof, .. } = input;
    let _ = (ast, proof);
}
```
<!-- /hf107-example: destructuring -->

The equivalent direct field access (`input.ast`, `input.proof`) also remains available. Attached evidence is not exposed by the pattern; use `inspect`/`satisfies` and the binding checks instead.

### Evidence Reader Example (`handfest-core`)

Evidence-aware consumers query `inspect` and `satisfies` without assuming any specific cryptographic scheme:

<!-- hf107-example: reader -->
```rust
fn read_mandate_evidence(
    verified: &handfest_core::gate::VerifiedMandate,
) -> Result<
    (
        handfest_core::evidence::EvidenceStatus,
        handfest_core::evidence::EvidenceDecision,
    ),
    handfest_core::evidence::EvidenceBindingError,
> {
    let status = verified.inspect(handfest_core::evidence::EvidenceRequirement::UserPresence)?;
    let decision =
        verified.satisfies(handfest_core::evidence::EvidenceRequirement::UserPresence)?;
    Ok((status, decision))
}
```
<!-- /hf107-example: reader -->

### Exhaustive `AnchorError` Handling

Add the `AnchorError::EvidenceBinding(err)` arm to exhaustive matches on `handfest_anchors::AnchorError`:

<!-- hf107-example: anchor-error -->
```rust
fn classify_anchor_error(err: &handfest_anchors::AnchorError) -> &'static str {
    match err {
        handfest_anchors::AnchorError::InvalidSecretKey(_) => "invalid_secret_key",
        handfest_anchors::AnchorError::InvalidPublicKey(_) => "invalid_public_key",
        handfest_anchors::AnchorError::InvalidSignature(_) => "invalid_signature",
        handfest_anchors::AnchorError::InvalidConfig(_) => "invalid_config",
        handfest_anchors::AnchorError::NonCanonicalMandate(_) => "non_canonical_mandate",
        handfest_anchors::AnchorError::NonCanonicalRevocation(_) => "non_canonical_revocation",
        handfest_anchors::AnchorError::SignerMismatch { .. } => "signer_mismatch",
        handfest_anchors::AnchorError::ProofSignerMismatch { .. } => "proof_signer_mismatch",
        handfest_anchors::AnchorError::ActorKindMismatch { .. } => "actor_kind_mismatch",
        handfest_anchors::AnchorError::ProofActorKindMismatch { .. } => "proof_actor_kind_mismatch",
        handfest_anchors::AnchorError::InvalidActorKind(_) => "invalid_actor_kind",
        handfest_anchors::AnchorError::InvalidAssurance(_) => "invalid_assurance",
        handfest_anchors::AnchorError::UnsupportedAssurance { .. } => "unsupported_assurance",
        handfest_anchors::AnchorError::InvalidAnchorId(_) => "invalid_anchor_id",
        handfest_anchors::AnchorError::InvalidTimestamp(_) => "invalid_timestamp",
        handfest_anchors::AnchorError::InvalidValidityWindow { .. } => "invalid_validity_window",
        handfest_anchors::AnchorError::ValidityWindowMismatch { .. } => "validity_window_mismatch",
        handfest_anchors::AnchorError::KeyIdMismatch { .. } => "key_id_mismatch",
        handfest_anchors::AnchorError::UnsupportedKeyScheme(_) => "unsupported_key_scheme",
        handfest_anchors::AnchorError::EmptyChain => "empty_chain",
        handfest_anchors::AnchorError::ChainHop { .. } => "chain_hop",
        handfest_anchors::AnchorError::CommandIo { .. } => "command_io",
        handfest_anchors::AnchorError::CommandFailed { .. } => "command_failed",
        handfest_anchors::AnchorError::InvalidCredential(_) => "invalid_credential",
        handfest_anchors::AnchorError::SignerRefused { .. } => "signer_refused",
        handfest_anchors::AnchorError::EvidenceBinding(_) => "evidence_binding",
    }
}
```
<!-- /hf107-example: anchor-error -->

### Exhaustive `ClientError` Handling (`handfest-approver`)

Add the `ClientError::EvidenceBinding(err)` arm to exhaustive matches on `handfest_approver::client::ClientError` (which preserves the `"returned signed mandate failed verification: "` display prefix and exposes the `EvidenceBindingError` as `Error::source`):

<!-- hf107-example: client-error -->
```rust
fn classify_client_error(err: &handfest_approver::client::ClientError) -> &'static str {
    match err {
        handfest_approver::client::ClientError::Protocol(_) => "protocol",
        handfest_approver::client::ClientError::Connect { .. } => "connect",
        handfest_approver::client::ClientError::EmptyResponse => "empty_response",
        handfest_approver::client::ClientError::Denied { .. } => "denied",
        handfest_approver::client::ClientError::DaemonError { .. } => "daemon_error",
        handfest_approver::client::ClientError::VerificationFailed(_) => "verification_failed",
        handfest_approver::client::ClientError::EvidenceBinding(_) => "evidence_binding",
    }
}
```
<!-- /hf107-example: client-error -->

### Exhaustive `LedgerError` Handling (`handfest-ledger`)

Add the `LedgerError::RevocationEvidenceBindingMismatch` unit arm (displaying `"ledger integrity error: revocation evidence binding mismatch"` with no `source`) to exhaustive matches on `handfest_ledger::LedgerError`:

<!-- hf107-example: ledger-error -->
```rust
fn classify_ledger_error(err: &handfest_ledger::LedgerError) -> &'static str {
    match err {
        handfest_ledger::LedgerError::NotFound(_) => "not_found",
        handfest_ledger::LedgerError::Storage(_) => "storage",
        handfest_ledger::LedgerError::Json(_) => "json",
        handfest_ledger::LedgerError::Integrity(_) => "integrity",
        handfest_ledger::LedgerError::RevocationEvidenceBindingMismatch => {
            "revocation_evidence_binding_mismatch"
        }
        handfest_ledger::LedgerError::RevocationAuthentication { .. } => {
            "revocation_authentication"
        }
        handfest_ledger::LedgerError::QuotaAccounting(_) => "quota_accounting",
        handfest_ledger::LedgerError::Witness(_) => "witness",
        handfest_ledger::LedgerError::TransitionRequired { .. } => "transition_required",
        handfest_ledger::LedgerError::PreRevocation { .. } => "pre_revocation",
        handfest_ledger::LedgerError::RepairRequired { .. } => "repair_required",
        handfest_ledger::LedgerError::CheckpointUnpublished { .. } => "checkpoint_unpublished",
        handfest_ledger::LedgerError::PublishedRecordLost { .. } => "published_record_lost",
        handfest_ledger::LedgerError::CheckpointNameUnavailable { .. } => {
            "checkpoint_name_unavailable"
        }
        handfest_ledger::LedgerError::RepairRefused { .. } => "repair_refused",
        handfest_ledger::LedgerError::TransitionRefused { .. } => "transition_refused",
    }
}
```
<!-- /hf107-example: ledger-error -->

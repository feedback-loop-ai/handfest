# Verified Evidence Reference (HF-107 v0.1)

This reference defines how Handfest v0.1 separates **identity**, **human signature**, **organizational seal**, **user presence (UP)**, and **user verification (UV)** evidence on both signed acts — `HANDFEST v1` grants (`SignedMandate` → `VerifiedMandate`) and `HANDFEST REVOKE v1` revocations (`SignedRevocation` → `VerifiedRevocation`) — while preserving byte-for-byte v1 wire, canonicalization, and SQLite ledger compatibility.

## 1. Two-Act Codec & Verification Boundary

Both `SignedMandate` and `SignedRevocation` remain strict 8-field v1 JSON structs (`#[serde(deny_unknown_fields)]`) supporting both named-object and 8-element positional array encodings. Adding any extra member such as `"evidence"` fails JSON decoding with serde's exact `unknown field` diagnostic.

String decoding is deliberately separated from scheme-level cryptographic verification:

* **JSON decode/re-encode (literal strings):** `SignedMandate` and `SignedRevocation` preserve literal string values for `assurance`, `actor_kind`, `signer_key`, and `signature_hex` across object and positional round trips. For example, `"assurance": "LOCAL_KEY"` or `"actor_kind": "robot"` decodes and re-encodes literally as JSON, and raw v1 signing payload builders (`signing_payload`, `revocation_signing_payload`) frame the exact literal bytes passed in.
* **Typed verification (`AnchorVerifier::verify` and `AnchorVerifier::verify_revocation`):** Every verifier parses typed header fields (`KeyId`, `ActorKind`, `AssuranceLevel`), validates canonical words and proof shape, enforces lowercase hex syntax and binary framing limits, and verifies the scheme signature:
  * Unknown or non-canonical spellings such as `"LOCAL_KEY"` and `"robot"` are refused with `AnchorError::InvalidAssurance("LOCAL_KEY")` and `AnchorError::InvalidActorKind("robot")` respectively (in legacy verifier postconditions, `actor_kind` is checked before `assurance`).
  * Valid canonical assurance levels unsupported by a scheme (e.g. `passkey`, `crypto_wallet`, `substantial_eidas`, or `qualified_qes` on Ed25519) fail with `AnchorError::UnsupportedAssurance { expected, actual }`.
  * Legacy `AssuranceLevel` labels remain signed v1 wire metadata only; a wire label such as `qualified_qes` or `passkey` never upgrades an unattached result into verified identity, human signature, organizational seal, UP, or UV evidence.

## 2. Two-Act Shipping Verifier, Legacy Consumer & Evidence-Aware Matrix

Every `VerifiedMandate` and `VerifiedRevocation` carries a private optional `EvidenceAttachment` bound by a SHA-256 digest over the domain `b"handfest-v1-verified-evidence\0"`, the length-prefixed v1 signing payload, and the length-prefixed exact `signature_hex` ASCII bytes. Legacy structural equality (`PartialEq`/`Eq`) compares only `ast` and `proof`, `Clone` preserves attachments, and `Debug` on attached values renders opaquely (`VerifiedMandate(<opaque>)` / `VerifiedRevocation(<opaque>)`).

| Scheme (`KeyId` prefix) | Supported `AssuranceLevel` | Framing, Namespace, RP/Origin & Pre-Parse Limits (Both Acts) | Evidence Attached by Shipping Verifier (`verify` & `verify_revocation`) | Binding Against Own / Peer View |
| --- | --- | --- | --- | --- |
| `ed25519` | `local_key` | 64-byte raw Ed25519 signature (128 lowercase hex chars) over `handfest-v1-envelope\0` (grants) or `handfest-v1-revoke\0` (revocations). | None (unattached legacy result). All 6 requirements are `Absent` / `Unsatisfied` for both `human` and `org` signers (org seal is never inferred). | `Err(Unattached)` |
| `piv-ed25519` | `passkey` | 64-byte raw Ed25519 signature (128 lowercase hex chars) over the v1 act payload. | None (unattached legacy result). All 6 requirements are `Absent` / `Unsatisfied` for both `human` and `org`. | `Err(Unattached)` |
| `openpgp-ed25519` | `passkey` | OpenPGP v4 Ed25519 detached signature packets (tag 2, algorithm 22, SHA-256 or SHA-512) over the v1 act payload. | None (unattached legacy result). All 6 requirements are `Absent` / `Unsatisfied` for both `human` and `org`. | `Err(Unattached)` |
| `fido2-ed25519` | `passkey` | Binary FIDO2 v1 assertion envelope with a **16,710 decoded-byte pre-parse limit** (33,420 hex chars; 16,711 bytes fails pre-parse with `hex payload length 16711 bytes exceeds maximum 16710 bytes`). Mandatory SHA-256 match of `authenticatorData[0..32]` against the assertion-supplied `rp_id` (`FIDO2 authenticatorData rpIdHash does not match rp_id`) on both acts. UP (`0x01`) mandatory; unrelated bits (e.g. `0x08`) ignored. | `UserPresence`: `Verified` (`Satisfied`). `UserVerification`: `ClaimedOnly { source: SignedAuthenticatorFlag { signer_key, anchor_id } }` (`Unsatisfied`) when UV (`0x04`) is set, else `Absent` (`Unsatisfied`). Identity, HumanSignature, QualifiedHumanSignature, OrganizationalSeal: `Absent`. | `Ok(())` on own assertion; `Err(WrongEnvelope)` on peer assertion. |
| `ssh-sk-ed25519` | `passkey` | OpenSSH `SSHSIG` v1 (`sk-ssh-ed25519@openssh.com`, SHA-512). Uses namespace **`handfest-v1-envelope` on both grants and revocations** (refuses `handfest-v1-revoke`). Compares the inner public-key blob's Ed25519 key and authenticated assertion application string against `signer_key`; loaded `.pub` keys undergo a separate application check in `SshSkPublicKey::parse_openssh_pub` / `SshSkSigner`. UP (`0x01`) mandatory. | `UserPresence`: `Verified` (`Satisfied`). `UserVerification`: `ClaimedOnly { source: SignedAuthenticatorFlag { signer_key, anchor_id } }` (`Unsatisfied`) when UV (`0x04`) is set, else `Absent`. All other 4 requirements: `Absent`. | `Ok(())` on own assertion; `Err(WrongEnvelope)` on peer assertion. |
| `ssh-sk-p256` | `passkey` | OpenSSH `SSHSIG` v1 (`sk-ecdsa-sha2-nistp256@openssh.com`, SHA-512). Uses act-specific namespaces: **`handfest-v1-envelope` on grants** and **`handfest-v1-revoke` on revocations** (swapped namespaces refused). Compares the inner P-256 SEC1 key and authenticated assertion application string against `signer_key`; loaded `.pub` keys undergo a separate application check in `SshSkP256PublicKey::parse_openssh_pub`. UP (`0x01`) mandatory. | `UserPresence`: `Verified` (`Satisfied`). `UserVerification`: `ClaimedOnly { source: SignedAuthenticatorFlag { signer_key, anchor_id } }` (`Unsatisfied`) when UV (`0x04`) is set, else `Absent`. All other 4 requirements: `Absent`. | `Ok(())` on own assertion; `Err(WrongEnvelope)` on peer assertion. |
| `webauthn-p256` | `passkey` | WebAuthn v1 binary framing with a **20,816 decoded-byte pre-parse limit** (41,632 hex chars; 20,817 bytes fails pre-parse with `hex payload length 20817 bytes exceeds maximum 20816 bytes`). Strict `clientDataJSON` parsing binding `type == "webauthn.get"`, act-prefixed challenge, and origin. Default mode requires `origin == "https://{rp_id}"`; pinned mode (`WebauthnP256Verifier::pinned(WebauthnRelyingParty::new(rp_id, origin))`) pins exact RP ID and custom origin (e.g. `https://login.example.com:8443`). Both UP (`0x01`) and UV (`0x04`) are mandatory (touch-only `0x01`/`0x09` fails with observed flags; `0x05` and `0x0d` yield identical evidence). | `UserPresence`: `Verified` (`Satisfied`). `UserVerification`: `Verified` (`Satisfied`). Identity, HumanSignature, QualifiedHumanSignature, OrganizationalSeal: `Absent`. | `Ok(())` on own assertion; `Err(WrongEnvelope)` on peer assertion (both default and pinned modes). |

### Legacy Consumers vs. Evidence-Aware Consumers

* **Legacy consumers (`authorize`, `authorize_with_revocations`, `SqliteLedger`, `handfest verify`):** Continue to evaluate v1 policy, quotas, and revocations with byte-for-byte identical verdicts, receipts, and SQLite v1 hash chains regardless of whether an act carries an attachment. Persisted SQLite revocation rows store only the v1 columns and reopen structurally as unattached legacy results (`Unattached` / `Absent` / `Unsatisfied`); `handfest verify --ledger` re-verifies each stored row's cryptographic signature via `AnchorRegistry` to recover fresh in-memory evidence.
* **Evidence-aware consumers:** Call `inspect(EvidenceRequirement)` (returning `Verified`, `ClaimedOnly { source }`, or `Absent`) and `satisfies(EvidenceRequirement)` (returning `Satisfied` only for `Verified`, and `Unsatisfied` for `ClaimedOnly` or `Absent`). `HumanSignature` is satisfied by either `SignatureLevel::Ordinary` or `SignatureLevel::Qualified`; `QualifiedHumanSignature` is satisfied only by `SignatureLevel::Qualified`. `Identity`, `UserPresence`, and `UserVerification` never satisfy any signature or seal requirement.

## 3. Fixture Premises, Enrollment Assumptions & eIDAS Qualification Prerequisites

### Enrollment & Helper Assumptions for Signed UP/UV Flags

Signed authenticator flags (`UP` / `UV` in FIDO2, SSH-SK, and WebAuthn assertions) cryptographically prove only that the holder of the enrolled private key signed an assertion containing those flag bits. As software test fixtures demonstrate, a software key can emit valid signed `0x05` (`UP|UV`) assertions without any physical user gesture. Trusting `UserPresence` or `UserVerification` in production therefore depends on **external assumptions outside `handfest-core`**:

1. **Enrollment integrity:** The operator enrolled a genuine hardware authenticator (or platform biometric enclave) whose public key is pinned as the mandate `FROM` / revocation `BY` signer key, rather than a software keypair.
2. **Host & signing-helper integrity:** The local bridge/helper (`ssh-keygen`, `fido2-assert`, platform WebAuthn bridge, or `handfest-approver`) presents the canonical WYSIWYS prompt honestly and cannot silently reuse a cached UV state.
3. **Why FIDO2 & SSH-SK UV is `ClaimedOnly` while WebAuthn P-256 UV is `Verified`:** On FIDO2 and SSH-SK verifiers, UV is optional on the wire and not enforced by the verifier policy, so a set UV bit is surfaced as `ClaimedOnly { source: ClaimSource::SignedAuthenticatorFlag { signer_key, anchor_id } }` (`Unsatisfied`). On `webauthn-p256`, the verifier mandates both `UP` and `UV` on every accepted assertion against the bound RP ID, origin, and act-prefixed challenge, so both are reported as `Verified` (`Satisfied`) subject to the enrollment and helper assumptions above.

### Three Prerequisites for eIDAS Qualified Electronic Signatures (QES)

No shipping v0.1 verifier attaches `QualifiedHumanSignature` or `OrganizationalSeal`. Any future eIDAS QES verifier (e.g., HF-903 / HF-908 / HF-909) must independently verify **all three** prerequisites before sealing `SignatureLevel::Qualified`:

1. **Qualified Certificate & EUTL QTSP Trust:** A valid qualified certificate chain anchored in an authentic EU Trusted List (EUTL) Qualified Trust Service Provider (QTSP) binding the complete natural-person (or legal-person for QSeal) subject to the signing public key.
2. **QSCD Attestation / Sole Control:** Cryptographic or QTSP-attested proof that the private signing key resides in a certified Qualified Electronic Signature Creation Device (QSCD) under the signer's sole control.
3. **Revocation, Validity & Qualified Time Proof:** Verified certificate status (OCSP/CRL and QTSP active status at signing time) backed by a qualified timestamp or validated signing-time proof.

## 4. Source Migrations & Typed Downstream Examples (FR-009)

> **Versioning note:** Rust crate SemVer and release-numbering choices for these additive/source-migrating API changes are left to the release owner.

Existing callers that only call `verify_ed25519`, `verify_chain`, `authorize`, `SqliteLedger::open`, or `handfest verify` continue to work without wire or database changes. Downstream Rust callers that construct `VerifiedMandate` / `VerifiedRevocation` directly or match exhaustively on `AnchorError`, `ClientError`, or `LedgerError` migrate as shown below.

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

An evidence-aware verifier authenticates the primary envelope and any external issuer/attestation statement inside `authenticate_mandate_evidence`, then binds the sealed token with `attach_mandate_evidence`:

<!-- hf107-example: producer -->
```rust
fn produce_identity_mandate(
    signed: &handfest_anchors::SignedMandate,
) -> Result<handfest_core::gate::VerifiedMandate, handfest_anchors::AnchorError> {
    let token = handfest_anchors::authenticate_mandate_evidence(signed, |envelope| {
        let legacy = handfest_anchors::verify_ed25519(envelope)?;
        let verified = handfest_core::evidence::VerifiedProperties {
            identity: Some(legacy.ast.from().clone()),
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
        handfest_ledger::LedgerError::QuotaAccounting(_) => "quota_accounting",
        handfest_ledger::LedgerError::Witness(_) => "witness",
    }
}
```
<!-- /hf107-example: ledger-error -->

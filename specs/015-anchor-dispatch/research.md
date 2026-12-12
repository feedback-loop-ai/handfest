# Design record · Verify chains across signing schemes

## Observed decision

`sign_mandate_with` validates canonical terms and the grantor before delegating the encoded payload to a `MandateSigner`. `AnchorRegistry` routes verification by the parsed signer key scheme. The registry checks returned proofs against the signed metadata and canonical terms. The chain loop repeats these checks even for a directly supplied verifier.

## Inferred rationale

Rechecking adapter output in the shared path makes the same proof invariants apply to custom verifiers. It adds a validation pass even when the registry already checked the proof.

## Alternative and tradeoff

Leaving all postconditions to individual verifiers would reduce repeated comparison but require every embedding to audit each adapter separately.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)

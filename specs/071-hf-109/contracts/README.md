# HF-109 receipt contract

## Interface

| Producer or reader | Inputs and outputs |
| --- | --- |
| `gate::authorize_v2` and `gate::authorize_v2_with_revocations` | Take the corresponding v1 inputs, including the ordered verified grants, request, facts, quota snapshot, clock and optional predecessor. The latter also takes the revocation snapshot. Return a sealed `ReceiptV2` with typed verdict, charges and evidence state. |
| `gate::build_denial_receipt_v2` | Takes the ordered chain IDs, `ActionRequest`, timestamp and predecessor. Produces the fixed `PreGate` denial with no charges or evidence, or `ReceiptError::InvalidReceiptField(ReceiptField::Timestamp)`. Inputs have no free-form diagnostic string. |
| V2 encoding and decoding | Encoding writes the sealed receipt's canonical body and trailer. Public decoding of untrusted bytes returns a sealed, verified `ReceiptV2` or `ReceiptError`. A successful decode followed by encode reproduces the exact bytes. |
| Mixed cursor | Append either the typed unversioned `DecisionReceipt` projection or a v2 byte frame. The cursor starts with an absent tip and version. An accepted append yields a `VerifiedReceipt` and advances both fields. A failed append leaves both intact. Compare the final cursor against the caller's independent expected tip. |
| Verified view | `as_v1` yields the original typed v1 projection only for v1. `as_v2` yields the sealed v2 receipt only for v2. V1 reports charge and evidence details as unavailable. V2 charge knowledge borrows the groups from its owned receipt and distinguishes a known empty slice from legacy unavailable. Its evidence is either the one digest or explicit no evaluation. |

The public builder documentation links to the variants `crate::receipt::RefusalCode::PreGate` and `crate::receipt::EvidenceState::NotEvaluated`. Verify both rendered destinations with the core rustdoc build. The gate can issue an evaluated denial for a rejected timestamp. Preserve detailed legacy reason generation in v1. A v2 evaluated refusal carries a fixed code derived from the same first failing check. The private evaluated outcome type excludes `PreGate`. The external pre-gate builder can produce only `PreGate` with no evidence. The reader rejects any other combination. A bare receipt hash validates integrity relative to that hash. Authenticity of the prefix depends on the trusted tip. [Checks and invariants](../data-model.md)

### V2 record framing

Integers use big-endian bytes. Strings are UTF-8 prefixed by their byte length as `u64`. A key encodes its scheme and value as separate framed strings, using the existing `KeyId` validation. IDs and digests are 32 raw bytes. List counts are `u64`. Optional values use exactly one byte, `00` for absent or `01` for present and followed by the value. Decimal encoding uses the exact `Decimal` display string, length-framed. Decode with the existing parser, require identical display bytes and require nonnegative charges. It supports the existing 28-place precision, including a canonical zero of `0.0`.

The body has the following fields in order.

1. ASCII `HANDFEST-RECEIPT-v2` and NUL.
2. Optional predecessor, count and ordered mandate IDs, actor key, action, resource kind, resource ID and signed 64-bit Unix timestamp.
3. Verdict byte `00` for permit or `01` for denial. A denial carries one unsigned byte from the code table.
4. Charge group count and groups sorted by raw mandate ID. Each group holds the ID, `u64` call increment equal to one, sum count, and sum rows sorted by the `(unit, field)` tuple, each holding unit, field and exact decimal strings. Unit and field grammar matches `Quota::Sum`. A permit has a nonempty chain and the charge group IDs equal the distinct chain IDs. Check the nonempty permit chain separately before group equality. An empty v2 permit chain returns the typed EmptyPermitChain error even with zero groups and present evidence. A denial has zero groups.
5. Optional 32-byte evidence digest. A permit and every evaluated denial carry a digest. A pre-gate denial has no digest.

The serialized record is this body followed by its SHA-256 digest. The version-bearing header is in the preimage. Permit fields use the same request grammar and timestamp range the gate accepts. Denials may carry the rejected request fields as framed UTF-8. Gate-evaluated denials may carry any signed 64-bit timestamp actually provided; pre-gate denials require the historical timestamp range. No public evidence item list or evidence item count is encoded.

| Code | Fixed refusal name | Code | Fixed refusal name |
| --- | --- | --- | --- |
| 1 | `PreGate` | 15 | `ResourceOutsideMandate` |
| 2 | `InvalidMandate` | 16 | `MissingPredicateFact` |
| 3 | `EmptyChain` | 17 | `InvalidPredicateFactType` |
| 4 | `InvalidTime` | 18 | `InvalidPredicateTimestamp` |
| 5 | `InvalidRoot` | 19 | `PredicateFailed` |
| 6 | `InvalidProof` | 20 | `CallCounterOverflow` |
| 7 | `Attenuation` | 21 | `CallQuotaExhausted` |
| 8 | `ActorMismatch` | 22 | `InvalidSumLimit` |
| 9 | `RevokedMandate` | 23 | `MissingSumFact` |
| 10 | `RevokedKey` | 24 | `InvalidSumFactType` |
| 11 | `InvalidAction` | 25 | `NegativeSumFact` |
| 12 | `InvalidResourceKind` | 26 | `NegativePriorSum` |
| 13 | `InvalidResourceId` | 27 | `SumOverflow` |
| 14 | `ActionOutsideMandate` | 28 | `SumQuotaExceeded` |

### Private evidence preimage

Begin with ASCII `HANDFEST-RECEIPT-EVIDENCE-v1` and NUL. For each unique observation in lexical order of its complete encoded key bytes, append a length-framed key followed by a typed value. Key lengths are byte counts. Process entries through end of preimage. The private key's first byte is its scope. The additional key components below use the record framing. A hop, predicate ordinal or quota ordinal is a zero-based `u64`. Ordinals follow the AST's existing canonical order. `role` is one byte, `0` for mandate, `1` for issuer key, `2` for grantee key. The subject uses a raw mandate ID for role 0 or a framed key for roles 1 and 2. A revocation query's identity is `hop, role, subject`.

| Scope | Observation | Key components after scope |
| --- | --- | --- |
| 0 | Chain presence at the runtime check | none |
| 1 | Canonical mandate ID from validation | hop |
| 2 | Clock when the gate checks runtime time | none |
| 3–7 | Proof signer, actor kind, valid from, valid until, anchor ID respectively | hop |
| 8–11 | Request actor, action, resource kind, resource ID respectively | none |
| 12 | Revocation query match presence | query identity |
| 13–15 | Revocation effective time, proof valid from, issuer key respectively | query identity, raw revocation ID |
| 16–17 | Predicate fact lookup or predicate clock respectively | hop, predicate ordinal, field string |
| 18 | Call prior | hop, quota ordinal |
| 19–20 | Sum fact or sum prior respectively | hop, quota ordinal, unit string, field string |

A chain presence or matching revocation presence uses Boolean true. An observed missing value uses the absent variant. Proof validity's first endpoint comparison consults both endpoints. Revocation `valid_from` is read only when the effective-time guard reaches it. Request fields and runtime clock enter at their first reached reads. Later reads of the same identity and value need one entry. Use the verdict's first failure to stop collecting observations at the same point as evaluation. [Observation rules](../data-model.md)

The value begins with a fixed one-byte tag. Tags `0` through `9` are absent (no payload), string, signed 64-bit integer, signed 64-bit timestamp, decimal string, Boolean (one byte `00` or `01`), unsigned 64-bit integer, 32-byte digest, key, and actor kind (one byte Human=0, Org=1, Agent=2, Service=3), respectively. For scope 20, a missing sum slot in an existing usage row uses `00` with no payload. A stored decimal zero uses `04` followed by the big-endian `u64` byte length `3` and UTF-8 bytes for `0.0`. The prior used in arithmetic is zero in both cases. Scope 18 depends on the separately observed call count, and a skipped sum check contributes no scope 20 key. The public receipt exposes the aggregate digest and assessed sum delta. A digest covers this whole preimage with SHA-256. An auditor holding the evaluated set can reproduce the commitment independently from these rules. There is no claim of provenance, completeness of external input acquisition, or hiding against guessing. Equal digests can identify repeated complete evaluated sets.

### Refusals and trust boundaries

Parse version and framing first, validate the canonical domain shape, compare the trailer, then check chain state and final tip. A structurally invalid alteration can fail before the hash check. For the v1 adapter use the historical shape and hash checks before the common cursor transitions. The decoder proves the integrity and shape of the committed charge set. The actual mandate declarations and evidence are required to independently check the correctness of what the evaluator committed.

For v2, recognize the exact NUL-terminated v2 header. Classify header syntax and version before parsing the remaining bytes or requiring a trailer. Compare the available bytes of the fixed domain even if the input is shorter than that domain. A matching short prefix is truncated. A mismatch within those bytes is invalid. Apply the same distinction between viable and impossible prefixes to the version bytes. The single digit 0 is a canonical decimal version and unsupported. The explicit version form is the ASCII prefix `HANDFEST-RECEIPT-v`, a nonempty decimal version with no leading zeroes, and a NUL terminator. Compare the version bytes without integer conversion. Return `UnsupportedVersion` for another well-formed explicit version, including explicit v1. Use `InvalidHeader` for invalid syntax and `Truncated` for incomplete framing. The legacy adapter takes `ReceiptInput::V1` with the typed historical projection. The v2 reader takes `ReceiptInput::V2` with the versioned frame. No parse or verification failure retries as a different version. The first receipt must have no predecessor, every later predecessor must equal the immediately preceding verified hash, and v1 may precede v2 in the same chain. A return to v1 after v2 is `VersionRegression`.

Bound reads to the body after reserving the fixed 32-byte trailer. After parsing the last required field demand exact exhaustion of that bounded body before checking the hash. Unconsumed body bytes give `TrailingBytes` even with a matching trailer. Convert each wire `u64` length or count to the target's `usize` with checked conversion before any size calculation or reservation for that value. Check multiplication by the smallest frame size that could represent each counted element before reserving capacity. The minima are 32 bytes per chain ID, 48 per charge group and 24 per sum row, including length and count fields. A representable size beyond the body remaining returns `Truncated`. A failed conversion or checked size multiplication returns `LengthOverflow`. A short actual fixed field or length-framed string also returns `Truncated`. After checking the minimum encoded size against the remaining body, check the destination layout before granting capacity. Use `core::alloc::Layout::array::<T>(count)` for each actual element type T, including chain IDs, raw groups and sums, their typed counterparts and bytes for owned strings. Check all eventual destinations for that count before its first reservation or copy. Reject any layout error as `LengthOverflow`. Keep the same guard at any subsequent conversion that requests capacity. This covers the platform's `isize::MAX` limit including alignment. The minimum encoded size cannot prove that the larger decoded elements fit. This contract concerns representability and leaves operating system exhaustion outside its scope. Tag, string and structural validation must still succeed after these size checks.

### Typed diagnostics

The five displays are `RefusalCode`, `ReceiptError`, `ReceiptField`, `ChargeKeyField` and `FramingError`. The pre-gate builder uses the same `ReceiptError::InvalidReceiptField(ReceiptField::Timestamp)` as the reader when the timestamp falls outside the supported range. Use the fixed code name in the wire table for each `RefusalCode`. Use the fixed labels `actor scheme`, `actor value`, `action`, `resource kind`, `resource ID` and `timestamp` for `ReceiptField`, and `unit` and `field` for `ChargeKeyField`. The builder and reader display `invalid receipt timestamp` for this error. For each of the six framing errors in the first two rows, the short name used throughout these artifacts denotes `ReceiptError::MalformedFraming(FramingError::<name>)`. Display the nested discriminator alone as shown, and display the enclosing error as `malformed receipt framing: <nested display>`. The remaining rows are direct receipt errors.

| Error | Display |
| --- | --- |
| `Truncated`, `LengthOverflow`, `TrailingBytes` | `truncated receipt frame`, `length or count overflow in receipt frame`, `trailing bytes in receipt body` |
| `InvalidOptionFlag`, `InvalidVerdictFlag`, `InvalidUtf8` | `invalid option presence flag`, `invalid verdict flag`, `invalid UTF-8 string in receipt frame` |
| `InvalidHeader`, `UnsupportedVersion` | `invalid receipt header`, `unsupported receipt version` |
| `InvalidRefusalCode` | `invalid receipt refusal code` |
| `InvalidReceiptField(field)`, `InvalidChargeKey(field)` | `invalid receipt <field>`, `invalid charge <field>` using the relevant fixed label |
| `InvalidChargeDecimal`, `DuplicateChargeKey`, `NonCanonicalChargeOrder` | `invalid charge decimal`, `duplicate charge key`, `noncanonical charge order` |
| `InvalidCallIncrement`, `EmptyPermitChain`, `PermitChargeSetMismatch` | `invalid call increment`, `empty permit chain`, `permit charge set mismatch` |
| `ChargesOnDenial`, `InvalidEvidencePresence` | `charges on denial`, `invalid evidence presence` |
| `HashMismatch`, `PredecessorMismatch`, `VersionRegression`, `TipMismatch` | `receipt hash mismatch`, `receipt predecessor mismatch`, `receipt version regression`, `receipt tip mismatch` |

Display and Debug diagnostics on v2 surfaces contain no raw facts, proof metadata, unvalidated strings or legacy denial reason. Discard input-bearing internal errors at the v2 boundary, including their error sources. Implement `core::error::Error` on `ReceiptError`. For every `InvalidReceiptField`, both `InvalidChargeKey` discriminators and `InvalidChargeDecimal`, require `source() == None`. Keep the two charge-key failures independent of input-bearing errors from validation. This also applies when the decimal parser returned an error containing the original text. Any cursor wrapper must preserve this redaction through its entire source chain. The frame contains the expressly committed request fields and charge keys and amounts. Those public fields remain available through typed accessors. Use local disposable values in fixture requests, and keep credentials and unrelated request data outside the supplied receipt fields.

## Compatibility

Keep `DecisionReceipt::compute_hash`, `DecisionReceipt::verify_hash`, legacy authorization and legacy denial construction intact as public contracts. Existing callers, SQLite storage and audit use the unversioned v1 representation, including legacy reason text and escaped action/resource rendering. The legacy adapter delegates hash computation to `DecisionReceipt::verify_hash`. The SQLite caller obtains the typed projection through the existing audited row decoder. Apply the v1 chain check and the historical rule that a permit has a nonempty chain. Preserve original v1 bytes and links, including the exact hash used as the predecessor of the first v2 record. Recomputing a hash for comparison writes no historical record.

Adoption in HF-109 is the explicit v2 gate and reader. There is no SQLite schema migration in this story. The existing v1 prefix stays as stored when a v2 suffix is appended in a pure sequence. HF-110 owns persistent mixed version reads and writes, atomic mutation, migration, reconciliation and checkpoints. Historic evidence and sum charges remain unavailable when the implementation reads the prefix. [Historical row reconstruction](../../../crates/handfest-ledger/src/audit.rs#L485) · [Persistence follow-up](../../../.brokkr/state/tasks/handfest-roadmap/HF-110.md)

## Stable query semantics

Use the identical scope 12 observations for an empty snapshot and any snapshot containing only disjoint targets. For every reached role of each hop include the absence tag with exactly the same query identity under both inputs. Do not record collection cardinality, general snapshot existence or the disjoint candidates. Observe no query at all on refusal before the revocation stage. Check the v2 entry point without explicit revocations against the same explicit empty snapshot. This is a private preimage rule. The receipt always exposes just the single aggregate digest when evaluation runs.

## Cursor completion and wire codes

The trusted tip comparison is exact optional-value equality. Only an empty history matches an absent tip. Any disagreement returns the typed tip mismatch. The tip check takes a shared borrow and does not change the cursor. A failed append leaves both the previous hash and the last accepted version intact. A verified v2 ancestor permits a v2 successor. A cursor may start with either accepted version.

Decoder acceptance of a refusal code is defined by the full wire table. Both InvalidMandate and InvalidSumLimit remain assigned even if an honest gate never emits them. A well-framed denial uses the corresponding evidence presence rule. Unassigned bytes produce the typed invalid refusal code error.

## Reader field checks

Apply `KeyId::new` to each decoded actor key. Map failure to `InvalidReceiptField` with the fixed actor scheme or actor value discriminator. Derive the discriminator on failure using the shared identifier predicate for the scheme. The successful path needs only the constructor. For permits share the gate's concrete action predicate, identifier check for resource kind and control-free quoted-string check for resource ID. Return InvalidReceiptField with the corresponding field. Denials may carry the rejected request text as UTF-8. Reuse Quota::Sum unit and field grammar for every sum and return InvalidChargeKey with the unit or field discriminator. Never attach rejected input to these errors. The pre-gate and permit timestamp constraints are distinct from the full signed range for all evaluated denials, including an empty chain refused before the clock is consulted.

After a record passes its own shape and hash checks, test version regression before comparing the predecessor. A missing predecessor means genesis only on a fresh history. After any accepted version the next record must contain the preceding hash. A repeated genesis of the current or a newer version returns `PredecessorMismatch`.

## Producer invariants and defensive wire codes

Preserve the defensive wire assignments for `InvalidMandate` and `InvalidSumLimit`. Safe `HandfestAstBuilder::build` validates every quota and predicate before publishing the AST. Its private fields and immutable clause accessors admit neither an invalid AST nor a negative sum bound or empty IN set at the evaluated gate. Exercise these constructors with exact errors. A nonempty IN set can still reject a wrong fact type. An ordered predicate with a Boolean operand can reach the historical invalid ordered comparison and remains covered. Bind any retained defensive branch to the applicable validation boundary.

The public revocation entry point validates its clock even for an empty snapshot. The shared private scan receives the checked runtime clock from either caller, so it only returns an active mandate or key refusal. Preserve the public invalid-time error and cover it independently. Remove redundant actor pre-validation by using `KeyId::new` once on the successful reader path. Use the untrusted v2 grammar matrix to cover both actor error discriminators. [Refusal and reader checks](../quickstart.md#independent-receipt-comparisons)

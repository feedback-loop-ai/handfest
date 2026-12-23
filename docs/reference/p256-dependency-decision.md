# P-256 verifier: dependency decision record

HF-106 compares Handfest's own P-256 verifier with RustCrypto `p256`, for the project owner. An outside reviewer uses the separate [review packet](p256-review-packet.md).

## Status

Owner decision for v0.1: **keep the current verifier**, made on 2026-12-23 by the project owner.

> Keep Handfest's own P-256 verifier for v0.1. Do not describe it as independently reviewed. An independent review and an evaluation of p256 in a disposable copy stay open before the choice is treated as final.

The decision is for one release, v0.1. It closes no gap, accepts no library and is no evidence that the verifier is correct.

* **Compared revision:** `0be4a6717802d36d081f94afcf433a07ac9ec063`, compared on 23 December 2026. This story changes no dependency, manifest, lockfile, policy, toolchain or production file since then (`checked` with `git diff`).
* **Earlier basis:** `552f6662922a54398e3e20124a4b0cbf60648f4e`. A result from there appears only as dated history.
* **Compared libraries:** `p256` 0.14.0 and `p256` 0.13.2, the last release of line 0.13 in the index copy named below (`checked`).
* **Library results:** none. No library was built, run or tested here, so how either one behaves is `unverified U1`.
* **Independent review:** open. No report on the current verifier was located in this repository (`checked`). Whether one exists elsewhere is `unverified U16`.
* **Evaluation of `p256` in a disposable copy:** open. None of its [items](#library-evaluation) has been run (`unverified U1`, `unverified U2`, `unverified U13` and `unverified U14`).

Every claim has one class:

| Class | Meaning |
| --- | --- |
| `checked` | Compared here with a tracked file or a named copy |
| `internal` | Result of a test or Brokkr review run by the project. Never an audit |
| `upstream` | What an upstream party declares. A copy check does not show that it is true or still current |
| `external` | Evidence from a party independent of the project. No entry exists today |
| `unverified U<n>` | Not established. The [register](#unverified-claims) holds the command or source. Numbers are local to this record |

Copies of public material, all taken on 20 December 2026 and compared here on 22 December 2026. The digests of the index entries other than `p256` were added on 23 December 2026:

| Copy | Public source | SHA-256 of the copy |
| --- | --- | --- |
| README | `p256/README.md` at [`27e62fdf973ef5f1b0a81d4577bec0aa323cde5f`](https://github.com/RustCrypto/elliptic-curves/blob/27e62fdf973ef5f1b0a81d4577bec0aa323cde5f/p256/README.md) | `b555f21e306f2a7e12b3db3fa1e9ebbfe8fd25713c0a3e9485ecb51f9c67b2a6` |
| Manifest | `p256/Cargo.toml` at [the same commit](https://github.com/RustCrypto/elliptic-curves/blob/27e62fdf973ef5f1b0a81d4577bec0aa323cde5f/p256/Cargo.toml) | `b6d6adebb746b9b3d90bde1deafbfe541240807e36e13d282dcaa49923b6b388` |
| Index, `p256` | [`https://index.crates.io/p2/56/p256`](https://index.crates.io/p2/56/p256) | `f87ae4179b04bfd3b78341b6bc592b9795a80ff2f105f9fc3b95d82d837bc134` |
| Index, `ecdsa` | [`https://index.crates.io/ec/ds/ecdsa`](https://index.crates.io/ec/ds/ecdsa) | `6e1367ab0e6cb911c1ab11c9f3234461424871f9c0985eaeecdbf87aa9158b4f` |
| Index, `elliptic-curve` | [`https://index.crates.io/el/li/elliptic-curve`](https://index.crates.io/el/li/elliptic-curve) | `502346641f481648d0c87c42c6914bed6d1fa3f96c4c75130e9801bb0e58decb` |
| Index, `ed25519-dalek` | [`https://index.crates.io/ed/25/ed25519-dalek`](https://index.crates.io/ed/25/ed25519-dalek) | `bbecb3a5263ce9c520dfb274ea9e2552bf505746e0a7219bd5e27027b482ebf9` |
| Index, `sha2` | [`https://index.crates.io/sh/a2/sha2`](https://index.crates.io/sh/a2/sha2) | `222325fee0cc11c59e3a20fd1778cd39e3f60b4efaa80ef02bbbef21f8120515` |
| Index, `rfc6979` | [`https://index.crates.io/rf/c6/rfc6979`](https://index.crates.io/rf/c6/rfc6979) | `b1d4debeab7d6cdda02c6b66af8d69a79e6099e0c44d44f64643922d17e90650` |

"The index copy" below means these entries. Each index digest covers the version records, one JSON line per release. The index grows with each release, so compare version records and not the digest. Whether upstream still serves the same README and manifest is `unverified U6`.

## Recommendation

**Interim: keep the current verifier, change nothing yet, and do not describe it as reviewed.** Close two gaps before treating the choice as settled:

1. An independent review of the current verifier and its adapters, using the [packet](p256-review-packet.md).
2. The evaluation of `p256` described [below](#library-evaluation), in a disposable clone.

The reasons:

* The current verifier passes both public corpora (`internal`), but passing tests is not a review. No outside review was located (`checked`).
* Switching today buys no located audit. Upstream says the arithmetic of 0.14.0 has never been independently audited (`upstream`). For 0.13.2 nothing was located and its own text is `unverified U7`.
* 0.14.0 adds seven duplicate versions to the lockfile, under a policy that denies them. 0.13.2 adds none ([offline resolution](#offline-resolution), `checked`), but its last release in the index copy dates from April 2023 (`checked`) and its maintenance is `unverified U8`.

The evidence does not settle the choice. It leaves open whether the current arithmetic is right for every input, and whether either library agrees with Handfest on the same inputs.

[House rule 11](../house-rules.md#11-minimal--zero-dependency-mvp-posture) does not settle it either. It allows audited cryptographic primitives as dependencies, and neither side has a located audit of its P-256 arithmetic.

## What would change it

Any of these observations opens adoption of a maintained library:

1. The current verifier disagrees with a reference on any input, or the outside reviewer reports a finding of medium severity or higher in its arithmetic or point validation.
2. A dated independent audit is located that covers the curve arithmetic of the exact release and features to be used.
3. The owner declines to fund the review or to maintain the arithmetic.

None is enough alone. The recommendation changes to adoption only for a `p256` line that also passes the evaluation. If no line passes, the verifier stays, and this record then names the item that failed.

A false accept in the current verifier is a separate matter. It is fixed at once in its own change, without waiting for the evaluation, and does not by itself permit adoption.

### Library evaluation

One change is judged per line: `p256` is added at that exact version, with default features off and `ecdsa` requested. No workspace requirement and no locked version may change. If the resolver cannot do that, the line fails the policy item.

It runs in a disposable clone and a throwaway crate, never in this workspace. The commands are under [adding a library](#commands-that-add-a-library). None of them is a packet block.

#### Baselines

Both ran on a clean clone of the compared revision, with workspace and lockfile unchanged. They record how things stand before any library is added.

| Baseline | Command and version | Result | Class |
| --- | --- | --- | --- |
| Policy | `cargo deny --offline check`, cargo-deny 0.20.2 | **Fails**, exit 3. `licenses ok`, `sources ok`, `bans FAILED`, `advisories FAILED` | `internal` |
| Toolchain | `cargo +1.88.0 check --workspace --locked --offline`, cargo 1.88.0 (873a06493 2025-05-10) | Passes, exit 0. Rust 1.88 warns about an unused variable in `crates/handfest-core/src/json_num.rs` | `internal` |

The policy failures belong to the workspace, not to any library. This story does not fix them.

| Check and code | Crate and version |
| --- | --- |
| bans, `duplicate` | `getrandom` 0.2.17 and 0.4.3 |
| bans, `duplicate` | `syn` 2.0.119 and 3.0.10 |
| advisories, `vulnerability` | `curve25519-dalek` 4.1.3, RUSTSEC-2026-0620 |
| advisories, `vulnerability` | `libsqlite3-sys` 0.30.1, RUSTSEC-2026-0459 |
| advisories, `vulnerability` | `serde_json` 1.0.154, RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659 |
| advisories, `yanked`, warning | `serde`, `serde_core` and `serde_derive` 1.0.229 |
| licenses, `license-not-encountered`, warning | `ISC`, `MIT-0` and `Zlib` are allowed but unused |

The advisories come from a local copy of the RustSec database at commit `c5d0516f42507460e57f18636b3dccc07e4344cb` of 19 December 2026. Later advisories are `unverified U4`. No workflow in this repository runs `cargo deny` (`checked`).

The baseline above is bound to that database. A later database can add advisories for crates that are locked today, and those are not the library's fault. The commands under [adding a library](#commands-that-add-a-library) therefore fetch the database once and run the check before and after the change.

#### Offline resolution

On 23 December 2026 `cargo add`, with Cargo 1.98.0 and the arguments below, ran offline in one disposable clone of the compared revision per line. It used the index copy, the local Cargo index cache for packages without an entry in the copy, and an empty package cache. Only metadata was resolved. No package of either library was available, so nothing was built and `cargo deny` did not run on the result.

| Line | Packages added to `Cargo.lock` | Names locked at a further version | Existing versions or requirements moved | Class |
| --- | --- | --- | --- | --- |
| 0.14.0 | 29 | Seven: `block-buffer`, `cpufeatures`, `crypto-common`, `digest`, `rand_core`, `sha2`, `signature` | None | `checked` |
| 0.13.2 | 14 | None | None | `checked` |

A current index may select other versions (`unverified U2`).

#### Disposable adapter

`P256PublicKey::verify_prehash` keeps its signature and returns the library's verdict over the stored key bytes, the digest and the two scalars. Every library refusal on that path returns `P256Error::SignatureMismatch`. Key parsing and everything else in [p256.rs](../../crates/handfest-anchors/src/p256.rs) stays, including the test signers.

The adapter and the harness for the corpora pass all bytes unaltered, with one permitted conversion: if a line refuses high S, both replace an S in `(n/2, n)` with `n - S` first.

#### Items

| Item | Command or comparison | Passes when |
| --- | --- | --- |
| Primitive corpora | Each selected HF-105 case goes to the library's own key parser and verifier, with the key, digest and signature bytes that `observe` in [p256_conformance.rs](../../crates/handfest-anchors/tests/p256_conformance.rs) uses | Every `accept` case is accepted and every `refuse` case is refused. Only the status is compared, not the error. No wrong-width signature is accepted |
| Adapter and revocation | `cargo test -p handfest-anchors --lib p256_conformance` and `cargo test -p handfest-mcp --test p256_revocation_conformance` in the clone | All three tests pass unedited, with the [diagnostics below](#diagnostics-to-keep) |
| Policy | The baseline command and version, with `deny.toml` unchanged. Run the baseline again first, in the same clone and with the same advisory database, and compare with that run | No violation or exception beyond the baseline, compared by check, code, crate and version. A further version of an already duplicated name counts as new |
| Declared Rust | `cargo +1.88.0 check` of the throwaway crate, at the versions the clone selects | The library and every package it adds build |
| Maintenance | A cited and dated upstream source | The line is the current release line, or upstream states that it still receives security fixes |

A line passes only if every item passes. A line cannot pass an item whose baseline was not run. Both baselines were run.

**Wrong-width signatures.** 21 Wycheproof signatures are not 64 bytes long, and all are labeled `invalid` (`checked` in the [corpus](../../crates/handfest-anchors/tests/fixtures/p256/ecdsa_secp256r1_sha256_p1363_test.json)). `verify_prehash` cannot receive them, but a library may. Each is passed without padding, trimming or splitting, and must be refused. A refusal by the parser or by the conversion to a fixed width counts. One acceptance fails the line. They are counted on their own line, outside the accepted and refused totals.

#### Evaluation of 0.14.0

| Item | State | Class |
| --- | --- | --- |
| Primitive corpora | not run | `unverified U1` |
| Wrong-width signatures, refused and accepted | not run | `unverified U1` |
| Adapter and revocation | not run | `unverified U14` |
| Policy | not run. **Predicted to fail**: the [offline resolution](#offline-resolution) gained seven duplicated names, as did the [small example](#earlier-statements-rechecked). This is a prediction, not a result | `unverified U2` |
| Declared Rust | not run | `unverified U13` |
| Maintenance | not run. It is the newest release in the index copy | `unverified U8` |

#### Evaluation of 0.13.2

| Item | State | Class |
| --- | --- | --- |
| Primitive corpora | not run | `unverified U1` |
| Wrong-width signatures, refused and accepted | not run | `unverified U1` |
| Adapter and revocation | not run | `unverified U14` |
| Policy | not run. The [offline resolution](#offline-resolution) gained no duplicated name, so no new `duplicate` violation is expected. Licenses and advisories of the 14 packages are not predicted | `unverified U2` |
| Declared Rust | not run | `unverified U13` |
| Maintenance | not run. It is not the newest line, so it needs an upstream statement | `unverified U8` |

The owner may grant an exception to the policy, or ask for a wider upgrade to be evaluated. Both are owner decisions outside this evaluation. The item stays failed and the recommendation does not change.

#### Diagnostics to keep

| Test | Kept result |
| --- | --- |
| `p256_conformance_ssh_sk` | `low-s` and `high-s` accepted. `redundant-r` and `redundant-s` refuse as `AnchorError::InvalidSignature` with `non-canonical leading zero byte in ECDSA r mpint` and `non-canonical leading zero byte in ECDSA s mpint` |
| `p256_conformance_webauthn` | `low-s` accepted. The other five refuse as `AnchorError::InvalidSignature`. `high-s`: `WebAuthn ECDSA signature is not low-S (malleable high-S encoding)`. `redundant-r`: `non-canonical leading zero byte in ECDSA r DER INTEGER`. `redundant-s`: `non-canonical leading zero byte in ECDSA s DER INTEGER`. `trailing-outside`: `ECDSA signature DER SEQUENCE length byte 0x44 does not match its 69 content byte(s)`. `trailing-inside`: `ECDSA signature DER SEQUENCE has 1 trailing byte(s)` |
| `ssh_sk_p256_revocation_reaches_mcp_snapshot` | The fixture is accepted with its pinned identifiers. The flipped signature refuses as `ProxyError::Anchor(AnchorError::InvalidSignature)` with `P-256 ECDSA signature verification failed` |

Only the last message comes from the verifier. The others come from encoding and low-S rules that run before it (`checked` in the tests and adapters).

## Comparison

### Conformance results

The figures come from the [packet's](p256-review-packet.md#commands) replay at the compared content. They cover the current verifier only, so they show neither parity with a library nor an advantage over one.

Primitive corpora:

| Subject | NIST, 15 cases | Wycheproof, 262 cases | Class |
| --- | --- | --- | --- |
| Current verifier | 3 accepted, 12 refused | 173 accepted, 68 refused, 21 unsupported | `internal` |
| `p256` 0.14.0 | not run | not run | `unverified U1` |
| `p256` 0.13.2 | not run | not run | `unverified U1` |

Adapters:

| Subject | SSH-SK, 4 cases | WebAuthn, 6 cases | Class |
| --- | --- | --- | --- |
| Current verifier | 2 accepted, 2 refused | 1 accepted, 5 refused | `internal` |
| `p256` 0.14.0 | not run | not run | `unverified U14` |
| `p256` 0.13.2 | not run | not run | `unverified U14` |

Revocation:

| Subject | One signed SSH-SK revocation through MCP | Class |
| --- | --- | --- |
| Current verifier | Accepted. The same envelope with one bit of `s` flipped is refused | `internal` |
| `p256` 0.14.0 | not run | `unverified U14` |
| `p256` 0.13.2 | not run | `unverified U14` |

Limits of these results:

| Limit | Severity | State | Class |
| --- | --- | --- | --- |
| No selected NIST `Qx`, `Qy`, `R` or `S` value is shorter than 32 bytes. All 60 have 32 bytes and none starts with a zero byte | low | open | `checked` in the [fixture](../../crates/handfest-anchors/tests/fixtures/p256/nist-cavp-fips186-4-sigver.rsp) |
| The fixture loader `parse_corpus` treats every suite other than NIST as Wycheproof | low | open | `checked` in the [source](../../crates/handfest-anchors/tests/p256_conformance.rs) |

The 21 unsupported signatures never reach the verifier. A redundant zero byte, high-S under WebAuthn and trailing bytes are refused by the adapters, not by the arithmetic. The [HF-105 record](p256-conformance.md) holds every case.

### Audit evidence

| Subject | Authors | Code covered | Release | Features | Limitations | Date | Class |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Current verifier | none located | none located | none located | none located | Searched the tracked `docs/`, `specs/`, `backlog/`, `README.md` and `ARCHITECTURE.md` | none located | `checked` |
| `p256` 0.14.0 | none located | none located | none located | none located | Its README says: "The elliptic curve arithmetic contained in this crate has never been independently audited!" It adds that constant-time behavior of the generated code was not thoroughly assessed. Searched the README and manifest copies only | none located | `upstream`. Other places are `unverified U6` |
| `p256` 0.13.2 | none located | none located | none located | none located | Searched the index copy only, which carries no audit text | none located | `unverified U7` |

HF-105's tests and the Brokkr reviews of this repository are internal and do not belong in this table.

### Portability

| Subject | Declared | Built | Tested | Class |
| --- | --- | --- | --- | --- |
| Current verifier | Rust 1.88. The crate uses the standard library and 64-bit limbs without platform-specific code in `p256.rs` | Linux x86_64 with Rust 1.98.0, debug and release. Rust 1.88.0 passes `cargo check`. The [release workflow](../../.github/workflows/release.yml) builds Linux and macOS on x86_64 and arm64, but no result of it was seen here | Linux x86_64 only, debug and release, Rust 1.98.0. [CI](../../.github/workflows/ci.yml) also tests on Linux only | Declared: `checked`. Built and tested: `internal`. Other platforms: `unverified U5` |
| `p256` 0.14.0 | Rust 1.85, category `no-std`. Its manifest declares no supported platform or word size. Packages selected with it in the small example declare up to Rust 1.88 (`sha2` 0.11.3) | not run | not run | Declared: `upstream`. Rest: `unverified U13` and `unverified U5` |
| `p256` 0.13.2 | Rust 1.65 | not run | not run | Declared: `upstream`. Rest: `unverified U13` and `unverified U5` |

### Licensing

[deny.toml](../../deny.toml) allows permissive licenses only, including `MIT` and `Apache-2.0`.

| Subject | Declared direct license | Checked transitive licenses | Added packages | Class |
| --- | --- | --- | --- | --- |
| Current verifier | `MIT OR Apache-2.0`, as the workspace | `cargo deny` reports `licenses ok` for the whole graph | None. The verifier has no dependency | `checked` and `internal` |
| `p256` 0.14.0 | `Apache-2.0 OR MIT` | not run | 29 in the [offline resolution](#offline-resolution): 22 new names and 7 second versions | License: `upstream`. Count: `checked`. Transitive: `unverified U3` |
| `p256` 0.13.2 | none located. The index has no license field | not run | 14 in the [offline resolution](#offline-resolution), all new names | License: `unverified U7`. Count: `checked`. Transitive: `unverified U3` |

### Long-term maintenance cost

| Subject | What the project owns | What it follows | Signs of upkeep | Class |
| --- | --- | --- | --- | --- |
| Current verifier | A 713-line module and 274 lines of unit tests, the two corpora with their loader, and the answer to every arithmetic defect. It also has to pay for an outside review | Nothing upstream. No advisory feed covers this code | Two commits, on 27 and 30 November 2026 | `checked` |
| `p256` 0.14.0 | The adapters, the encoding and low-S rules, a policy exception or a wider upgrade, and the corpora as regression tests | Releases and advisories for 29 more packages | Released 3 July 2026, more than three years after 0.13.2. `ecdsa` 0.17.1 followed on 9 December 2026 | Dates and count: `checked` in the index copy. Exception: `unverified U2` |
| `p256` 0.13.2 | The adapters, the encoding and low-S rules, the corpora, and a later move to a newer line | Releases and advisories for 14 more packages | Last release 15 April 2023. Its companions `ecdsa` 0.16.9 and `elliptic-curve` 0.13.8 date from November 2023 | Dates and count: `checked` in the index copy. Maintenance: `unverified U8` |

Following upstream has a cost today: five advisories already apply to locked versions in this workspace ([baselines](#baselines), `internal`).

## What adopting would change

Nothing in this section was tried. What follows from tracked source is `checked`. Each effect on the library side cites its entry.

| Area | 0.14.0 | 0.13.2 |
| --- | --- | --- |
| Versions | Needs `ecdsa` 0.17, `elliptic-curve` 0.14 and `sha2` 0.11 (`checked` in the index copy). The lockfile holds `sha2` 0.10.9, `digest` 0.10.7, `signature` 2.2.0 and `rand_core` 0.6.4 | Needs `ecdsa` 0.16, `elliptic-curve` 0.13 and `sha2` 0.10. Their requirements on `digest` `^0.10.7`, `signature` `<2.3` and `rand_core` `^0.6.4` match the lockfile (`checked` in the index copy) |
| Policy exceptions | Seven new duplicates in the lockfile: `block-buffer`, `cpufeatures`, `crypto-common`, `digest`, `rand_core`, `sha2`, `signature` (`checked`, [offline resolution](#offline-resolution)). Which of them need an exception is `unverified U2` | No new duplicate (`checked`, the same). Other exceptions are `unverified U2` |
| Features | `ecdsa` enables arithmetic, SHA-256 and `ecdsa-core/algorithm`, which brings in `rfc6979`, the deterministic nonces for signing (`checked` in the manifest and index copies). Handfest does not need signing | `ecdsa` enables arithmetic, SHA-256 and `ecdsa-core/signing`, which also brings in `rfc6979` (`checked` in the index copy). Handfest does not need signing |
| Typed refusals | `InvalidSignatureScalar`, `PointAtInfinity`, `SignatureMismatch` and the key refusals may collapse into one error (`unverified U9`) | The same (`unverified U9`) |
| Key encodings | The library may accept more than 65-byte uncompressed keys. An adapter has to keep its own length and prefix check (`unverified U9`) | The same (`unverified U9`) |
| S forms | Today `verify_prehash` accepts both. If the library refuses high S, SSH-SK needs the `n - S` conversion before the call, or it refuses signatures it accepts today (`unverified U9`) | The same (`unverified U9`) |
| Ownership | Handfest stops owning field and point arithmetic. It owns the adapter, the upgrades and the policy exceptions | Handfest stops owning field and point arithmetic. It owns the adapter and depends on an older line |

For both lines, in tracked source (`checked`):

* **HF-105 expectations.** The [manifest](../../crates/handfest-anchors/tests/fixtures/p256/manifest.json) and the primitive tests name typed outcomes such as `verify:PointAtInfinity`. They change unless the adapter keeps its own checks. The WebAuthn tests also compare the text of `InvalidSignatureScalar` and `NotOnCurve`.
* **Rules that stay in-house.** `normalize_low_s` enforces low-S for WebAuthn. `decode_minimal_positive_be_u256` enforces minimal SSH mpints and DER integers. Both live in `p256.rs` and are not arithmetic a library replaces.
* **Public exports.** [lib.rs](../../crates/handfest-anchors/src/lib.rs) exports `P256PublicKey`, `P256Error` and `P256_UNCOMPRESSED_KEY_LEN`. `SshSkP256PublicKey::public_key` and `webauthn_p256_key_id` carry `P256PublicKey` in their signatures.
* **Direct callers.** All are in the anchors crate: [ssh_sk_p256.rs](../../crates/handfest-anchors/src/ssh_sk_p256.rs), [webauthn_p256.rs](../../crates/handfest-anchors/src/webauthn_p256.rs) and [webauthn_p256_signer.rs](../../crates/handfest-anchors/src/webauthn_p256_signer.rs). No other crate names `P256PublicKey` or `P256Error`.
* **Consumers of the adapters.** [keyid.rs](../../crates/handfest-cli/src/keyid.rs) uses `SshSkAnyPublicKey` and `WebauthnP256Credential`. The approver's [signer.rs](../../crates/handfest-approver/src/signer.rs) uses `SshSkAnySigner` and `WebauthnP256Signer`. The benchmark example [paper2_bench.rs](../../crates/handfest-cli/examples/paper2_bench.rs) calls `verify_webauthn_p256`, and Clippy with `--all-targets` builds it.
* **Default registry.** `AnchorRegistry::default_registry` registers both P-256 verifiers. The CLI, PEP, MCP, HTTP and exec crates verify through it.
* **Test signers.** The SSH-SK and WebAuthn tests sign with `test_sign_prehash_with_nonce` and `test_public_key_from_secret` from `p256.rs`. Removing the arithmetic means replacing them.

Two variants are not judged by the evaluation, and their effects are not known:

* A verify-only selection through a direct `ecdsa` dependency, which might avoid the signing code (`unverified U10`).
* A companion upgrade of `ed25519-dalek`, `sha2` and `rand_core`. `ed25519-dalek` 3.0.0 requires `sha2` `^0.11`, `signature` `^3` and `rand_core` `^0.10` (`checked` in the index copy), so it might remove the duplicates of 0.14.0 (`unverified U11`). It changes Ed25519 and needs its own evaluation with the Ed25519 tests.

## Earlier statements rechecked

An earlier comparison of 20 December 2026 used an HF-105 candidate. Each of its statements was compared again on 22 December 2026.

| # | Statement | Outcome | Compared with |
| --- | --- | --- | --- |
| 1 | Upstream says the curve arithmetic of 0.14.0 lacks an independent audit | **Confirmed** against the copy | README copy, digest above |
| 2 | 0.14.0 declares Rust 1.85 and `Apache-2.0 OR MIT`, which fits Handfest's Rust 1.88 | **Corrected.** The crate declares both. Packages selected with it declare more: `ecdsa` 0.17.1 and `elliptic-curve` 0.14.3 Rust 1.87, `sha2` 0.11.3 Rust 1.88. The example fits 1.88 with nothing to spare | Manifest and index copies, [Cargo.toml](../../Cargo.toml) |
| 3 | `ecdsa` enables SHA-256 and pulls in `sha2` 0.11, against 0.10.9 here and a policy that denies duplicates | **Corrected.** The feature link and versions are right. The policy is not met today: `getrandom` and `syn` are already locked twice and `cargo deny` fails | Manifest copy, [Cargo.lock](../../Cargo.lock), [deny.toml](../../deny.toml), the policy baseline |
| 4 | The small examples select 26 and 55 registry packages | **Confirmed** as an observation of 20 December 2026 | Both lockfile copies, SHA-256 `2de2f16f80384e737821ab00c526bb7e44e49d3857000b008a88d4025135ec01` and `45d3f5296ded141c8f13a6abbbbf6f4431b615821ca17777bf0cb2241834db08` |
| 5 | Seven names resolve twice: `block-buffer`, `cpufeatures`, `crypto-common`, `digest`, `rand_core`, `sha2` and `signature` | **Confirmed**, same date and limit | The second lockfile copy |
| 6 | Repeating the resolution offline gives identical lockfiles | **Confirmed** against the copy. Two new runs per example with `cargo +1.98.0 generate-lockfile --offline` gave the digests of row 4 each time | A disposable copy of the index entries of 20 December 2026. A current index may select other versions, `unverified U15` |
| 7 | The registry checksum of 0.14.0 is `d2c9239b2dbc807adbbe147e8cf72ea7450c3a0aabe62cb8e75ff4ec22e1f72a` | **Confirmed** against the copy. No archive was downloaded | Index copy, and the second lockfile copy |

The examples are two manifests, not this workspace. The first pins `sha2`, `ed25519-dalek` and `rand_core` at the versions locked here. The second adds `p256` 0.14.0 with only `ecdsa`. Both are given in full under [repeating the small examples](#commands-that-repeat-the-small-examples).

[Issue 19](https://github.com/feedback-loop-ai/handfest/issues/19) also calls the existing `ed25519-dalek` and `sha2` dependencies audited. This repository holds no evidence for that (`unverified U12`).

## Libraries not compared in depth

| Library | Reason | Where to start |
| --- | --- | --- |
| `ring` | Issue 19 names RustCrypto `p256`. No source on this library is held here, so nothing is asserted about it | `https://crates.io/crates/ring` |
| `aws-lc-rs` | The same | `https://crates.io/crates/aws-lc-rs` |
| `openssl` | The same | `https://crates.io/crates/openssl` |

## Unresolved questions

For the owner:

1. Will the project fund an independent review of the current verifier, and who commissions it?
2. Who maintains the P-256 arithmetic, and who approves policy exceptions? This record names nobody, because no source does.
3. If 0.14.0 fails the policy item as predicted, is an exception or a wider upgrade that includes Ed25519 acceptable?
4. Does house rule 11's "audited" require a named audit of the exact release? Neither side has one.
5. Who fixes the `cargo deny` failures of today's workspace, and should CI run it?
6. Which platforms must be tested before a release relies on this verifier?

For the reviewer, the packet lists eight [open questions](p256-review-packet.md#open-questions) on arithmetic, exceptional points, `x_R` at or above `n`, validation, encodings, the two S forms of SSH-SK, the constant-time comment and the signed transcripts.

## Review evidence still needed

**External independent review is outstanding** (`unverified U16`). Nothing in this record replaces it.

| Evidence | From whom | State |
| --- | --- | --- |
| Report on the current verifier and adapters, with the [packet's report fields](p256-review-packet.md#reviewer-report) | A party independent of the project | outstanding |
| Answers to the packet's eight open questions | The same | outstanding |
| A dated audit of a library's curve arithmetic for an exact release and features, if a library is to be adopted | The library's auditor | none located |
| The evaluation of each `p256` line | The project. This would be an internal result | not run |

## Unverified claims

| Entry | Not established | Command or source |
| --- | --- | --- |
| U1 | How either library treats the HF-105 corpora, including the 21 wrong-width signatures | No harness exists. Write a throwaway crate outside the workspace. Its inputs are the two tracked corpora in `crates/handfest-anchors/tests/fixtures/p256/` and the crate archive, with the checksum in the packet block `crate-archives` |
| U2 | What each line resolves to in this workspace with a current index, and whether it adds policy violations | [Adding a library](#commands-that-add-a-library) |
| U3 | Transitive licenses of either line | The same, `cargo deny check licenses` |
| U4 | Advisories published after 19 December 2026 | `cargo deny check advisories`, with network |
| U5 | Results on platforms other than Linux x86_64 | Current verifier: `python3 scripts/check-review-packet.py` on each Linux target, and the packet's blocks by hand elsewhere. A library: its harness from U1 on each target |
| U6 | That upstream serves the copied text today, and that no audit is published elsewhere | The packet block `upstream-statements`. Then the current text at `https://github.com/RustCrypto/elliptic-curves/tree/master/p256` |
| U7 | License and audit statement of 0.13.2 | [Reading 0.13.2](#commands-that-read-0132) |
| U8 | Whether upstream still fixes line 0.13, and that 0.14.0 is still current | `https://github.com/RustCrypto/elliptic-curves/security` and `https://index.crates.io/p2/56/p256` |
| U9 | Library error types, accepted key encodings and treatment of high S | The harness from U1. Documentation: `https://docs.rs/p256/0.14.0/p256/ecdsa/` and `https://docs.rs/p256/0.13.2/p256/ecdsa/` |
| U10 | Effects of a verify-only selection | [Adding a library](#commands-that-add-a-library), with `ecdsa` added directly and only its verification features |
| U11 | Effects of upgrading `ed25519-dalek`, `sha2` and `rand_core` together | The same clone, with the three workspace requirements raised, then `cargo deny check` and all Ed25519 tests |
| U12 | That `ed25519-dalek` and `sha2` are audited, as issue 19 says | No report is named. Start at `https://github.com/dalek-cryptography/curve25519-dalek` and `https://github.com/RustCrypto/hashes` |
| U13 | That either line builds on Rust 1.88 with what it adds | `cargo +1.88.0 check` in the throwaway crate from U1, at the versions from U2 |
| U14 | That the adapter and revocation tests pass with a library behind `verify_prehash` | The disposable adapter in the clone from U2, then the two commands of the adapter item |
| U15 | That a current index gives the counts of the small examples | [Repeating the small examples](#commands-that-repeat-the-small-examples) |
| U16 | That an independent party has reviewed the current verifier | No command exists. It needs an outside report |
| U17 | That HF-904 changes nothing here | See [below](#statements-bound-to-this-revision) |
| U18 | That the workspace tests pass on slow storage | See HF-910 [below](#statements-bound-to-this-revision) |

### Commands that add a library

Run them in a new empty directory, never in a working checkout. They need the network and cargo-deny 0.20.2. Use `0.13.2` for the other line, in another new directory.

```bash
set -euo pipefail
git clone https://github.com/feedback-loop-ai/handfest.git clone
cd clone
git checkout --detach 552f6662922a54398e3e20124a4b0cbf60648f4e
cargo fetch --locked
cargo deny fetch db
cargo deny --offline check > ../before.txt 2>&1 || echo "before: exit $?"
cargo add -p handfest-anchors p256@=0.14.0 --no-default-features --features ecdsa
git --no-pager diff -- Cargo.toml Cargo.lock crates/handfest-anchors/Cargo.toml
cargo fetch --locked
cargo deny --offline check > ../after.txt 2>&1 || echo "after: exit $?"
diff ../before.txt ../after.txt || true
```

Save them to a file and run it with `bash`. `cargo add` also updates the lockfile. If the diff shows that an existing version or requirement moved, the line fails the policy item. Both checks are expected to exit 3, because the workspace fails today. Compare the violations in the two reports by check, code, crate and version. Both reports must end with the four check results. A report without them is a failed run, not a baseline.

### Commands that repeat the small examples

Run them in a new empty directory outside any Cargo workspace. They need the network and Rust 1.98.0. They resolve metadata only and build nothing.

```bash
set -euo pipefail
export CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback
mkdir before proposed
cat > before/Cargo.toml <<'MANIFEST'
[package]
name = "metadata-only"
version = "0.0.0"
publish = false
edition = "2021"
rust-version = "1.88"
[lib]
path = "empty.rs"
[dependencies]
sha2 = { version = "=0.10.9", default-features = false }
ed25519-dalek = { version = "=2.2.0", default-features = false, features = ["rand_core"] }
rand_core = { version = "=0.6.4", features = ["getrandom"] }
MANIFEST
cp before/Cargo.toml proposed/Cargo.toml
echo 'p256 = { version = "=0.14.0", default-features = false, features = ["ecdsa"] }' >> proposed/Cargo.toml
for example in before proposed; do
  touch "$example/empty.rs"
  (cd "$example" && cargo +1.98.0 generate-lockfile)
  echo "$example: $(grep -c '^checksum = ' "$example/Cargo.lock") registry packages"
  awk -F'"' '/^name = /{print $2}' "$example/Cargo.lock" | sort | uniq -d | paste -sd, -
  sha256sum "$example/Cargo.lock"
done
```

On 23 December 2026 these lines ran offline (`CARGO_NET_OFFLINE=true`) with the index copy (`checked`). They gave 26 and 55 packages, no name twice in the first example, the seven names of row 5 in the second, and both digests of row 4. The package name and version are part of the lockfile, so other values change its digest. The `fallback` setting is the one used on 20 December. Leaving it out gave the same digests with this copy, but may not with a current index, which can also select newer versions.

### Commands that read 0.13.2

The archive goes into its own new directory. Nothing in it is built or executed. Save the lines to a file and run it with `bash`, so that a wrong digest stops it before the archive is unpacked.

```bash
set -euo pipefail
work=$(mktemp -d)
curl --fail --location --proto '=https' --output "$work/p256.crate" \
  https://static.crates.io/crates/p256/p256-0.13.2.crate
echo "c9863ad85fa8f4460f9c48cb909d38a0d689dba1f6f6988a5e3e0d31071bcd4b  $work/p256.crate" |
  sha256sum --check --strict
mkdir "$work/source"
tar --extract --gzip --file "$work/p256.crate" --directory "$work/source"
grep -E '^(license|rust-version)' "$work/source/p256-0.13.2/Cargo.toml"
grep -i -A 12 'security warning' "$work/source/p256-0.13.2/README.md"
```

## Internal test results

All results here are `internal`: runs by the project of its own tests. They are not a review or an audit. They come from Linux x86_64 with Rust 1.98.0 and an offline Cargo cache.

The first table was observed on 23 December 2026 at `ced8b84029b66ab2b0885eb7e38c3f9b25a3f531`. Later commits of this story change only this record.

| Check | Umask | Temporary files | Result |
| --- | --- | --- | --- |
| `cargo fmt --all -- --check` | 0077 | not used | Passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | 0077 | on disk | Passed |
| `cargo test --workspace --locked --no-fail-fast` | 0022 | on disk | **Failed**, exit 101. `audit_snapshot_stays_consistent_under_concurrent_writes` in `handfest-ledger`: `Storage("database is locked")`. 962 passed |
| `cargo test --workspace --locked --no-fail-fast` | 0002 | on disk | Passed, 963 tests |
| `cargo test --workspace --locked` | 0022, then 0002 | in memory | Passed once each, 963 tests |
| `cargo test --locked -p handfest-cli --features witness-ots` | 0077 | on disk | Passed, 90 tests |
| `python3 scripts/check-review-packet.py` | 0022, then 0002 | on disk | Exit 0 each time, `passed=8 failed=0 not_verified=5` |
| `python3 scripts/test-review-packet.py` | 0022, then 0002 | on disk | Passed each time, 29 tests |

The second table holds the earlier workspace test runs: at `62e03cfc2509e311d750a784ed807ef58c3d43c3` on 22 December 2026 and at `5e196c80fcaa1a77886100e5b68a86a12cb18c38` on 23 December 2026. The Rust sources, manifests and lockfile are the same at all three revisions.

| Check and revision | Umask | Temporary files | Result |
| --- | --- | --- | --- |
| `cargo test --workspace --locked` at `62e03cf` | 0022 | on disk | Passed, 963 tests |
| The same | 0002 | on disk | **Failed**, exit 101. `concurrent_writers_preserve_contiguous_checkpoint_chain_and_consistent_reader_audit` in `handfest-ledger`: `Storage("database is locked")`. 787 tests passed before the run stopped, and 23 targets did not run |
| The same with `--no-fail-fast`, at `62e03cf` | 0002 | on disk | **Failed**, exit 101. `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors` in `handfest-ledger`: `hot rollback journal … requires recovery before read-only audit`. 962 passed |
| `cargo test --workspace --locked` at `62e03cf` | 0022, then 0002 | in memory | Passed once each, 963 tests |
| `cargo test --workspace --locked --no-fail-fast` at `5e196c8` | 0022, then 0002 | on disk | Passed once each, 963 tests |
| `cargo test --workspace --locked` at `5e196c8` | 0022, then 0002 | in memory | Passed once each, 963 tests |

* **The three failures stand.** No pass on disk replaces them, because nothing that could fix the tests changed. For temporary files on disk, the requirement that the workspace tests pass under umask 0022 and 0002 is not reliably met under either.
* **The umask is not the likely cause.** On 22 December `cargo test --locked -p handfest-ledger --no-fail-fast` ran eight times on disk under each umask, in turn. Two of eight runs failed under 0022 and two of eight under 0002, always in one of the four ledger tests that the [HF-105 record](p256-conformance.md#failed-attempts) lists. This story changes nothing in `handfest-ledger`.
* **In-memory runs say nothing about slow disks.** The defect is open and belongs to HF-910.
* **Not run.** The five network blocks of the packet against their real sources, every library item of the [evaluation](#library-evaluation), `cargo deny check advisories` against a current database, and any test on another platform.

The two [baselines](#baselines) and the release-mode tests in the [packet](p256-review-packet.md#environment) are internal results too.

## Statements bound to this revision

The comparison holds for the content of `552f6662922a54398e3e20124a4b0cbf60648f4e`. None of the four stories below is in this checkout, so nothing is said about conflicts or compatibility with them.

| Story | Statement bound to this revision | Recheck at integration |
| --- | --- | --- |
| HF-107, separate evidence for identity, signature, seal and authenticator | The reviewed digests, the adapter results and proof fields, the public exports and the list of callers | Run `python3 scripts/check-review-packet.py` and `python3 scripts/test-review-packet.py` on the integrated revision. A digest failure names each changed file. Reread the callers, then reissue the packet with new digests |
| HF-910, ledger timing. It has no story file here. The [HF-105 record](p256-conformance.md#failed-attempts) assigns the defect to it | The workspace results under [internal test results](#internal-test-results) | Run `cargo test --workspace --locked` with `TMPDIR` on a disk. The result on slow storage is `unverified U18`. Nothing else is said about HF-910 |
| HF-904, installed guidance and the selected home | None is expected to be affected. Its [brief](../../backlog/stories/HF-904.md) names no verifier or dependency file (`unverified U17`) | Compare its `git diff --name-only` with the packet's reviewed files, then run `python3 scripts/check-review-packet.py` |
| HF-907, popup confirmation | The approver's use of `SshSkAnySigner` and `WebauthnP256Signer` among the adoption effects | Reread [signer.rs](../../crates/handfest-approver/src/signer.rs) and other uses of those two types, then run `python3 scripts/check-review-packet.py` |

**No default gate runs the packet.** CI, the release workflow and `cargo test` stay green when a reviewed file changes. The runner alone does not notice a block that was removed from the packet. Its tests do. Run both whenever the packet or a reviewed file changes:

```bash
python3 scripts/check-review-packet.py
python3 scripts/test-review-packet.py
```

# P-256 verifier: packet for an independent review

This packet lets an outside reviewer identify, build and check Handfest's P-256 verifier from a clone of this repository and the public sources named here. It contains no review. **No independent review of this code is known** (`unverified U6`). Everything the project has run is an internal test result.

The project owner keeps this verifier for v0.1, and the review this packet asks for is still open under that decision.

The [decision record](p256-dependency-decision.md) explains why the review is wanted. The reviewer does not need it.

## Claim classes

| Class | Meaning |
| --- | --- |
| `checked` | Compared with a tracked file or a named copy while this packet was written |
| `internal` | Result of a test or Brokkr review run by the project. Never an audit |
| `upstream` | What an upstream party declares. Not shown to be true or still current |
| `external` | Evidence from a party independent of the project. There is none today |
| `unverified U<n>` | Not established. The [register](#unverified) holds the command or source |

## Content under review

* The reviewed files are those of `26909467aeefa215404da395070aa06e294e9b36`, the content revision (`checked` against its Git objects). It adds the stories merged since the earlier basis `a5fadd82627fe6b41a3dfe00aec59f7898008591`, among them the trust policy, limits over time and the authentication of stored revocations. The decision record lists what changed [for v0.1](p256-dependency-decision.md#hf-111-recheck) and [with the Ed25519 update after it](p256-dependency-decision.md#ed25519-update-recheck). The digests in [reviewed-files](#1-reviewed-files) identify them.
* The packet cannot name its own commit. The third line below finds it. Check out that revision, because a later one may change a reviewed file. These steps were followed against a local clone only (`unverified U5`).

```text
git clone https://github.com/feedback-loop-ai/handfest.git
cd handfest
revision=$(git log -1 --format=%H -- docs/reference/p256-review-packet.md scripts/check-review-packet.py)
git checkout --detach "$revision"
```

* The query leaves out a later commit that changes only `scripts/test-review-packet.py` or the decision record. The record in that checkout can therefore lack later corrections and test results. Read the current one with `git show origin/HEAD:docs/reference/p256-dependency-decision.md`.
* Run the `fetch` block once, with network access. Then `python3 scripts/check-review-packet.py` clones the checked-out commit again and runs every offline block below. It exits 0 and ends with `passed=10 failed=0 not_verified=5`, the revision and the umask (`internal`). It refuses a revision that holds a committed symbolic link anywhere, because a link could bring in content from outside the clone. The content revision holds none (`checked` with `git ls-tree -r`).
* The runner alone does not notice a block or file that was removed from this packet. `python3 scripts/test-review-packet.py` does. It also damages disposable clones to show that the runner fails (`internal`).
* The runner is a convenience. To run a block by hand, save its lines to a file outside the clone and run `bash -euo pipefail <file>` from the repository root. Without these options a failed comparison in the middle of a block can go unnoticed. An `expect` line `<count> <prefix>` means that exactly `count` output lines start with `prefix`.

## Scope

| In scope | Files |
| --- | --- |
| Field, scalar and point arithmetic, key validation, ECDSA verification | [p256.rs](../../crates/handfest-anchors/src/p256.rs) |
| OpenSSH security-key signatures (`ssh-sk-p256`) | [ssh_sk_p256.rs](../../crates/handfest-anchors/src/ssh_sk_p256.rs), [ssh_sk.rs](../../crates/handfest-anchors/src/ssh_sk.rs) |
| WebAuthn assertions (`webauthn-p256`) and their signer | [webauthn_p256.rs](../../crates/handfest-anchors/src/webauthn_p256.rs), [webauthn_p256_signer.rs](../../crates/handfest-anchors/src/webauthn_p256_signer.rs), [fido2.rs](../../crates/handfest-anchors/src/fido2.rs) |
| Registry, envelope checks and hex decoding in the anchors crate | [lib.rs](../../crates/handfest-anchors/src/lib.rs), [revocation.rs](../../crates/handfest-anchors/src/revocation.rs), [error.rs](../../crates/handfest-anchors/src/error.rs), [lower_hex.rs](../../crates/handfest-anchors/src/lower_hex.rs) |
| Bytes that are signed, and decoding of client data | [envelope.rs](../../crates/handfest-core/src/envelope.rs), [base64.rs](../../crates/handfest-core/src/base64.rs), [exact_json.rs](../../crates/handfest-core/src/exact_json.rs), [json_num.rs](../../crates/handfest-core/src/json_num.rs) |
| Evidence that an adapter records, seals and binds to the envelope | anchors [evidence.rs](../../crates/handfest-anchors/src/evidence.rs), core [evidence.rs](../../crates/handfest-core/src/evidence.rs), [evidence/properties.rs](../../crates/handfest-core/src/evidence/properties.rs) |
| Returned proof and its shape check, in part (see below) | [gate.rs](../../crates/handfest-core/src/gate.rs), [gate/evaluation.rs](../../crates/handfest-core/src/gate/evaluation.rs), [gate_errors.rs](../../crates/handfest-core/src/gate_errors.rs), core [revocation.rs](../../crates/handfest-core/src/revocation.rs), [lib.rs](../../crates/handfest-core/src/lib.rs) |
| Tests of the verifier, both adapters and the signer, including [webauthn_p256_tests.rs](../../crates/handfest-anchors/tests/webauthn_p256_tests.rs) through the public API | The test files in [reviewed-files](#1-reviewed-files) |
| Fixtures and build inputs | The remaining files in [reviewed-files](#1-reviewed-files) |

**Files in scope in part.** In `gate.rs`, `gate/evaluation.rs`, `gate_errors.rs`, core `revocation.rs` and core `lib.rs`, the packet asks only about the proof types, the actor and assurance enums and the proof-shape check. The policy gate, chain revocation and revocation text in those files are out of scope. The policy gate includes the profile-aware decision, the trust policy, limits over time, lists and the refusal of profiled mandates, with their error codes. So are the verifiers of other schemes that share a file with P-256 code, such as the Ed25519 ones in `ssh_sk.rs` and `fido2.rs`.

`json_num.rs` scans the numbers in WebAuthn client data for `exact_json.rs`.

**On the path and out of scope.** The adapters run this code, or it calls them (`checked` in the source), but the packet asks for no opinion on it:

* `crates/handfest-core/src/ast/`: `KeyId::parse`, the actor and mandate types, timestamp and quoted-text validation, and the decimal type that the JSON number scanner uses.
* `crates/handfest-core/src/cnl.rs`: `parse_canonical` for mandate text.
* `crates/handfest-anchors/src/revocation_authenticator.rs`: hands the fields of a stored revocation to `verify_revocation_with` of the reviewed set. It holds no cryptography.
* `crates/handfest-core/src/cnl/render.rs`: `try_render_canonical` and `render_canonical` for mandate text.
* `crates/handfest-core/src/profile/mod.rs`: `ProfileRef` and `ProfileDigest`, the types that `parse_canonical` builds from an optional `PROFILE` line.
* The text parser and renderer in core `revocation.rs`.
* The registry crates `sha2`, `hex` and `serde`, and the standard library.

**All other code is out of scope:** the other verifiers, `signer.rs`, the other crates and the policy gate. The profile vocabulary (`profile/decode.rs`, `profile/validation.rs` and the registry in `profile/mod.rs`) and its evaluation belong to the policy gate. No adapter calls them (`checked` in the source). The commands compile some of it. Open question 8 asks only whether an adapter binds the text it is given, not whether that text is parsed correctly. What a verified signer may do is decided elsewhere.

**Tests outside the reviewed set**, although some of them run code of the set:

* The test files of the core files, such as `crates/handfest-core/src/evidence/tests.rs`, `crates/handfest-core/src/exact_json_tests.rs` and `crates/handfest-core/tests/`. A test module written inside a listed file is part of that file.
* The anchors integration tests of other schemes, chains and cross-anchor evidence: every file under `crates/handfest-anchors/tests/` that the list does not name.
* The tests of the consumers, among them `crates/handfest-approver/tests/webauthn_p256_tests.rs`, `crates/handfest-cli/tests/webauthn_p256_cli_tests.rs` and `crates/handfest-cli/tests/ssh_sk_p256_cli_tests.rs`. The one MCP revocation test of HF-105 is in the set.

Authenticator hardware and key generation are out of scope too. The verifier handles public inputs only.

### Open questions

No independent party has answered these. A reviewer may add others.

1. **Arithmetic.** Are the carries and the final reductions right in `u256_add`, `u256_sub`, `Modulus::add`, `Modulus::sub`, `mont_mul`, `mac_row` and `reduce_row`? Are the constants for `p`, `n`, `R`, `R²`, the Montgomery inverses, `b` and the generator right?
2. **Exceptional points.** Do `JacobianPoint::add` and `double` handle infinity, equal points and inverse points in every order that `mul_add` can reach, including a key equal to `G` or `-G`, where `G + Q` is precomputed?
3. **`x_R` at or above `n`.** `verify_prehash` reduces the affine x-coordinate once modulo `n` before comparing it with `r`. Is that right for every value in `[n, p)`?
4. **Key and scalar validation.** Does `from_sec1_uncompressed` refuse every encoding except a 65-byte point on the curve? Are `r` and `s` outside `1..n` always refused?
5. **Encoding strictness.** Do the SSH mpint and DER parsers accept exactly one encoding of each scalar and refuse trailing bytes, wrong lengths and negative values?
6. **Two S forms.** SSH-SK accepts low-S and high-S signatures, so a signature can be re-encoded without the key. WebAuthn refuses high-S. Is either rule a risk for how Handfest stores and compares signed mandates?
7. **Constant-time comment.** The module comment in `p256.rs` says "constant-time", yet `mul_add` branches on scalar bits (`checked` in the source). The inputs are public in verification. Is the comment misleading, and does anything secret reach this code?
8. **Signed transcript.** Does each adapter bind the domain, the mandate or revocation text and all envelope metadata into the bytes it verifies? The mandate text may hold a `PROFILE` line with an ID and a digest, which the adapters treat like any other line. For SSH-SK, that includes the namespace, application, flags and counter. For WebAuthn, it includes the challenge, relying party, origin, type and flags.
9. **Returned evidence.** Does each adapter record only what its signature check established? SSH-SK records user presence as verified, and user verification as claimed only when flag `0x04` is set. WebAuthn records both as verified (`checked` in the source). Does the SHA-256 binding digest tie this evidence to the exact envelope and assertion?

The public functions `authenticate_mandate_evidence` and `authenticate_revocation_evidence` in anchors `evidence.rs` trust the verifier callback they are given: they check the shape and binding of what it returns, not its signature check (`checked` in the source). `attach_mandate_evidence` and `attach_revocation_evidence` accept only the sealed result, and so rest on the same trust.

### Known limits of the internal tests

| Limit | Severity | State | Class |
| --- | --- | --- | --- |
| No selected NIST `Qx`, `Qy`, `R` or `S` value is shorter than 32 bytes | low | open | `checked` in the fixture |
| The fixture loader `parse_corpus` treats every suite other than NIST as Wycheproof | low | open | `checked` in [p256_conformance.rs](../../crates/handfest-anchors/tests/p256_conformance.rs) |
| 21 Wycheproof signatures are not 64 bytes long. `verify_prehash` cannot receive them, so they say nothing about it | not rated | by design | `internal` |

## Environment

| Item | Value | Class |
| --- | --- | --- |
| Toolchain | Rust 1.98.0, pinned in [rust-toolchain.toml](../../rust-toolchain.toml). The workspace declares Rust 1.89 as its minimum | `checked` |
| Features | None selected. `handfest-anchors` declares none | `checked` in its [manifest](../../crates/handfest-anchors/Cargo.toml) |
| Platform | Linux on x86_64 is the only platform with internal test results | `internal` |
| Release build | `cargo test --release --offline --locked -p handfest-anchors` passed on that platform at the content revision, 226 tests, on 26 December 2026 | `internal` |
| Other platforms | No result | `unverified U3` |
| Tools | `git`, `bash`, GNU coreutils, `awk`, `grep`, Python 3, Cargo and a C compiler and linker for the SQLite source that one check builds. The network blocks also need `curl` and `cmp` | `internal` |
| Dependencies | Registry packages at the versions and checksums in [Cargo.lock](../../Cargo.lock) | `checked` |

## Public sources

| Source | Identifier | SHA-256 |
| --- | --- | --- |
| NIST CAVP `186-4ecdsatestvectors.zip` | [Archive](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-4ecdsatestvectors.zip) | `fe47cc92b4cee418236125c9ffbcd9bb01c8c34e74a4ba195d954bcb72824752` |
| `186-4ecdsatestvectors/SigVer.rsp` in it | Retained as `nist-cavp-fips186-4-sigver.rsp` | `e9841c3d12e323042751460d0b8ef4bc59c2640105ec7da4852775f80ab10191` |
| Wycheproof `ecdsa_secp256r1_sha256_p1363_test.json` | [Commit `c0cfeee0654850a5f407628a00381e6e685227cd`](https://github.com/C2SP/wycheproof/blob/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1/ecdsa_secp256r1_sha256_p1363_test.json) | `c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986` |
| Wycheproof `LICENSE` | The same commit. Retained as `LICENSE.wycheproof` | `58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd` |
| `p256` 0.14.0 `README.md` | [Commit `27e62fdf973ef5f1b0a81d4577bec0aa323cde5f`](https://github.com/RustCrypto/elliptic-curves/blob/27e62fdf973ef5f1b0a81d4577bec0aa323cde5f/p256/README.md) | `b555f21e306f2a7e12b3db3fa1e9ebbfe8fd25713c0a3e9485ecb51f9c67b2a6` |
| `p256` 0.14.0 `Cargo.toml` | [The same commit](https://github.com/RustCrypto/elliptic-curves/blob/27e62fdf973ef5f1b0a81d4577bec0aa323cde5f/p256/Cargo.toml) | `b6d6adebb746b9b3d90bde1deafbfe541240807e36e13d282dcaa49923b6b388` |
| `p256-0.14.0.crate` | [crates.io](https://static.crates.io/crates/p256/p256-0.14.0.crate) | `d2c9239b2dbc807adbbe147e8cf72ea7450c3a0aabe62cb8e75ff4ec22e1f72a` |
| `p256-0.13.2.crate` | [crates.io](https://static.crates.io/crates/p256/p256-0.13.2.crate) | `c9863ad85fa8f4460f9c48cb909d38a0d689dba1f6f6988a5e3e0d31071bcd4b` |

The digests of the three retained fixtures were compared with the tracked files (`checked`). The NIST archive digest is repeated from the [HF-105 record](p256-conformance.md#sources) (`internal`). On 23 December 2026 the two `p256` files were compared again with copies taken on 20 December 2026, and the two archive checksums with a copy of the registry index of that date (`checked`). Nothing was downloaded for this packet. Whether upstream serves the same bytes today is `unverified U1` and `unverified U2`.

If a source cannot be reached, this stays unreproduced:

| Unreachable | Not reproduced | What still holds |
| --- | --- | --- |
| NIST archive | That the retained NIST file is upstream's | Its digest above, and the block `corpora` |
| Wycheproof | That the retained corpus and license are upstream's | Their digests above, and the block `corpora` |
| `p256` commit or archives | The statements about `p256` in the decision record | The digests above. Nothing about Handfest's own verifier changes |

The case format, the terms and how the expectations were computed are in the [HF-105 record](p256-conformance.md#sources). Its own reproduction steps need another revision and inputs that are not in Git, so this packet does not use them.

## Commands

Every result named under `expect` is `internal`. It was observed on Linux x86_64 and shows what the project's own tests do. It does not show that the code is correct.

### 0. Fill the Cargo cache

```sh packet:fetch tools:cargo network
cargo fetch --locked
```

### 1. Reviewed files

One `sha256sum` call checks the 42 files below, and each has its own `expect` line. Any difference in any of them fails the block. The `awk` command prints every line that is not `OK` last, so the name of an altered file is always among the last lines that the runner shows.

```sh packet:reviewed-files tools:sha256sum,awk
set -o pipefail
sha256sum --check --strict 2>&1 <<'DIGESTS' | awk '/: OK$/ { print; next } { late[++n] = $0 } END { for (i = 1; i <= n; i++) print late[i] }'
dc7f0eb44aadbc98cdb1ee5dcb906aeabdc8702894138357553386a5b5465036  crates/handfest-anchors/src/p256.rs
7efe4792dabb7cc4c410f5816400f9bcac75a73baa27152ebca62ca7af3daca7  crates/handfest-anchors/src/p256_tests.rs
7ef3ef54b585d1e679ef9449b632192a1ba8f90524ae4636a58450294a6426d2  crates/handfest-anchors/src/ssh_sk_p256.rs
67f5e01cdcbc4c0ea035a4d552f406adce42dda0dda14c2121389a3eafccdd71  crates/handfest-anchors/src/ssh_sk_p256_tests.rs
69fa243329eec7f49de3e8ff9f75230544fd4ab8b997e5eef693353e57f9fe29  crates/handfest-anchors/src/ssh_sk.rs
0186c982199ddc574e027e1ffe65d16ea25ffdf864501cb209028c3d16085b93  crates/handfest-anchors/src/webauthn_p256.rs
f4585bbdf1aeffe98d3cce19aafcb1164f0ea909ad1abc7804becdd0b5abc23d  crates/handfest-anchors/src/webauthn_p256_tests.rs
81c5d82cb5a262fa083275427f15b6e6c35795f11e05efa7c470081741e4e3e2  crates/handfest-anchors/src/webauthn_p256_signer.rs
1d4cd2eb5e1fd7be390736945311b258345831dedd47cd7428ad1808c6caaf52  crates/handfest-anchors/src/webauthn_p256_signer_tests.rs
a490af158ea795b90d552be9af10c50f1eed63e0146bf50e983818b9f403c0eb  crates/handfest-anchors/src/fido2.rs
c6c9028184e5465a3b7d39df4fa73973b8f783adee2d2117313e26a80e69772c  crates/handfest-anchors/tests/webauthn_p256_tests.rs
3572d0f17da46a8a1f1a21411772d3de0db9c247a91eefca1b06c294cffd1bb6  crates/handfest-anchors/src/lib.rs
1acf7650376ccf9fdefc9eded58239b864f6b55c94aa3029587f37c557d42260  crates/handfest-anchors/src/revocation.rs
603124de64b7ce415bc902de3a49b93f4c22679de3203f87a0636fec05504818  crates/handfest-anchors/src/error.rs
031e4cc67bad830fb33d028ac7d5ac010b58dadbdef78e7d66f757a938283c83  crates/handfest-anchors/src/lower_hex.rs
1bc2a3d27e0eeeb7183994e7bdf184b4e2bb97590a5eb1fdf4a94c7ed02d14d3  crates/handfest-anchors/src/evidence.rs
dc4f4e3649a549031a64c628242bde4de8dea785c8d49bb78d05d24b2abcec26  crates/handfest-core/src/base64.rs
8514853f9cf89edcc0c9534c8a1179bb14fb8a40303f76993dad428c862b3516  crates/handfest-core/src/exact_json.rs
a7159e042e93e9b529950008bf4caf6c0e87818b88cab1e92a5efd8e864693bc  crates/handfest-core/src/json_num.rs
a685ce40b0188c33f4c9f253e7f2a4acff115dbe4f27ce973366afe348cc69e2  crates/handfest-core/src/envelope.rs
e75d5eace27178f9721151897eb9449ebc3978edb09a8fc55e14b269c2ec5615  crates/handfest-core/src/lib.rs
09f2350e9ec399db4e1a6723557e3ed3665d01b8af14e23571b1c499ea046c68  crates/handfest-core/src/gate.rs
e5ace86cced45a28e60f25fe293d1c35d9f7226ede92e49e610f4a2d0d1135e0  crates/handfest-core/src/gate/evaluation.rs
8fa25bce037febd0218e818f731a89135e3b45181929600d9df20f6870175880  crates/handfest-core/src/gate_errors.rs
a011318ce4cf930a69aea8874ec87bd02284423a19aa2b72e8f696d335fc2cb4  crates/handfest-core/src/revocation.rs
fc16164626b7563b1cadb47a9b7d3478ce21e9f3fc7b58d7f3f1c1448bda4807  crates/handfest-core/src/evidence.rs
2bac2068139b88be1724e66b24f3ebae881a4b9c4c6118ce390d5c9944e4b103  crates/handfest-core/src/evidence/properties.rs
c16e237198d3a95289ebfdeba829eccc39135de07053da7efeae76aaf664ab35  crates/handfest-anchors/tests/p256_conformance.rs
e9841c3d12e323042751460d0b8ef4bc59c2640105ec7da4852775f80ab10191  crates/handfest-anchors/tests/fixtures/p256/nist-cavp-fips186-4-sigver.rsp
c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986  crates/handfest-anchors/tests/fixtures/p256/ecdsa_secp256r1_sha256_p1363_test.json
58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd  crates/handfest-anchors/tests/fixtures/p256/LICENSE.wycheproof
079d984d348978a4921a1a690f4f9e2b9620ef13b4c71460b1564351aa86a499  crates/handfest-anchors/tests/fixtures/p256/manifest.json
3a45c545483a5c7f13b233664b4055ddcf23d7eb0ea3d3394d8a3905dd6e643f  crates/handfest-anchors/tests/fixtures/p256/.gitattributes
86b60a3edc9a497e2fcb75440423828099c76466cf327aac9c2652ee18ba52e6  crates/handfest-mcp/tests/p256_revocation_conformance.rs
5130f97cdd447d50ea5a5a6ba773abb6336621c4e0f6e16317e52771ad61cbec  crates/handfest-mcp/tests/fixtures/hf105-ssh-sk-p256-revocation.json
141f89281a32d669c49f6e3777c5e527005512bc162af990ce55998884ed9bdc  Cargo.toml
b706cc51671ea3717717c9992e46109f5a7bb6f429bf338bb97ff9b66497ea22  Cargo.lock
99b120f9f83d21c0cf550b72252676a366b866ce0ca5ee6309aed7d5dd0886a7  crates/handfest-anchors/Cargo.toml
70c48d13e8fbc57265b4282dc52c3e74bf36424a92cda619202a836e5017c976  crates/handfest-core/Cargo.toml
cb1b1fcced361c44e20f5c1f058e9fbaf4a14cedeabba002da92dcfe02408ab0  crates/handfest-mcp/Cargo.toml
6050fb579f6cc0a1637610a074169c91604c335f99cb92538053ec9a085fddb1  deny.toml
2d4ec63fa017442c601706b110ad05a05a7a075714832a9eb7f0914565fa30ad  rust-toolchain.toml
DIGESTS
```

```expect:reviewed-files
1 crates/handfest-anchors/src/p256.rs: OK
1 crates/handfest-anchors/src/p256_tests.rs: OK
1 crates/handfest-anchors/src/ssh_sk_p256.rs: OK
1 crates/handfest-anchors/src/ssh_sk_p256_tests.rs: OK
1 crates/handfest-anchors/src/ssh_sk.rs: OK
1 crates/handfest-anchors/src/webauthn_p256.rs: OK
1 crates/handfest-anchors/src/webauthn_p256_tests.rs: OK
1 crates/handfest-anchors/src/webauthn_p256_signer.rs: OK
1 crates/handfest-anchors/src/webauthn_p256_signer_tests.rs: OK
1 crates/handfest-anchors/src/fido2.rs: OK
1 crates/handfest-anchors/tests/webauthn_p256_tests.rs: OK
1 crates/handfest-anchors/src/lib.rs: OK
1 crates/handfest-anchors/src/revocation.rs: OK
1 crates/handfest-anchors/src/error.rs: OK
1 crates/handfest-anchors/src/lower_hex.rs: OK
1 crates/handfest-anchors/src/evidence.rs: OK
1 crates/handfest-core/src/base64.rs: OK
1 crates/handfest-core/src/exact_json.rs: OK
1 crates/handfest-core/src/json_num.rs: OK
1 crates/handfest-core/src/envelope.rs: OK
1 crates/handfest-core/src/lib.rs: OK
1 crates/handfest-core/src/gate.rs: OK
1 crates/handfest-core/src/gate/evaluation.rs: OK
1 crates/handfest-core/src/gate_errors.rs: OK
1 crates/handfest-core/src/revocation.rs: OK
1 crates/handfest-core/src/evidence.rs: OK
1 crates/handfest-core/src/evidence/properties.rs: OK
1 crates/handfest-anchors/tests/p256_conformance.rs: OK
1 crates/handfest-anchors/tests/fixtures/p256/nist-cavp-fips186-4-sigver.rsp: OK
1 crates/handfest-anchors/tests/fixtures/p256/ecdsa_secp256r1_sha256_p1363_test.json: OK
1 crates/handfest-anchors/tests/fixtures/p256/LICENSE.wycheproof: OK
1 crates/handfest-anchors/tests/fixtures/p256/manifest.json: OK
1 crates/handfest-anchors/tests/fixtures/p256/.gitattributes: OK
1 crates/handfest-mcp/tests/p256_revocation_conformance.rs: OK
1 crates/handfest-mcp/tests/fixtures/hf105-ssh-sk-p256-revocation.json: OK
1 Cargo.toml: OK
1 Cargo.lock: OK
1 crates/handfest-anchors/Cargo.toml: OK
1 crates/handfest-core/Cargo.toml: OK
1 crates/handfest-mcp/Cargo.toml: OK
1 deny.toml: OK
1 rust-toolchain.toml: OK
```

### 2. Toolchain

```sh packet:toolchain tools:cargo,rustc
cargo --version
rustc --version
```

```expect:toolchain
1 cargo 1.98.0 (
1 rustc 1.98.0 (
```

### 3. Primitive corpora

15 NIST cases: 3 accepted, 12 refused. 262 Wycheproof cases: 173 accepted, 68 refused, 21 unsupported. The third line counts five digest and accounting checks of the fixtures, not signatures. The other tests in this target check that the fixture loader refuses malformed input.

```sh packet:corpora tools:cargo,cc
cargo test --offline --locked -p handfest-anchors --test p256_conformance -- --show-output
```

```expect:corpora
1 HF105 {"check":"p256_conformance_nist_sigver","counts":{"accepted":3,"declared":15,"executed":15,"refused":12,"unsupported":0}}
1 HF105 {"check":"p256_conformance_wycheproof_p1363","counts":{"accepted":173,"declared":262,"executed":241,"refused":68,"unsupported":21}}
1 HF105 {"check":"p256_conformance_fixture_integrity","counts":{"accepted":5,"declared":5,"executed":5,"refused":0,"unsupported":0}}
1 test result: ok. 28 passed; 0 failed; 0 ignored;
```

### 4. Primitive unit tests

RFC 6979 vectors in both S forms, key and scalar bounds, the point at infinity and an affine x-coordinate above `n`.

```sh packet:primitive tools:cargo,cc
cargo test --offline --locked -p handfest-anchors --lib -- --exact \
  p256::tests::affine_x_greater_than_n_reduces_modulo_n \
  p256::tests::normalize_low_s_maps_both_twins_to_the_lower_and_refuses_non_scalars \
  p256::tests::public_key_validation_rejects_length_prefix_range_and_off_curve \
  p256::tests::rfc6979_a25_sample_and_test_vectors_verify_both_low_and_high_s \
  p256::tests::scalar_bounds_infinity_and_edge_cases_are_strictly_enforced
```

```expect:primitive
1 test result: ok. 5 passed; 0 failed; 0 ignored;
```

### 5. SSH-SK adapter

Four cases: both S forms are accepted, a redundant zero byte before `r` or `s` is refused.

```sh packet:adapter-ssh-sk tools:cargo,cc
cargo test --offline --locked -p handfest-anchors --lib \
  ssh_sk_p256::tests::p256_conformance_ssh_sk -- --exact --show-output
```

```expect:adapter-ssh-sk
1 HF105 {"check":"p256_conformance_ssh_sk","counts":{"accepted":2,"declared":4,"executed":4,"refused":2,"unsupported":0}}
1 test result: ok. 1 passed; 0 failed; 0 ignored;
```

### 6. WebAuthn adapter

Six cases: low-S is accepted. High-S, a redundant zero byte in either integer and a trailing byte inside or outside the DER sequence are refused.

```sh packet:adapter-webauthn tools:cargo,cc
cargo test --offline --locked -p handfest-anchors --lib \
  webauthn_p256::tests::p256_conformance_webauthn -- --exact --show-output
```

```expect:adapter-webauthn
1 HF105 {"check":"p256_conformance_webauthn","counts":{"accepted":1,"declared":6,"executed":6,"refused":5,"unsupported":0}}
1 test result: ok. 1 passed; 0 failed; 0 ignored;
```

### 7. Returned evidence

One test per P-256 adapter, for human and organization signers. It checks which properties each adapter records for a grant and a revocation, that the evidence is bound to its own envelope, and that a second valid assertion on the same act does not match it.

```sh packet:evidence tools:cargo,cc
cargo test --offline --locked -p handfest-anchors --lib -- --exact \
  ssh_sk_p256::tests::hf107_ssh_sk_p256::hf107_ssh_sk_p256_human_org_attributed_flags_binding_and_namespaces \
  webauthn_p256::tests::hf107_webauthn_p256::hf107_webauthn_human_org_attributed_pinned_custom_origin_and_flags
```

```expect:evidence
1 test result: ok. 2 passed; 0 failed; 0 ignored;
```

### 8. Signed revocation through MCP

One signed SSH-SK revocation is accepted with its pinned identifiers. The same envelope with one bit of `s` flipped is refused.

```sh packet:mcp-revocation tools:cargo,cc
cargo test --offline --locked -p handfest-mcp --test p256_revocation_conformance
```

```expect:mcp-revocation
1 test result: ok. 1 passed; 0 failed; 0 ignored;
```

### 9. Packages locked at two versions

The lockfile holds one name twice. [deny.toml](../../deny.toml) denies duplicate versions with one exception, `syn` 2.0.119, which a build-time crate of `curve25519-dalek` needs. With it, `cargo deny` passes at the content revision (`internal`, see the [recheck](p256-dependency-decision.md#ed25519-update-recheck)).

```sh packet:duplicate-versions tools:awk,sort,uniq,paste
awk -F'"' '/^name = /{print $2}' Cargo.lock | sort | uniq -d | paste -sd, -
```

```expect:duplicate-versions
1 syn
```

### 10. Recorded owner decision

This block checks the project's own record: that the [decision](p256-dependency-decision.md#status) for v0.1 is there once, with its text, date and scope. It tells a reviewer nothing about the verifier.

```sh packet:owner-decision tools:grep,awk
record=docs/reference/p256-dependency-decision.md
grep -Fx 'Owner decision for v0.1: **keep the current verifier**, made on 2026-12-23 by the project owner.' "$record"
grep -Fx "> Keep Handfest's own P-256 verifier for v0.1. Do not describe it as independently reviewed. An independent review and an evaluation of p256 in a disposable copy stay open before the choice is treated as final." "$record"
grep -Fx 'The decision is for one release, v0.1. It closes no gap, accepts no library and is no evidence that the verifier is correct.' "$record"
awk '/^Owner decision/ { n++ } END { if (n == 1) print "decision-lines 1"; else { print "found " n + 0 " lines that start Owner decision"; exit 1 } }' "$record"
```

```expect:owner-decision
1 Owner decision for v0.1: **keep the current verifier**, made on 2026-12-23 by the project owner.
1 > Keep Handfest's own P-256 verifier for v0.1. Do not describe it as independently reviewed.
1 The decision is for one release, v0.1. It closes no gap, accepts no library
1 decision-lines 1
```

### 11. Public sources

These four blocks need the network. They write only to a new temporary directory and execute nothing they download. Each is expected to exit 0 and stops at the first failed download or comparison. None was run against its real source while this packet was written (`unverified U1`, `unverified U2`).

```sh packet:nist-upstream tools:curl,sha256sum,python3,cmp network
set -euo pipefail
work=$(mktemp -d)
curl --fail --location --proto '=https' --output "$work/nist.zip" \
  'https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-4ecdsatestvectors.zip'
sha256sum --check --strict <<DIGESTS
fe47cc92b4cee418236125c9ffbcd9bb01c8c34e74a4ba195d954bcb72824752  $work/nist.zip
DIGESTS
python3 -I -c 'import sys, zipfile; sys.stdout.buffer.write(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]))' \
  "$work/nist.zip" 186-4ecdsatestvectors/SigVer.rsp |
  cmp - crates/handfest-anchors/tests/fixtures/p256/nist-cavp-fips186-4-sigver.rsp
```

```sh packet:wycheproof-upstream tools:curl,cmp network
set -euo pipefail
work=$(mktemp -d)
base=https://raw.githubusercontent.com/C2SP/wycheproof/c0cfeee0654850a5f407628a00381e6e685227cd
corpus=ecdsa_secp256r1_sha256_p1363_test.json
curl --fail --location --proto '=https' --output "$work/corpus" "$base/testvectors_v1/$corpus"
curl --fail --location --proto '=https' --output "$work/license" "$base/LICENSE"
cmp "$work/corpus" "crates/handfest-anchors/tests/fixtures/p256/$corpus"
cmp "$work/license" crates/handfest-anchors/tests/fixtures/p256/LICENSE.wycheproof
```

A mismatch in the next block withdraws every statement the decision record draws from the copies.

```sh packet:upstream-statements tools:curl,sha256sum network
set -euo pipefail
work=$(mktemp -d)
base=https://raw.githubusercontent.com/RustCrypto/elliptic-curves/27e62fdf973ef5f1b0a81d4577bec0aa323cde5f/p256
curl --fail --location --proto '=https' --output "$work/README.md" "$base/README.md"
curl --fail --location --proto '=https' --output "$work/Cargo.toml" "$base/Cargo.toml"
sha256sum --check --strict <<DIGESTS
b555f21e306f2a7e12b3db3fa1e9ebbfe8fd25713c0a3e9485ecb51f9c67b2a6  $work/README.md
b6d6adebb746b9b3d90bde1deafbfe541240807e36e13d282dcaa49923b6b388  $work/Cargo.toml
DIGESTS
```

```sh packet:crate-archives tools:curl,sha256sum network
set -euo pipefail
work=$(mktemp -d)
for version in 0.14.0 0.13.2; do
  curl --fail --location --proto '=https' --output "$work/p256-$version.crate" \
    "https://static.crates.io/crates/p256/p256-$version.crate"
done
sha256sum --check --strict <<DIGESTS
d2c9239b2dbc807adbbe147e8cf72ea7450c3a0aabe62cb8e75ff4ec22e1f72a  $work/p256-0.14.0.crate
c9863ad85fa8f4460f9c48cb909d38a0d689dba1f6f6988a5e3e0d31071bcd4b  $work/p256-0.13.2.crate
DIGESTS
```

## What the commands do not cover

* Any input outside the two corpora, the ten adapter cases, the two evidence tests, the one revocation and the five unit tests.
* Many tests in the reviewed set. The commands run only part of them (`checked`). None runs [webauthn_p256_tests.rs](../../crates/handfest-anchors/tests/webauthn_p256_tests.rs), the public-API test of the WebAuthn adapter, or the signer tests. `cargo test --offline --locked -p handfest-anchors` runs all tests of that crate, and the workspace results in the decision record include them.
* Any library in place of the verifier. No library has been run against these corpora.
* Timing, power or other side channels, and the compiled code (`unverified U4`).
* Slow disks. No packet command tests storage.
* Whether the project's decision is right. `owner-decision` compares text.
* The open questions above. A green run answers none of them.

## Unverified

Numbers are local to this packet.

| Entry | Not established | Command or source |
| --- | --- | --- |
| U1 | NIST and Wycheproof serve the retained bytes today | The blocks `nist-upstream` and `wycheproof-upstream` |
| U2 | The `p256` files and archives match the digests above today | The blocks `upstream-statements` and `crate-archives` |
| U3 | Results on other platforms | `python3 scripts/check-review-packet.py` on each Linux target. Other systems need the blocks run by hand |
| U4 | Timing behavior of the compiled code | `cargo rustc --release --offline --locked -p handfest-anchors --lib -- --emit asm`, then read the code of `verify_prehash` in the `.s` file. The compiler inlines most of the smaller functions |
| U5 | The steps under [Content under review](#content-under-review) work from the public repository | Run them once this packet is published. They were followed against a local clone only (`internal`) |
| U6 | An independent party has reviewed this code | No command exists. It needs a report with the fields below |

## Reviewer report

An independent review is outstanding. A report needs all of these fields. The project fills in none of them.

| Field | Entry |
| --- | --- |
| Reviewer, and how they are independent of the project | *left blank for the reviewer* |
| Revision reviewed, and the result of the `reviewed-files` block | *left blank for the reviewer* |
| What was covered | *left blank for the reviewer* |
| What was not covered | *left blank for the reviewer* |
| Method | *left blank for the reviewer* |
| Findings, each with severity and reproduction | *left blank for the reviewer* |
| Date | *left blank for the reviewer* |

# Handfest Research & Prior-Art Registry

Structured literature registry for Handfest, grounded in the manuscript [`docs/paper/handfest-ricardian-mandates.pdf`](../paper/handfest-ricardian-mandates.pdf) and its verified bibliography [`docs/paper/references.bib`](../paper/references.bib).

---

## Primary Paper

> **Valentin Yanakiev**, *Executable Ricardian Mandates: Deterministic Delegation of Authority to Autonomous AI Agents*, November 2026 (intended for arXiv `cs.CR`, cross-listed `cs.AI`).
>
> * Compiled PDF: [`docs/paper/handfest-ricardian-mandates.pdf`](../paper/handfest-ricardian-mandates.pdf)
> * LaTeX source & TikZ figures: [`docs/paper/handfest-ricardian-mandates.tex`](../paper/handfest-ricardian-mandates.tex)
> * Bibliography: [`docs/paper/references.bib`](../paper/references.bib)
> * Build & arXiv instructions: [`docs/paper/README.md`](../paper/README.md)

The paper formalizes four core results (describing the 5-crate milestone at commit `344df89`; see [`docs/status.md`](../status.md) for subsequent additions on `main`):
1. **Theorem 1 (Canonical Bijection):** `render : M -> C` and `parse : C -> M` are inverses, so `SHA-256(render(m))` uniquely ties human prose and machine AST.
2. **Theorem 2 (Sound Narrowing):** `subsumes(parent, child)` implies $[\![\text{child}]\!] \subseteq [\![\text{parent}]\!]$.
3. **Proposition 3 (Solver-Free Complexity):** Narrowing is decided in $O((n_P + n_C)^2)$ without an SMT solver (where $n_P$ and $n_C$ are the parent and child canonical text lengths, accounting for child predicate normalization as well as parent comparisons), and pure `authorize()` runs in $O(N^2 + s + N s \log(N + s + u))$.
4. **Proposition 4 (Chain-Wide Quota Soundness):** Charging every ancestor atomically inside one transaction prevents budget multiplication across arbitrary delegation trees.

---

## 1. Ricardian Contracts, WYSIWYS & Electronic-Signature Foundations

| Work | Reference | Relation to Handfest |
| --- | --- | --- |
| **The Ricardian Contract** | Ian Grigg, *IEEE WEC* 2004 (`doi:10.1109/WEC.2004.1319505`) | Introduces the Bow-Tie model uniting human-readable intent and machine-parsable structure under one cryptographic hash knot. Handfest specializes bilateral contracts into unilateral, attenuable *mandates* with a 1:1 bijection rather than prose templates beside external code. |
| **WYSIWYS?** | Peter Landrock & Torben Pedersen, *Inf. Sec. Tech. Rep.* 3(2), 1998 (`doi:10.1016/S0167-4048(98)80005-8`) | Formulates *What You See Is What You Sign*: a signature is meaningful evidence only when the signed bytes determine what the signer saw. |
| **See What You Sign** | Arnd Weber, *LNCS* 1430, 1998 (`doi:10.1007/BFb0056995`); Adrian McCullagh & William Caelli, *First Monday* 5(8), 2000 (`doi:10.5210/fm.v5i8.778`) | Analyzes secure signing interfaces and limits of digital non-repudiation — directly motivating `handfest-approver`'s `WysiwysPromptView` and out-of-band confirmation. |
| **Smart Contract Templates & Ergo / EOSIO** | Christopher D. Clack et al., `arXiv:1608.00771` (2016); Niall Roche et al., `arXiv:2112.07064` (2021); EOSIO `ricardian-spec` | Parameterized legal-contract templates and DSLs; Handfest eliminates hidden execution code by compiling canonical English directly to the evaluated AST. |
| **Electronic Signature & AI Frameworks** | US ESIGN Act (2000), UETA (1999), EU eIDAS Regulation 910/2014 & 2024/1183, EU AI Act 2024/1689 | Legal and regulatory context for electronic signatures, digital identity wallets, and human oversight of high-risk AI systems. |

---

## 2. Capability Delegation & Offline Attenuation

| Work | Reference | Relation to Handfest |
| --- | --- | --- |
| **ERC-5573 (ReCaps)** | O. Terbu et al., EIP-5573 (2021), [`eips.ethereum.org/EIPS/eip-5573`](https://eips.ethereum.org/EIPS/eip-5573) | Closest prior art on human-readable capability signing: renders capability objects deterministically into English inside Sign-In with Ethereum messages. Handfest generalizes beyond Ethereum messages and adds monotonic narrowing, chain-wide quotas, PEPs, and tamper-evident receipts. |
| **Macaroons** | A. Birgisson et al., *NDSS* 2014 (`doi:10.14722/ndss.2014.23212`) | Pioneered offline caveat attenuation chained by HMAC (symmetric root secret required for verification). |
| **Eclipse Biscuit** | Eclipse Biscuit Specification, [`doc.biscuitsec.org`](https://doc.biscuitsec.org/reference/specifications) | Public-key capability tokens with offline attenuation and Datalog checks; serialized binary tokens rather than signed Controlled English, without built-in stateful chain-wide quotas. |
| **UCAN** | UCAN Working Group, [`github.com/ucan-wg/spec`](https://github.com/ucan-wg/spec) | Public-key delegation chains with offline attenuation; Handfest signs verbatim canonical sentences and enforces stateful atomic quotas across ancestors. |
| **OAuth 2.0 Token Exchange** | M. Jones et al., *IETF RFC 8693* (2020, `doi:10.17487/RFC8693`) | Standardized `act` delegation claims via online round trips to an authorization server; Handfest enables offline attenuation between principals, orchestrators, and ephemeral agent seats. |

---

## 3. Policy Languages & Controlled Natural Languages

| Work | Reference | Relation to Handfest |
| --- | --- | --- |
| **Cedar** | J. W. Cutler et al., *PACMPL* 8 (OOPSLA1), 2024 (`doi:10.1145/3649835`) & `cvc5` (*TACAS* 2022, `doi:10.1007/978-3-030-99524-9_24`) | Resource-operator policy language analyzed via SMT (`cvc5`). Handfest intentionally constrains expressivity (finite clauses, `*`-only globs, per-field scalar predicates) so delegator-signed containment runs in $O((n_P + n_C)^2)$ with zero solver dependency. |
| **Attempto Controlled English (ACE)** | N. E. Fuchs, K. Kaljurand & T. Kuhn, *LNCS* 5224, 2008 (`doi:10.1007/978-3-540-85658-0_3`) | Demonstrates unambiguous Controlled English compiling 1:1 into formal logic; Handfest narrows CNL to delegation clauses so every mandate stays short enough to read in full before signing. |
| **Catala** | D. Merigoux, N. Chataing & J. Protzenko, *PACMPL* 5 (ICFP), 2021 (`doi:10.1145/3473582`) | Literate programming pairing statutory prose with formal code; Handfest collapses prose and executable policy into one single canonical artifact. |

---

## 4. Trust Anchors, Identity & Cryptography

| Standard / Paper | Reference | Role in Handfest |
| --- | --- | --- |
| **EdDSA (Ed25519)** | S. Josefsson & I. Liusvaara, *IETF RFC 8032* (2017, `doi:10.17487/RFC8032`) | Core signature primitive for local keys and hardware-backed Ed25519 verifiers (`ssh-sk-ed25519`, `fido2-ed25519`, `openpgp-ed25519`, `piv-ed25519`). |
| **W3C WebAuthn Level 2** | J. Hodges et al., W3C Rec. 2021 ([`w3.org/TR/webauthn-2`](https://www.w3.org/TR/webauthn-2/)) | Hardware user-presence (`UP`) assertion semantics mirrored in `fido2-ed25519` and `ssh-sk-*` verifiers; browser passkey anchor planned. |
| **EIP-712** | R. Bloemen et al., EIP-712 (2017, [`eips.ethereum.org/EIPS/eip-712`](https://eips.ethereum.org/EIPS/eip-712)) | Typed structured wallet signing; planned `CryptoWallet` trust anchor. |
| **EUDI ARF & ETSI TS 119 612** | European Commission EUDI ARF; ETSI TS 119 612 V2.4.1 (2025) | EU Digital Identity Wallet architecture and Trusted Lists (LOTL) for future `SubstantialEidas` / `QualifiedQes` anchors. |
| **W3C VC 2.0, SD-JWT & SD-JWT VC** | W3C Rec. 2025 ([`w3.org/TR/vc-data-model-2.0`](https://www.w3.org/TR/vc-data-model-2.0/)); *RFC 9901* (2025); `draft-ietf-oauth-sd-jwt-vc-27` | Verifiable credential and selective-disclosure formats targeting future `AnchorVerifier` adapters. |
| **KERI & ACDC** | S. M. Smith, `arXiv:1907.02143` (2019); Trust over IP ACDC | Self-certifying identifiers and chained credentials; candidate trust anchors behind `AnchorVerifier`. |

---

## 5. Agent Security, Protocols & Tamper-Evident Logs

| Work | Reference | Role in Handfest |
| --- | --- | --- |
| **Protection of Information** | J. H. Saltzer & M. D. Schroeder, *Proc. IEEE* 63(9), 1975 (`doi:10.1109/PROC.1975.9939`) | Complete mediation, least privilege, and fail-safe defaults — the design basis for external PEPs. |
| **Indirect Prompt Injection** | K. Greshake et al., *ACM AISec* 2023 (`doi:10.1145/3605764.3623985`) | Motivates placing the LLM strictly *outside* the authorization TCB. |
| **MCP, JSON-RPC 2.0 & JSON** | MCP Spec `2025-11-25`; JSON-RPC 2.0; *RFC 8259* (2017); Go `encoding/json` | Wire specifications and parser-differential motivation for `handfest-mcp`'s strict framing, `ExactJson`, and ASCII case-collision hardening. |
| **Secure Audit Logs** | B. Schneier & J. Kelsey, *ACM TISSEC* 2(2), 1999 (`doi:10.1145/317087.317089`) | Hash-chained audit log design realized in `SqliteLedger`. |
| **Certificate Transparency & OpenTimestamps** | B. Laurie, A. Langley & E. Kasper, *RFC 6962* (2013, `doi:10.17487/RFC6962`); OpenTimestamps (`ots`) | External public commitment realized via `CheckpointWitness`, `AnchoredLedger<L, W>`, and `--features witness-ots`: an unpinned `handfest audit --verify-witness` verifies ledger-to-sidecar consistency and witness proofs, while defending against joint rollback of *both* the SQLite database and sidecar requires an independently retained `--expected-checkpoint <sha256:...>` pin. |

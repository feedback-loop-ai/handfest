# Frozen ledgers of HF-110

Disposable local test data. All requests, amounts and actors are fictional. Tests work on copies only. Check the files with `sha256sum --check SHA256SUMS`.

## Pre-revocation ledgers

`calls.sqlite`, `sum.sqlite` and `both.sqlite` were written by `e218fb72f7279aa902a7e2c3a56b20e707c6b075`, the revision before revocation history existed. Their digests are the published ones of the HF-110 task record.

| File | Receipts in order | Stored USD totals |
| --- | --- | --- |
| `calls.sqlite` | permit, denial | none |
| `sum.sqlite` | permit, permit, denial | 39.5, 60.5, 100.0 |
| `both.sqlite` | permit, denial, permit, permit, denial | 39.5, 60.5, 100.0 |

## v1 ledgers

Written by [`generator.rs`](generator.rs) at main `a5c4eb9fea6bb54c58dc34999d622922454ceba4`, with that revision's lock and toolchain files. The keys that signed the revocations were generated for the run and were never written.

| File | Content |
| --- | --- |
| `v1_empty.sqlite` | No receipt and no revocation |
| `v1_calls.sqlite` | Permit, denial. Two mandates with call limits |
| `v1_sum.sqlite` | Permit of 2.0 USD and 1.5 EUR, a revocation, permit of 3.5 USD and 0.0 EUR, denial. The root holds 5.5 USD, its child 5.5 USD and 1.5 EUR |
| `v1_sum_before_revocation.sqlite` | `v1_sum.sqlite` after its first permit. The first line of the `v1_sum` log is its log |
| `v1_revoked.sqlite` | Two revocations, no receipt |
| `v1_sum.sqlite.checkpoints.jsonl` | Three mock-witness records: the first permit, the revocation, the second permit |
| `v1_revoked.sqlite.checkpoints.jsonl` | Two mock-witness records, one for each revocation |

Each log covers every permit and revocation of its ledger.

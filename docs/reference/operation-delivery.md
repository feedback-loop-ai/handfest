# Operation delivery record

## Measurement

What it costs that every identified call and every check for fresh authority verifies the whole ledger. `cargo run --release -p handfest-ledger --example hf207_scan_cost --locked --offline` at `07d5c71`, 23 December 2026.

| Entries | Plain decision | Identified call | Replay | Fresh check | Waiting plain write | Busy wait ran out |
| ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1 | 0.3 ms | 0.5 ms | 0.3 ms | 0.3 ms | 2.6 ms | no |
| 1000 | 0.4 ms | 3.6 ms | 3.4 ms | 3.4 ms | 8.4 ms | no |
| 10000 | 2.5 ms | 34.3 ms | 34.1 ms | 33.9 ms | 44.2 ms | no |
| 50000 | 15.3 ms | 177.3 ms | 177.3 ms | 178.8 ms | 274.7 ms | no |

**The waiting writer ran out of its 5 second wait at no measured size.** Larger ledgers were not measured. The time of an identified call rose in proportion to the entries, by about 3.5 microseconds each.

* **Machine.** AMD Ryzen Threadripper PRO 3995WX, of which 8 processors were available, Linux 7.0.0-38-generic, Rust 1.98.0. Other work ran on it: its load average was between 60 and 77, so an idle machine can be faster.
* **Filesystem.** `tmpfs` at `/dev/shm`. A disk adds the time of its writes, which was not measured.
* **Ledger.** Upgraded, one grant of one hop, permits only and no stored revocation. Stored revocations are authenticated besides, by plain decisions too.
* **Times.** The first four are medians of 5, each on a fresh copy with exactly that number of entries. They leave out opening the ledger. The replay and the fresh check have one entry more.
* **Waiting writer.** One plain decision, started when a probe connection had seen that an identified call held the write lock. Its time holds the wait and its own work. It is a single observation.

No time is a pass condition. Seeding the 50,000 entries made the run take 6 minutes.

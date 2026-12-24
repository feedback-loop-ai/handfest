# HF-103 delivery record: deterministic timing-sensitive tests

[Specification](../../specs/065-hf-103/spec.md) · [Plan and inventory](../../specs/065-hf-103/plan.md) · [Tasks](../../specs/065-hf-103/tasks/handfest.md)

Only results that were observed on this tree are recorded as results. Anything not measured is listed under [Not measured](#not-measured).

## Declared before measuring

| Item | Declaration |
| --- | --- |
| Host | Linux 7.0, x86-64, rustc 1.98.0, tmux 3.6 |
| CPUs | The eight CPUs that this run may use (affinity mask `ff00`). Load and tests are both confined to them. Other work shares them: the load average was 22 to 56 before any load of this story started |
| L1 | Eight busy shell loops and one loop that writes and syncs 32 MiB on the disk under test |
| L2 (HTTP programs) | 32 busy shell loops |
| Second load for I-25 | 32 busy shell loops and two sync writers |
| Storage on disk | `TMPDIR` on ext4 |
| Storage in memory | `TMPDIR` on tmpfs (`/dev/shm`) |
| Repetitions | 50 of each program with a repaired or moved test, under L1 (HTTP: L2). Ledger programs 50 on disk and 50 in memory. Port-using HTTP programs: 20 rounds of eight copies started together. I-25: 200 on disk under L1, then 200 under its second load. Each recheck target: 50 under L1 |
| Workspace | Three runs with default features and three with all features, beside L1 |
| Unit of repetition | The whole test program, never one test alone |
| Load check | Before and after every run. A run without its load is void and the whole series is measured again; both series are recorded |
| Logs | Every log is kept, passing runs too, compressed, in `.brokkr/state/hf103/logs`. That directory is not tracked |

Base counts at `90ac737` (the code of `53731fd`): 2,512 listed tests with default features, 0 ignored, no serialization attribute. `--test-threads=1` stands in four places of the approver tests. Each starts one selected case in its own process and none limits a workspace run.

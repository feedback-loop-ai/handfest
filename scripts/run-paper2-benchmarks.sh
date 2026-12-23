#!/usr/bin/env bash
# Reproducible Paper 2 benchmark driver.
# Builds release binaries offline/locked, runs:
#   1. Rust release microbenchmarks (core, 6 pure-Rust trust anchors, SQLite ledger/revocations/witnessing)
#   2. End-to-end PEP latency benchmarks (handfest check, handfest-exec vs /bin/true, handfest-http loopback)
#   3. 60-second bootstrap benchmark (scripts/bootstrap-bench.sh)
# Outputs a single structured JSON report to stdout (or --out <path>).
set -euo pipefail
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
OUT_FILE=""
if [[ "${1:-}" == "--out" && -n "${2:-}" ]]; then
  OUT_FILE="$2"
fi

cd "$REPO_ROOT"
CARGO_NET_OFFLINE=true cargo build --release --locked \
  --bin handfest --bin handfest-exec --bin handfest-http >/dev/null
CARGO_NET_OFFLINE=true cargo build --release --locked \
  -p handfest-cli --example paper2_bench >/dev/null

HANDFEST_BIN="$REPO_ROOT/target/release/handfest"
EXEC_BIN="$REPO_ROOT/target/release/handfest-exec"
HTTP_BIN="$REPO_ROOT/target/release/handfest-http"
MICRO_BIN="$REPO_ROOT/target/release/examples/paper2_bench"

TMP_ROOT="$(mktemp -d)"
cleanup() { rm -rf -- "$TMP_ROOT"; }
trap cleanup EXIT

# 1. Release microbenchmarks
"$MICRO_BIN" > "$TMP_ROOT/micro.json"

# 2. 60-second bootstrap benchmark (release binary)
HANDFEST_BIN="$HANDFEST_BIN" bash "$REPO_ROOT/scripts/bootstrap-bench.sh" > "$TMP_ROOT/bootstrap.log" 2>&1

# 3. End-to-end PEP benchmarks (handfest check, handfest-exec, handfest-http)
python3 -I - "$HANDFEST_BIN" "$EXEC_BIN" "$HTTP_BIN" "$TMP_ROOT" "$REPO_ROOT" <<'PY' > "$TMP_ROOT/report.json"
import http.server, json, os, platform, re, socket, socketserver, subprocess, sys, threading, time, urllib.request

handfest_bin, exec_bin, http_bin, tmp_root, repo_root = sys.argv[1:6]

def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)

def measure_ms(name, warmup, iters, fn):
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(iters):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    samples.sort()
    pct = lambda p: samples[int((len(samples) - 1) * p / 100)]
    return {
        "name": name,
        "iters": iters,
        "min_ms": round(samples[0], 3),
        "median_ms": round(pct(50), 3),
        "p95_ms": round(pct(95), 3),
        "p99_ms": round(pct(99), 3),
        "mean_ms": round(sum(samples) / len(samples), 3),
    }

# Setup keys + signed mandate for PEP benchmarks
human_key = os.path.join(tmp_root, "human.key.json")
agent_key = os.path.join(tmp_root, "agent.key.json")
run([handfest_bin, "keygen", "--out", human_key])
run([handfest_bin, "keygen", "--out", agent_key])
human_kid = json.load(open(human_key))["key_id"]
agent_kid = json.load(open(agent_key))["key_id"]

mandate_raw = os.path.join(tmp_root, "mandate.hf")
mandate_signed = os.path.join(tmp_root, "mandate.signed.json")
with open(mandate_raw, "w") as f:
    f.write(
        f'HANDFEST v1\n'
        f'FROM human "Valentin" (key: {human_kid})\n'
        f'TO agent "BenchAgent" (key: {agent_kid})\n'
        f'DELEGATION max 0 hops\n'
        f'ALLOW bench.run\n'
        f'ON target "local/ok"\n'
        f'LIMIT 10000 calls\n'
    )
run([
    handfest_bin, "sign",
    "--key", human_key,
    "--mandate", mandate_raw,
    "--valid-from", "2026-11-24T00:00:00Z",
    "--valid-until", "2026-12-31T00:00:00Z",
    "--out", mandate_signed,
])

pep_benches = []

# 3a. Baseline /bin/true subprocess
pep_benches.append(measure_ms("pep.baseline_bin_true", 5, 30, lambda: run(["/bin/true"])))

# 3b. handfest check subprocess
check_ledger = os.path.join(tmp_root, "check.sqlite")
pep_benches.append(measure_ms("pep.cli_check_permit", 3, 25, lambda: run([
    handfest_bin, "check",
    "--chain", mandate_signed,
    "--ledger", check_ledger,
    "--actor-key", agent_kid,
    "--action", "bench.run",
    "--resource-kind", "target",
    "--resource-id", "local/ok",
    "--now", "2026-12-01T12:00:00Z",
    "--unpinned",
])))

# 3c. handfest-exec wrapping /bin/true
exec_ledger = os.path.join(tmp_root, "exec.sqlite")
exec_policy = os.path.join(tmp_root, "exec.policy.json")
with open(exec_policy, "w") as f:
    json.dump({
        "commands": {
            "noop": {
                "executable": "/bin/true",
                "action": "bench.run",
                "resource_kind": "target",
                "static_resource_id": "local/ok",
            }
        }
    }, f)
pep_benches.append(measure_ms("pep.exec_true_permit", 3, 25, lambda: run([
    exec_bin,
    "--chain", mandate_signed,
    "--ledger", exec_ledger,
    "--actor-key", agent_kid,
    "--policy-map", exec_policy,
    "--now", "2026-12-01T12:00:00Z",
    "--unpinned",
    "--command", "noop",
    "--",
])))

# 3d. handfest-http loopback proxy
class OkHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        body = b'{"ok":true}'
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

upstream = socketserver.TCPServer(("127.0.0.1", 0), OkHandler)
up_port = upstream.server_address[1]
t_up = threading.Thread(target=upstream.serve_forever, daemon=True)
t_up.start()

# Pick free port for handfest-http
s = socket.socket()
s.bind(("127.0.0.1", 0))
proxy_port = s.getsockname()[1]
s.close()

http_ledger = os.path.join(tmp_root, "http.sqlite")
http_policy = os.path.join(tmp_root, "http.policy.json")
with open(http_policy, "w") as f:
    json.dump({
        "upstream_base_url": f"http://127.0.0.1:{up_port}",
        "routes": [{
            "method": "GET",
            "path_template": "/ok",
            "action": "bench.run",
            "resource_kind": "target",
            "resource_id": {"static": "local/ok"},
        }],
    }, f)

proc = subprocess.Popen(
    [
        http_bin,
        "--bind", f"127.0.0.1:{proxy_port}",
        "--chain", mandate_signed,
        "--ledger", http_ledger,
        "--actor-key", agent_kid,
        "--policy-map", http_policy,
        "--now", "2026-12-01T12:00:00Z",
        "--unpinned",
    ],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
)
try:
    # Wait for proxy port
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=0.1):
                break
        except OSError:
            time.sleep(0.05)

    def call_direct():
        with urllib.request.urlopen(f"http://127.0.0.1:{up_port}/ok", timeout=5) as r:
            assert r.status == 200 and r.read() == b'{"ok":true}'

    def call_proxy():
        with urllib.request.urlopen(f"http://127.0.0.1:{proxy_port}/ok", timeout=5) as r:
            assert r.status == 200 and r.read() == b'{"ok":true}'

    pep_benches.append(measure_ms("pep.http_direct_loopback", 5, 30, call_direct))
    pep_benches.append(measure_ms("pep.http_proxy_permit", 5, 30, call_proxy))
finally:
    proc.terminate()
    proc.wait(timeout=5)
    upstream.shutdown()

# Gather environment & bootstrap summary
cpu = "unknown"
try:
    for line in open("/proc/cpuinfo"):
        if line.startswith("model name"):
            cpu = line.split(":", 1)[1].strip()
            break
except OSError:
    pass

rustc = run(["rustc", "--version"]).stdout.strip()
git_rev = run(["git", "rev-parse", "--short", "HEAD"], cwd=repo_root).stdout.strip()
boot_log = open(os.path.join(tmp_root, "bootstrap.log")).read()
m_boot = re.search(r"TOTAL\s+([0-9]+(?:\.[0-9]+)?)\s*s", boot_log)
boot_total_ms = round(float(m_boot.group(1)) * 1000) if m_boot else None

micro = json.load(open(os.path.join(tmp_root, "micro.json")))
report = {
    "env": {
        "os": platform.platform(),
        "arch": platform.machine(),
        "cpu": cpu,
        "rustc": rustc,
        "git_rev": git_rev,
    },
    "microbenchmarks_us": micro["benchmarks"],
    "pep_end_to_end_ms": pep_benches,
    "bootstrap_bench_total_ms": boot_total_ms,
}
print(json.dumps(report, indent=2))
PY

if [[ -n "$OUT_FILE" ]]; then
  cp "$TMP_ROOT/report.json" "$OUT_FILE"
else
  cat "$TMP_ROOT/report.json"
fi

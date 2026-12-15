# eBPF Runtime Guard

A **rule-driven eBPF runtime threat detection agent** for Linux containers and hosts.

It attaches to kernel tracepoints to observe process execution, outbound connections, and sensitive file opens in real time. Events are streamed through a BPF ring buffer into a Go userspace agent that enriches context, applies YAML detection rules and a baseline allowlist, and emits structured alerts to stdout/JSON/webhook/SQLite.

> Portfolio project focused on runtime security, Linux internals, and detection engineering. No AI/ML — deterministic rules and kernel-level telemetry.

## Highlights

- **eBPF kernel tracing** via `sched_process_fork`, `sched_process_exit`, `sys_enter_execve`, `sys_enter_connect`, and `sys_enter_openat`
- **Reliable process lineage** with a kernel `pid -> ppid` fork map, CO-RE/BTF fallback, and `/proc` enrichment
- **Full IPv4 + IPv6 destination decoding**
- **Container enrichment** from cgroup inode/path mapping
- **Detection rules in YAML** with severity and **MITRE ATT&CK mapping**
- **Baseline allowlist** with `observe`/`enforce` modes and a `--learn` mode that generates a starter baseline from observed activity
- **SQLite persistence** for alerts (async, non-blocking, WAL)
- **Read-only web dashboard** for live alert counts, top rules, and recent alerts
- **SIEM/webhook export** via non-blocking HTTP POST of JSON alerts
- **Unit tests** for event decoding, IPv6, rules, baseline, enrichment, learning, and SQLite persistence
- **Real captured demo output** in [`docs/demo-output.md`](docs/demo-output.md)

## Architecture

```text
+--------------------------- Linux Kernel ---------------------------+
| fork/exit  tracepoint: execve   tracepoint: connect   openat       |
|     |             |                    |                 |         |
|  ppid_map         +------- eBPF programs (monitor.c) ----+         |
|     |                         |                                   |
|     +--> parent tgid      ring buffer (events)                     |
+-------------------------|------------------------------------------+
                          v
+-------------------------------------------------------------------+
| Go userspace agent                                                |
|   decode -> enrich (fork map, CO-RE, /proc, cgroups) -> rules     |
|          -> baseline -> alert -> stdout/JSON -> webhook -> SQLite |
|                                               |                  |
|                                               +--> web dashboard |
+-------------------------------------------------------------------+
```

## Detections (default rules)

| Rule | Event | Severity | MITRE |
|---|---|---:|---|
| `shell-exec` | exec | medium | T1059.004 |
| `recon-or-exfil-tool` | exec | medium | T1595, T1041 |
| `container-escape-indicator` | exec | critical | T1611 |
| `privilege-escalation-tool` | exec | high | T1068, T1078 |
| `package-manager-exec` | exec | low | T1195.002 |
| `suspicious-tmp-exec` | exec | high | T1105 |
| `reverse-shell-port` | connect | high | T1571 |
| `cloud-metadata-access` | connect | high | T1552.005 |
| `ssh-outbound` | connect | low | T1021.004 |
| `sensitive-file-read-attempt` | open | high | T1552, T1005 |
| `private-key-open` | open | medium | T1552.001 |

## Project structure

```text
.
├── bpf/                        # eBPF C program + bpf2go generation
├── cmd/agent/                  # Userspace agent entrypoint
├── docs/
│   └── demo-output.md          # Real captured alerts, JSON, webhook, DB rows
├── internal/
│   ├── alert/                  # Alert model + text/JSON printer
│   ├── baseline/               # YAML allowlist + observe/enforce modes
│   ├── dashboard/              # Read-only web dashboard + JSON APIs
│   ├── enrich/                 # /proc + cgroup enrichment
│   ├── events/                 # Event schema (mirrors BPF struct)
│   ├── export/                 # Webhook/SIEM exporter
│   ├── learn/                  # Baseline learning mode
│   ├── rules/                  # YAML rule engine + default rules
│   └── store/                  # SQLite alert persistence
├── Dockerfile
├── Makefile
└── README.md
```

## Prerequisites

- Docker
- Linux kernel with eBPF/ring buffer support (modern Docker Desktop/WSL2 kernel works)
- Privileged container to load BPF programs

> eBPF runs in the Linux kernel. On Windows, build and run via Docker or a Linux VM/WSL2.

## Build

```powershell
cd C:\Users\subha\ebpf-runtime-guard
docker build -t ebpf-runtime-guard:latest .
```

## Run (recommended)

### Terminal 1 — start agent in background
```powershell
docker volume create ebpf-alerts

docker run -d --name ebpf-runtime-guard `
  --privileged --pid=host --cgroupns=host `
  -p 8080:8080 `
  -v /sys/kernel/debug:/sys/kernel/debug:ro `
  -v /sys/fs/bpf:/sys/fs/bpf `
  -v /proc:/host/proc:ro `
  -v /sys/fs/cgroup:/host/sys/fs/cgroup:ro `
  -v ebpf-alerts:/app/data `
  ebpf-runtime-guard:latest `
  --rules /app/internal/rules/default_rules.yaml `
  --baseline /app/internal/baseline/default_baseline.yaml `
  --proc-root /host/proc `
  --cgroup-root /host/sys/fs/cgroup `
  --db-path /app/data/alerts.db `
  --dashboard `
  --log-all
```

### Terminal 2 — trigger demo activity

Run the included demo script to generate one of each default detection:

```powershell
docker cp scripts/demo-triggers.sh ebpf-runtime-guard:/tmp/demo-triggers.sh
docker exec ebpf-runtime-guard sh /tmp/demo-triggers.sh
```

The script is harmless: it creates tiny `/tmp` scripts named after suspicious tools, makes short connection attempts, and reads sensitive files. It triggers shell execution, reverse-shell ports (IPv4 + IPv6), cloud metadata access, SSH outbound, sensitive file reads, private key access, and the tool-name rules.

Quick one-liner version:

```powershell
docker exec ebpf-runtime-guard sh -c "sh -c 'echo hello'; curl -I https://example.com >/dev/null 2>&1; nc -z 127.0.0.1 4444 || true; nc -6 -z ::1 4444 || true; cat /etc/shadow >/dev/null 2>&1 || true"
```

### View alerts
```powershell
docker logs -f ebpf-runtime-guard
```

Filter only findings:
```powershell
docker logs ebpf-runtime-guard | Select-String "rule="
```

### Web dashboard

With `--dashboard` enabled, open:

```text
http://localhost:8080
```

The read-only dashboard auto-refreshes every 5 seconds and shows:

- Total alerts, unique destination IPs, and last alert time
- Top detection rules and event types
- Recent alerts with severity, process, target, container, and PID/PPID

JSON APIs:

```text
GET /api/summary   -> counts by rule/event type
GET /api/alerts    -> recent alerts (?limit=100)
GET /api/health    -> {"status":"ok"}
```

### Public access

The dashboard binds to `0.0.0.0` by default, and Docker publishes `-p 8080:8080`, so it can be reached from outside the container.

Always enable basic auth before exposing it:

```powershell
$env:RG_DASHBOARD_PASSWORD = "choose-a-strong-password"

docker run -d --name ebpf-runtime-guard `
  --privileged --pid=host --cgroupns=host `
  -p 8080:8080 `
  -e RG_DASHBOARD_PASSWORD `
  -v /sys/kernel/debug:/sys/kernel/debug:ro `
  -v /sys/fs/bpf:/sys/fs/bpf `
  -v /proc:/host/proc:ro `
  -v /sys/fs/cgroup:/host/sys/fs/cgroup:ro `
  -v ebpf-alerts:/app/data `
  ebpf-runtime-guard:latest `
  --rules /app/internal/rules/default_rules.yaml `
  --baseline /app/internal/baseline/default_baseline.yaml `
  --proc-root /host/proc `
  --cgroup-root /host/sys/fs/cgroup `
  --db-path /app/data/alerts.db `
  --dashboard --dashboard-user admin --log-all
```

On a cloud VM:

1. Open TCP `8080` in the VM firewall/security group.
2. Visit `http://<public-ip>:8080`.
3. Log in with the username from `--dashboard-user` and the password from `RG_DASHBOARD_PASSWORD`.

For local-only use, set `--dashboard-host 127.0.0.1`.

> Basic auth protects the page and APIs, but it is still plain HTTP. For a real public deployment, put it behind HTTPS (Nginx/Caddy + Let's Encrypt) and restrict source IPs where possible.

Stop:
```powershell
docker rm -f ebpf-runtime-guard
```

## Query persisted alerts

The SQLite DB lives in the `ebpf-alerts` volume. It runs in WAL mode, so these queries work while the agent is running:

```powershell
docker run --rm -v ebpf-alerts:/app/data --entrypoint sqlite3 ebpf-runtime-guard:latest /app/data/alerts.db "SELECT timestamp, event_type, rule_ids, comm, dst_ip, dst_port FROM alerts ORDER BY id DESC LIMIT 10;"
```

Count detections by rule:

```powershell
docker run --rm -v ebpf-alerts:/app/data --entrypoint sqlite3 ebpf-runtime-guard:latest /app/data/alerts.db "SELECT rule_ids, COUNT(*) FROM alerts GROUP BY rule_ids ORDER BY COUNT(*) DESC;"
```

## Baseline tuning / learning mode

Run for 60 seconds in a **known-good** workload, then review the generated YAML:

```powershell
docker run --rm -it `
  --name ebpf-runtime-guard-learn `
  --privileged --pid=host --cgroupns=host `
  -v /sys/kernel/debug:/sys/kernel/debug:ro `
  -v /sys/fs/bpf:/sys/fs/bpf `
  -v /proc:/host/proc:ro `
  -v /sys/fs/cgroup:/host/sys/fs/cgroup:ro `
  -v ebpf-alerts:/app/data `
  ebpf-runtime-guard:latest `
  --rules /app/internal/rules/default_rules.yaml `
  --baseline "" `
  --proc-root /host/proc `
  --cgroup-root /host/sys/fs/cgroup `
  --db-path "" `
  --learn 60 --learn-out /app/data/learned_baseline.yaml `
  --log-all
```

Then copy `/app/data/learned_baseline.yaml` into your config and use `--baseline-mode enforce`.

## Example alert

```text
[2026-12-15T06:12:10Z] high     rule=reverse-shell-port pid=31283 ppid=31270 uid=0 comm=nc container=0a80ae3355e6 dst=127.0.0.1:4444 mitre=[T1571] reason=dst_port=4444
```

JSON mode:

```powershell
docker run ... ebpf-runtime-guard:latest --json --log-all
```

Webhook/SIEM export:

```powershell
docker run ... ebpf-runtime-guard:latest --webhook http://host.docker.internal:8081/alerts
```

## CLI options

```text
--rules <path>            Detection rules YAML (default: internal/rules/default_rules.yaml)
--baseline <path>         Baseline allowlist YAML; pass "" to disable
--baseline-mode <mode>    observe (suppress known-good) | enforce (also flag unexpected)
--proc-root <path>        Proc root for PPID enrichment (default /proc)
--cgroup-root <path>      Cgroup root for container metadata (default /sys/fs/cgroup)
--webhook <url>           Optional HTTP endpoint for JSON alerts
--webhook-buffer <n>      Webhook queue size (default 100)
--db-path <path>          SQLite alert DB (default /app/data/alerts.db; "" disables)
--db-buffer <n>           SQLite write queue size (default 100)
--dashboard               Enable read-only web dashboard (requires --db-path)
--dashboard-host <host>   Dashboard bind host (default 0.0.0.0 = all interfaces; use 127.0.0.1 for local-only)
--dashboard-port <n>      Dashboard HTTP port (default 8080)
--dashboard-user <user>   Dashboard basic-auth username (password from RG_DASHBOARD_PASSWORD)
--learn <seconds>         Learning-mode duration; writes a starter baseline
--learn-out <path>        Learning-mode output YAML (default learned_baseline.yaml)
--json                    JSON output
--log-all                 Log non-matching events too
--debug-lineage           Log event lineage and fork-map stats (debugging)
```

## Tests

Run inside a Linux environment/container:

```bash
go test ./...
```

## Limitations

- Container ID extraction supports Docker/containerd/cri-o naming patterns; custom runtimes may need tuning.
- `openat` tracing can be noisy; use baseline allowlist/rule tuning in production.
- Learning mode is a starter helper — always review generated YAML before enforcement.

## Resume-ready summary

Built an eBPF runtime security agent that traces Linux process creation, execution, IPv4/IPv6 connections, and sensitive file access via kernel tracepoints. Implemented a Go userspace engine with ring-buffer decoding, kernel fork-map process lineage, container enrichment, MITRE-mapped YAML rules, baseline allowlisting with learning mode, JSON/text alerting, webhook export, SQLite persistence, and a live read-only alert dashboard.

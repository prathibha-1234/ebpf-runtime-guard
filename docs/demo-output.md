# Demo Output (captured)

All output below was captured on **2026-12-15** from a Docker Desktop / WSL2 Linux kernel while running `ebpf-runtime-guard:latest` with `--privileged --pid=host --cgroupns=host`. IPv4, IPv6, PPID lineage, JSON, webhook, SQLite, and learning mode were all exercised live.

---

## 1. Agent startup

```powershell
docker run -d --name ebpf-runtime-guard `
  --privileged --pid=host --cgroupns=host `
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
  --log-all
```

```text
2026/12/15 10:01:42 ebpf-runtime-guard started (fork/exit + execve + connect + openat tracepoints attached)
2026/12/15 10:01:42 rules=/app/internal/rules/default_rules.yaml baseline="/app/internal/baseline/default_baseline.yaml" mode=observe proc=/host/proc cgroup=/host/sys/fs/cgroup
2026/12/15 10:01:42 sqlite persistence enabled -> /app/data/alerts.db
```

---

## 2. Text alerts (rule matches)

Trigger:

```powershell
docker exec ebpf-runtime-guard sh -c "sh -c 'echo ppid-fixed'; nc -z 127.0.0.1 4444 || true; nc -6 -z 2001:db8::1 4444 || true; cat /etc/shadow >/dev/null 2>&1 || true"
```

Captured alerts:

```text
[2026-12-15T09:59:35Z] high     rule=sensitive-file-read-attempt pid=5920 ppid=5919 uid=0 comm=runc:[2:INIT] container=5c922f0511d4 file=/etc/passwd flags=524288 mitre=[T1552 T1005] reason=filename=/etc/passwd
[2026-12-15T09:59:35Z] medium   rule=shell-exec pid=5920 ppid=5919 uid=0 comm=runc:[2:INIT] container=5c922f0511d4 file=/usr/bin/sh args="sh" mitre=[T1059.004] reason=filename=/usr/bin/sh
[2026-12-15T09:59:35Z] medium   rule=shell-exec pid=5926 ppid=5920 uid=0 comm=sh container=5c922f0511d4 file=/usr/bin/sh args="sh" mitre=[T1059.004] reason=filename=/usr/bin/sh
[2026-12-15T09:59:35Z] medium   rule=recon-or-exfil-tool pid=5927 ppid=5920 uid=0 comm=sh container=5c922f0511d4 file=/usr/bin/nc args="nc" mitre=[T1595 T1041] reason=filename=/usr/bin/nc
[2026-12-15T09:59:35Z] high     rule=reverse-shell-port pid=5927 ppid=5920 uid=0 comm=nc container=5c922f0511d4 dst=127.0.0.1:4444 mitre=[T1571] reason=dst_port=4444
[2026-12-15T09:59:35Z] medium   rule=recon-or-exfil-tool pid=5928 ppid=5920 uid=0 comm=sh container=5c922f0511d4 file=/usr/bin/nc args="nc" mitre=[T1595 T1041] reason=filename=/usr/bin/nc
[2026-12-15T09:59:35Z] high     rule=reverse-shell-port pid=5928 ppid=5920 uid=0 comm=nc container=5c922f0511d4 dst=2001:db8::1:4444 mitre=[T1571] reason=dst_port=4444
[2026-12-15T09:59:35Z] high     rule=sensitive-file-read-attempt pid=5929 ppid=5920 uid=0 comm=cat container=5c922f0511d4 file=/etc/shadow flags=0 mitre=[T1552 T1005] reason=filename=/etc/shadow
```

Notes:

- `ppid` comes from the kernel `ppid_map` populated by `sched_process_fork`, not from a best-effort `/proc` read.
- IPv6 is decoded end-to-end: the raw BPF `sockaddr_in6` bytes become `2001:db8::1:4444`.

Raw event stream (`--log-all`) also includes non-matching events:

```text
[event] open pid=95337 ppid=95336 uid=0 comm=runc:[2:INIT] container=4750fe2e0431 file=/etc/ld.so.cache flags=524288
[event] exec pid=95337 ppid=95336 uid=0 comm=runc:[2:INIT] container=4750fe2e0431 file=/usr/sbin/bpftool args="bpftool"
```

---

## 3. JSON output

Agent started with `--json --log-all`; one matching connect event:

```json
{"timestamp":"2026-12-15T10:00:02Z","event_type":"connect","pid":6074,"ppid":6068,"uid":0,"comm":"nc","container_id":"5c922f0511d4","dst_ip":"127.0.0.1","dst_port":4444,"findings":[{"rule_id":"reverse-shell-port","severity":"high","description":"Outbound connection to common reverse-shell port","reason":"dst_port=4444","mitre":["T1571"]}],"mitre":["T1571"]}
```

---

## 4. Webhook / SIEM export

A local `nc -l -p 18080` listener captured the actual HTTP POST sent by `--webhook http://127.0.0.1:18080/alerts`:

```text
POST /alerts HTTP/1.1
Host: 127.0.0.1:18080
User-Agent: ebpf-runtime-guard/1.0
Content-Length: 398
Content-Type: application/json
Accept-Encoding: gzip

{"timestamp":"2026-12-15T10:00:13Z","event_type":"open","pid":6193,"ppid":6192,"uid":0,"comm":"runc:[2:INIT]","container_id":"4909fe1e800b","filename":"/etc/passwd","open_flags":524288,"findings":[{"rule_id":"sensitive-file-read-attempt","severity":"high","description":"Sensitive credential or key file opened","reason":"filename=/etc/passwd","mitre":["T1552","T1005"]}],"mitre":["T1552","T1005"]}
```

The exporter is asynchronous and non-blocking: a slow or unavailable webhook cannot stall the ring-buffer reader.

---

## 5. SQLite persistence

The store uses SQLite WAL mode, so queries work while the agent is writing. Query the `ebpf-alerts` volume:

```powershell
docker run --rm -v ebpf-alerts:/app/data --entrypoint sqlite3 ebpf-runtime-guard:latest /app/data/alerts.db "SELECT timestamp, event_type, comm, dst_ip, dst_port, rule_ids FROM alerts WHERE event_type='connect' ORDER BY id DESC LIMIT 8;"
```

```text
2026-12-15T10:00:02Z|connect|nc|127.0.0.1|4444|reverse-shell-port
2026-12-15T09:59:35Z|connect|nc|2001:db8::1|4444|reverse-shell-port
2026-12-15T09:59:35Z|connect|nc|127.0.0.1|4444|reverse-shell-port
2026-12-15T09:57:43Z|connect|nc|127.0.0.1|4444|reverse-shell-port
2026-12-15T09:54:20Z|connect|nc|2001:db8::1|4444|reverse-shell-port
2026-12-15T09:54:20Z|connect|nc|127.0.0.1|4444|reverse-shell-port
2026-12-15T09:51:26Z|connect|nc|::|4444|reverse-shell-port
2026-12-15T09:51:26Z|connect|nc|::|4444|reverse-shell-port
```

Detection counts:

```powershell
docker run --rm -v ebpf-alerts:/app/data --entrypoint sqlite3 ebpf-runtime-guard:latest /app/data/alerts.db "SELECT rule_ids, COUNT(*) FROM alerts GROUP BY rule_ids ORDER BY COUNT(*) DESC;"
```

```text
sensitive-file-read-attempt|284
shell-exec|170
suspicious-tmp-exec|34
recon-or-exfil-tool|14
reverse-shell-port|10
package-manager-exec|2
```

---

## 6. Learning mode

Run in a known-good window, then review the generated YAML before enforcing it:

```powershell
docker run -d --name ebpf-runtime-guard-learn `
  --privileged --pid=host --cgroupns=host `
  -v /sys/kernel/debug:/sys/kernel/debug:ro `
  -v /sys/fs/bpf:/sys/fs/bpf `
  -v /proc:/host/proc:ro `
  -v /sys/fs/cgroup:/host/sys/fs/cgroup:ro `
  -v ebpf-alerts:/app/data `
  ebpf-runtime-guard:latest `
  --rules /app/internal/rules/default_rules.yaml `
  --baseline= `
  --proc-root /host/proc `
  --cgroup-root /host/sys/fs/cgroup `
  --db-path= `
  --learn 15 --learn-out /app/data/learned_baseline.yaml `
  --log-all
```

Completion log:

```text
2026/12/15 10:01:12 learned baseline written to /app/data/learned_baseline.yaml
```

Generated baseline (excerpt):

```yaml
# Generated by ebpf-runtime-guard --learn.
# Review before use: this is a starter allowlist from observed activity.
version: 1
allow:
    exec_filename_any:
        - /bin/sh
        - /usr/bin/curl
        - /usr/bin/nc
        - /usr/bin/runc
        - /usr/bin/sh
    exec_filename_prefix:
        - /bin/
        - /usr/bin/
    exec_comm_any:
        - containerd-shim
        - runc
        - runc:[2:INIT]
        - sh
    connect_dst_ports:
        - 53
        - 443
    connect_dst_ips:
        - 104.20.23.154
        - 127.0.0.1
        - 2606:4700:10::6814:179a
        - 2606:4700:10::ac42:93f3
    open_filename_prefix:
        - /dev/
        - /etc/
        - /lib/
        - /usr/
```

---

## 7. Web dashboard

The agent was restarted with `--dashboard` and host port `8080` published:

```powershell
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
  --dashboard --log-all
```

Startup log:

```text
2026/12/15 10:46:49 dashboard enabled -> http://localhost:8080
```

Health API:

```powershell
curl.exe -s http://localhost:8080/api/health
```

```json
{"status":"ok"}
```

Summary API:

```powershell
curl.exe -s http://localhost:8080/api/summary
```

```json
{"total_alerts":1586,"by_event_type":{"connect":13,"exec":757,"open":816},"by_rule":{"package-manager-exec":2,"recon-or-exfil-tool":17,"reverse-shell-port":13,"sensitive-file-read-attempt":816,"shell-exec":696,"suspicious-tmp-exec":42},"unique_ips":3,"last_alert_time":"2026-12-15T10:46:57Z"}
```

Recent alerts API (excerpt):

```powershell
curl.exe -s "http://localhost:8080/api/alerts?limit=3"
```

```json
[{"id":1586,"timestamp":"2026-12-15T10:46:57Z","event_type":"connect","pid":26263,"ppid":26255,"comm":"nc","container_id":"5ba32aa386d3","dst_ip":"2001:db8::1","dst_port":4444,"rule_ids":"reverse-shell-port","findings":"[{\"rule_id\":\"reverse-shell-port\",\"severity\":\"high\",\"description\":\"Outbound connection to common reverse-shell port\",\"reason\":\"dst_port=4444\",\"mitre\":[\"T1571\"]}]","mitre":"[\"T1571\"]"}]
```

The HTML page at `http://localhost:8080/` returned `HTTP 200` and auto-refreshes every 5 seconds with cards, top-rule bars, event-type bars, and a recent-alert table.

---

## 8. Tests

```text
ok  github.com/subhajit/ebpf-runtime-guard/internal/baseline
ok  github.com/subhajit/ebpf-runtime-guard/internal/dashboard
ok  github.com/subhajit/ebpf-runtime-guard/internal/enrich
ok  github.com/subhajit/ebpf-runtime-guard/internal/events
ok  github.com/subhajit/ebpf-runtime-guard/internal/learn
ok  github.com/subhajit/ebpf-runtime-guard/internal/rules
ok  github.com/subhajit/ebpf-runtime-guard/internal/store
```

These terminal captures can be used directly as demo screenshots; the JSON block is the same payload shipped to stdout, webhook, and SQLite `raw` column.

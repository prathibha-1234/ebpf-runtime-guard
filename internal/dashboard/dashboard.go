package dashboard

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	_ "modernc.org/sqlite"
)

// Server exposes a lightweight read-only dashboard for persisted alerts.
type Server struct {
	db   *sql.DB
	s    *http.Server
	user string
	pass string
}

// New opens the alert DB in read-only mode. WAL mode in the writer allows live reads.
func New(dbPath, host string, port int, user, pass string) (*Server, error) {
	if dbPath == "" {
		return nil, fmt.Errorf("dashboard requires a database path")
	}
	if host == "" {
		host = "0.0.0.0"
	}
	if port <= 0 || port > 65535 {
		port = 8080
	}
	db, err := sql.Open("sqlite", "file:"+dbPath+"?mode=ro")
	if err != nil {
		return nil, fmt.Errorf("open dashboard db: %w", err)
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping dashboard db: %w", err)
	}

	s := &Server{db: db, user: user, pass: pass}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleRoot)
	mux.HandleFunc("/api/summary", s.handleSummary)
	mux.HandleFunc("/api/alerts", s.handleAlerts)
	mux.HandleFunc("/api/health", s.handleHealth)

	var handler http.Handler = mux
	if user != "" {
		handler = s.basicAuth(mux)
	}
	s.s = &http.Server{
		Addr:              net.JoinHostPort(host, strconv.Itoa(port)),
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	return s, nil
}

// Start begins serving in the background.
func (s *Server) Start() error {
	if s == nil || s.s == nil {
		return fmt.Errorf("nil dashboard server")
	}
	go func() {
		if err := s.s.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Printf("dashboard server stopped: %v\n", err)
		}
	}()
	return nil
}

func (s *Server) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.s.Shutdown(ctx)
	return s.db.Close()
}

func (s *Server) basicAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		userOK := subtle.ConstantTimeCompare([]byte(user), []byte(s.user)) == 1
		passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(s.pass)) == 1
		if !ok || !userOK || !passOK {
			w.Header().Set("WWW-Authenticate", `Basic realm="eBPF Runtime Guard"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type summary struct {
	TotalAlerts   int64            `json:"total_alerts"`
	ByEventType   map[string]int64 `json:"by_event_type"`
	ByRule        map[string]int64 `json:"by_rule"`
	UniqueIPs     int64            `json:"unique_ips"`
	LastAlertTime string           `json:"last_alert_time"`
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	sum := summary{
		ByEventType: map[string]int64{},
		ByRule:      map[string]int64{},
	}

	var err error
	sum.TotalAlerts, err = queryInt64(s.db, `SELECT COUNT(*) FROM alerts`)
	if err != nil {
		httpError(w, err)
		return
	}
	sum.UniqueIPs, err = queryInt64(s.db, `SELECT COUNT(DISTINCT dst_ip) FROM alerts WHERE dst_ip IS NOT NULL AND dst_ip != ''`)
	if err != nil {
		httpError(w, err)
		return
	}
	_ = s.db.QueryRow(`SELECT COALESCE(MAX(timestamp), 'never') FROM alerts`).Scan(&sum.LastAlertTime)

	rows, err := s.db.Query(`SELECT event_type, COUNT(*) FROM alerts GROUP BY event_type`)
	if err != nil {
		httpError(w, err)
		return
	}
	for rows.Next() {
		var k string
		var v int64
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			httpError(w, err)
			return
		}
		sum.ByEventType[k] = v
	}
	rows.Close()

	rows, err = s.db.Query(`SELECT rule_ids, COUNT(*) FROM alerts WHERE rule_ids IS NOT NULL AND rule_ids != '' GROUP BY rule_ids`)
	if err != nil {
		httpError(w, err)
		return
	}
	for rows.Next() {
		var k string
		var v int64
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			httpError(w, err)
			return
		}
		sum.ByRule[k] = v
	}
	rows.Close()

	writeJSON(w, sum)
}

type alertRow struct {
	ID          int64  `json:"id"`
	Timestamp   string `json:"timestamp"`
	EventType   string `json:"event_type"`
	PID         int64  `json:"pid"`
	PPID        int64  `json:"ppid"`
	Comm        string `json:"comm"`
	ContainerID string `json:"container_id"`
	Filename    string `json:"filename"`
	DstIP       string `json:"dst_ip"`
	DstPort     int64  `json:"dst_port"`
	RuleIDs     string `json:"rule_ids"`
	Findings    string `json:"findings"`
	MITRE       string `json:"mitre"`
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if _, err := fmt.Sscanf(v, "%d", &limit); err != nil || limit <= 0 || limit > 1000 {
			limit = 100
		}
	}

	rows, err := s.db.Query(`
SELECT id, timestamp, event_type, COALESCE(pid,0), COALESCE(ppid,0), COALESCE(comm,''),
       COALESCE(container_id,''), COALESCE(filename,''), COALESCE(dst_ip,''), COALESCE(dst_port,0),
       COALESCE(rule_ids,''), COALESCE(findings,'[]'), COALESCE(mitre,'[]')
FROM alerts ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		httpError(w, err)
		return
	}
	defer rows.Close()

	alerts := []alertRow{}
	for rows.Next() {
		var a alertRow
		if err := rows.Scan(&a.ID, &a.Timestamp, &a.EventType, &a.PID, &a.PPID, &a.Comm,
			&a.ContainerID, &a.Filename, &a.DstIP, &a.DstPort, &a.RuleIDs, &a.Findings, &a.MITRE); err != nil {
			httpError(w, err)
			return
		}
		alerts = append(alerts, a)
	}
	writeJSON(w, alerts)
}

func queryInt64(db *sql.DB, query string) (int64, error) {
	var v int64
	err := db.QueryRow(query).Scan(&v)
	return v, err
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusInternalServerError)
}

const page = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>eBPF Runtime Guard Dashboard</title>
<style>
:root { color-scheme: dark; --bg:#0b1020; --card:#151c32; --line:#263252; --accent:#4ade80; --muted:#94a3b8; --danger:#f87171; }
* { box-sizing:border-box; }
body { margin:0; font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; background:var(--bg); color:#e5e7eb; }
header { padding:24px 32px 12px; border-bottom:1px solid var(--line); }
h1 { margin:0; font-size:24px; letter-spacing:.2px; }
.sub { color:var(--muted); font-size:13px; margin-top:6px; }
main { padding:24px 32px 48px; max-width:1400px; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:16px; margin-bottom:24px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:14px; padding:18px; }
.card .label { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.08em; }
.card .value { font-size:30px; font-weight:700; margin-top:8px; color:var(--accent); }
.grid { display:grid; grid-template-columns:1fr 2fr; gap:20px; }
@media(max-width:900px){ .grid { grid-template-columns:1fr; } }
.panel { background:var(--card); border:1px solid var(--line); border-radius:14px; padding:18px; }
.panel h2 { font-size:15px; margin:0 0 14px; color:#cbd5e1; }
.bar { display:flex; align-items:center; gap:10px; margin:8px 0; font-size:13px; }
.bar .name { width:210px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:#cbd5e1; }
.bar .track { flex:1; height:9px; background:#0b1226; border-radius:99px; overflow:hidden; }
.bar .fill { height:100%; background:linear-gradient(90deg,#22c55e,#4ade80); border-radius:99px; }
.bar .count { width:44px; text-align:right; color:var(--muted); }
table { width:100%; border-collapse:collapse; font-size:12px; }
th,td { text-align:left; padding:9px 8px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; text-transform:uppercase; font-size:10px; letter-spacing:.07em; }
tr:hover td { background:#1a2340; }
.sev { font-weight:700; }
.sev-high,.sev-critical { color:var(--danger); }
.sev-medium { color:#fbbf24; }
.sev-low,.sev-info { color:#60a5fa; }
.code { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
.empty { color:var(--muted); padding:28px; text-align:center; }
</style>
</head>
<body>
<header>
  <h1>eBPF Runtime Guard Dashboard</h1>
  <div class="sub">Read-only live view of persisted alerts · auto-refresh every 5s</div>
</header>
<main>
  <section class="cards">
    <div class="card"><div class="label">Total alerts</div><div class="value" id="total">–</div></div>
    <div class="card"><div class="label">Unique destination IPs</div><div class="value" id="ips">–</div></div>
    <div class="card"><div class="label">Last alert</div><div class="value" id="last" style="font-size:15px">–</div></div>
    <div class="card"><div class="label">Status</div><div class="value" id="status" style="color:#4ade80">LIVE</div></div>
  </section>

  <section class="grid">
    <div class="panel">
      <h2>Top rules</h2>
      <div id="rules"><div class="empty">Loading…</div></div>
      <h2 style="margin-top:24px">Event types</h2>
      <div id="types"><div class="empty">Loading…</div></div>
    </div>
    <div class="panel">
      <h2>Recent alerts</h2>
      <div style="overflow:auto; max-height:660px">
        <table>
          <thead><tr><th>Time</th><th>Rule</th><th>Sev</th><th>Event</th><th>Process</th><th>Target</th><th>PID/PPID</th></tr></thead>
          <tbody id="alerts"><tr><td colspan="7" class="empty">Loading…</td></tr></tbody>
        </table>
      </div>
    </div>
  </section>
</main>
<script>
function esc(s){ return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function sevClass(s){ return 'sev-' + String(s||'info').toLowerCase(); }
function parseFindings(raw){ try { const v = JSON.parse(raw || '[]'); return Array.isArray(v) ? v : []; } catch { return []; } }

function bars(el, obj){
  const entries = Object.entries(obj || {}).sort((a,b)=>b[1]-a[1]).slice(0,10);
  if (!entries.length) { el.innerHTML = '<div class="empty">No data yet</div>'; return; }
  const max = Math.max(...entries.map(e=>e[1]), 1);
  el.innerHTML = entries.map(([k,v]) =>
    '<div class="bar"><div class="name" title="'+esc(k)+'">'+esc(k)+'</div>'+
    '<div class="track"><div class="fill" style="width:'+(v/max*100)+'%"></div></div>'+
    '<div class="count">'+v+'</div></div>').join('');
}

async function refresh(){
  try {
    const [sum, alerts] = await Promise.all([
      fetch('/api/summary').then(r=>r.json()),
      fetch('/api/alerts?limit=150').then(r=>r.json())
    ]);
    document.getElementById('total').textContent = sum.total_alerts ?? 0;
    document.getElementById('ips').textContent = sum.unique_ips ?? 0;
    document.getElementById('last').textContent = sum.last_alert_time ?? 'never';
    document.getElementById('status').textContent = 'LIVE';
    bars(document.getElementById('rules'), sum.by_rule);
    bars(document.getElementById('types'), sum.by_event_type);

    const body = document.getElementById('alerts');
    if (!alerts.length) { body.innerHTML = '<tr><td colspan="7" class="empty">No alerts yet — trigger a demo event.</td></tr>'; return; }
    body.innerHTML = alerts.map(a => {
      const findings = parseFindings(a.findings);
      const f = findings[0] || {severity:'info', rule_id:a.rule_ids || '-'};
      let target = a.filename || '';
      if (a.event_type === 'connect') target = (a.dst_ip ? a.dst_ip+':'+a.dst_port : String(a.dst_port || ''));
      return '<tr>'+
        '<td class="code">'+esc(a.timestamp)+'</td>'+
        '<td>'+esc(f.rule_id)+'</td>'+
        '<td class="sev '+sevClass(f.severity)+'">'+esc(f.severity)+'</td>'+
        '<td>'+esc(a.event_type)+'</td>'+
        '<td>'+esc(a.comm)+'</td>'+
        '<td class="code">'+esc(target)+'</td>'+
        '<td class="code">'+esc(a.pid)+'/'+esc(a.ppid)+'</td>'+
      '</tr>';
    }).join('');
  } catch (e) {
    document.getElementById('status').textContent = 'ERROR';
    document.getElementById('status').style.color = '#f87171';
  }
}
refresh();
setInterval(refresh, 5000);
</script>
</body>
</html>`

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(page))
}

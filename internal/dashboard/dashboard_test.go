package dashboard

import (
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestDashboardAPIs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
CREATE TABLE alerts (
  id INTEGER PRIMARY KEY, timestamp TEXT, event_type TEXT, pid INTEGER, ppid INTEGER,
  comm TEXT, container_id TEXT, filename TEXT, dst_ip TEXT, dst_port INTEGER,
  rule_ids TEXT, findings TEXT, mitre TEXT
);
INSERT INTO alerts (timestamp,event_type,pid,ppid,comm,rule_ids,findings,mitre)
  VALUES ('2026-12-15T00:00:00Z','exec',42,1,'sh','shell-exec','[]','[]');
INSERT INTO alerts (timestamp,event_type,pid,ppid,comm,dst_ip,dst_port,rule_ids,findings,mitre)
  VALUES ('2026-12-15T00:00:01Z','connect',43,42,'nc','127.0.0.1',4444,'reverse-shell-port','[]','[]');
`)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := New(path, "127.0.0.1", 18080, "", "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	rr := httptest.NewRecorder()
	s.handleSummary(rr, httptest.NewRequest("GET", "/api/summary", nil))
	if rr.Code != 200 {
		t.Fatalf("summary status = %d: %s", rr.Code, rr.Body.String())
	}
	var sum summary
	if err := json.Unmarshal(rr.Body.Bytes(), &sum); err != nil {
		t.Fatal(err)
	}
	if sum.TotalAlerts != 2 {
		t.Fatalf("total alerts = %d, want 2", sum.TotalAlerts)
	}
	if sum.ByRule["shell-exec"] != 1 || sum.ByRule["reverse-shell-port"] != 1 {
		t.Fatalf("by_rule = %#v", sum.ByRule)
	}
	if sum.UniqueIPs != 1 {
		t.Fatalf("unique IPs = %d, want 1", sum.UniqueIPs)
	}

	rr = httptest.NewRecorder()
	s.handleAlerts(rr, httptest.NewRequest("GET", "/api/alerts?limit=10", nil))
	if rr.Code != 200 {
		t.Fatalf("alerts status = %d: %s", rr.Code, rr.Body.String())
	}
	var rows []alertRow
	if err := json.Unmarshal(rr.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("alert rows = %d, want 2", len(rows))
	}
	if rows[0].RuleIDs != "reverse-shell-port" {
		t.Fatalf("first rule = %q, want reverse-shell-port", rows[0].RuleIDs)
	}

	rr = httptest.NewRecorder()
	s.handleRoot(rr, httptest.NewRequest("GET", "/", nil))
	if rr.Code != 200 {
		t.Fatalf("root status = %d", rr.Code)
	}
	if !contains(rr.Body.String(), "eBPF Runtime Guard Dashboard") {
		t.Fatal("root page missing title")
	}
}

func TestBasicAuth(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE alerts (id INTEGER PRIMARY KEY, timestamp TEXT, event_type TEXT, pid INTEGER, ppid INTEGER, comm TEXT, container_id TEXT, filename TEXT, dst_ip TEXT, dst_port INTEGER, rule_ids TEXT, findings TEXT, mitre TEXT);`)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := New(path, "127.0.0.1", 18081, "admin", "secret")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	rr := httptest.NewRecorder()
	s.s.Handler.ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
	if rr.Code != 401 {
		t.Fatalf("unauthenticated status = %d, want 401", rr.Code)
	}
	if rr.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("missing WWW-Authenticate header")
	}

	req := httptest.NewRequest("GET", "/", nil)
	req.SetBasicAuth("admin", "secret")
	rr = httptest.NewRecorder()
	s.s.Handler.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("authenticated status = %d, want 200", rr.Code)
	}

	req = httptest.NewRequest("GET", "/", nil)
	req.SetBasicAuth("admin", "wrong")
	rr = httptest.NewRecorder()
	s.s.Handler.ServeHTTP(rr, req)
	if rr.Code != 401 {
		t.Fatalf("wrong password status = %d, want 401", rr.Code)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

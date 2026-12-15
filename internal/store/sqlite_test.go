package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/subhajit/ebpf-runtime-guard/internal/alert"
	"github.com/subhajit/ebpf-runtime-guard/internal/rules"
)

func TestSQLitePersistsAlert(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.db")
	s, err := NewSQLite(path, 10)
	if err != nil {
		t.Fatalf("NewSQLite: %v", err)
	}
	s.Send(alert.Alert{
		Timestamp: "2026-12-15T00:00:00Z",
		EventType: "exec",
		PID:       42,
		PPID:      1,
		Comm:      "sh",
		Findings:  []rules.Finding{{RuleID: "shell-exec"}},
	})
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	defer db.Close()

	var journalMode string
	if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatalf("journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("journal_mode = %q, want wal", journalMode)
	}

	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM alerts`).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatalf("count = %d, want 1", count)
	}

	var ruleIDs string
	if err := db.QueryRow(`SELECT rule_ids FROM alerts LIMIT 1`).Scan(&ruleIDs); err != nil {
		t.Fatalf("rule_ids: %v", err)
	}
	if ruleIDs != "shell-exec" {
		t.Fatalf("rule_ids = %q, want shell-exec", ruleIDs)
	}
}

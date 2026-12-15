package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	_ "modernc.org/sqlite"

	"github.com/subhajit/ebpf-runtime-guard/internal/alert"
)

// SQLite persists alerts asynchronously so the ring-buffer loop never blocks on disk I/O.
type SQLite struct {
	db   *sql.DB
	ch   chan alert.Alert
	done chan struct{}
	wg   sync.WaitGroup
	once sync.Once

	mu      sync.Mutex
	lastErr error
}

const schema = `
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    pid         INTEGER,
    ppid        INTEGER,
    uid         INTEGER,
    comm        TEXT,
    parent_comm TEXT,
    container_id TEXT,
    filename    TEXT,
    args        TEXT,
    dst_ip      TEXT,
    dst_port    INTEGER,
    open_flags  INTEGER,
    rule_ids    TEXT,
    findings    TEXT,
    mitre       TEXT,
    raw         TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_event_type ON alerts(event_type);
CREATE INDEX IF NOT EXISTS idx_alerts_container ON alerts(container_id);
`

func NewSQLite(path string, bufferSize int) (*SQLite, error) {
	if path == "" {
		return nil, nil
	}
	if bufferSize <= 0 {
		bufferSize = 100
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	// WAL allows live queries from sqlite3 while the agent keeps writing.
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA synchronous=NORMAL;`); err != nil {
		db.Close()
		return nil, fmt.Errorf("configure sqlite: %w", err)
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}

	s := &SQLite{db: db, ch: make(chan alert.Alert, bufferSize), done: make(chan struct{})}
	s.wg.Add(1)
	go s.worker()
	return s, nil
}

func (s *SQLite) Send(a alert.Alert) {
	if s == nil {
		return
	}
	select {
	case s.ch <- a:
	default:
		log.Printf("sqlite queue full, dropping alert for pid=%d", a.PID)
	}
}

func (s *SQLite) Close() error {
	if s == nil {
		return nil
	}
	s.once.Do(func() { close(s.done) })
	s.wg.Wait()

	s.mu.Lock()
	err := s.lastErr
	s.mu.Unlock()
	if closeErr := s.db.Close(); err == nil {
		err = closeErr
	}
	return err
}

func (s *SQLite) worker() {
	defer s.wg.Done()
	for {
		select {
		case a := <-s.ch:
			s.insert(a)
		case <-s.done:
			// Drain anything already queued before exiting.
			for {
				select {
				case a := <-s.ch:
					s.insert(a)
				default:
					return
				}
			}
		}
	}
}

func (s *SQLite) insert(a alert.Alert) {
	findings, err := json.Marshal(a.Findings)
	if err != nil {
		s.setErr(err)
		return
	}
	mitre, err := json.Marshal(a.MITRE)
	if err != nil {
		s.setErr(err)
		return
	}
	raw, err := json.Marshal(a)
	if err != nil {
		s.setErr(err)
		return
	}

	ruleIDs := make([]string, 0, len(a.Findings))
	for _, f := range a.Findings {
		ruleIDs = append(ruleIDs, f.RuleID)
	}

	_, err = s.db.Exec(`
INSERT INTO alerts (
    timestamp, event_type, pid, ppid, uid, comm, parent_comm, container_id,
    filename, args, dst_ip, dst_port, open_flags, rule_ids, findings, mitre, raw
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.Timestamp, a.EventType, a.PID, a.PPID, a.UID, a.Comm, a.ParentComm, a.ContainerID,
		a.Filename, a.Args, a.DstIP, a.DstPort, a.OpenFlags, strings.Join(ruleIDs, ","),
		string(findings), string(mitre), string(raw),
	)
	if err != nil {
		s.setErr(err)
	}
}

func (s *SQLite) setErr(err error) {
	s.mu.Lock()
	if s.lastErr == nil {
		s.lastErr = err
	}
	s.mu.Unlock()
	log.Printf("sqlite insert failed: %v", err)
}

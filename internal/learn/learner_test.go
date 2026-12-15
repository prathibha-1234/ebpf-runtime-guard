package learn

import (
	"encoding/binary"
	"path/filepath"
	"testing"

	"github.com/subhajit/ebpf-runtime-guard/internal/baseline"
	"github.com/subhajit/ebpf-runtime-guard/internal/events"
)

func TestLearnerWritesLoadableBaseline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "learned.yaml")
	l := New()

	execEv := events.Event{EventType: events.EventExec}
	copy(execEv.Filename[:], "/usr/bin/runc")
	copy(execEv.Comm[:], "runc")
	l.Add(execEv)

	connectEv := events.Event{EventType: events.EventConnect, DstFamily: events.DstFamilyIPv4, DstPort: 443}
	b := []byte{93, 184, 216, 10} // 10.216.184.93
	connectEv.DstAddr4 = binary.LittleEndian.Uint32(b)
	l.Add(connectEv)

	if err := l.Write(path); err != nil {
		t.Fatalf("Write: %v", err)
	}
	checker, err := baseline.Load(path)
	if err != nil {
		t.Fatalf("baseline.Load: %v", err)
	}
	if !checker.IsAllowed(execEv) {
		t.Fatal("learned baseline should allow observed exec")
	}
	if !checker.IsAllowed(connectEv) {
		t.Fatal("learned baseline should allow observed connect")
	}
}

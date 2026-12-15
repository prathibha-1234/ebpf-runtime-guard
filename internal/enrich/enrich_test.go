package enrich

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/subhajit/ebpf-runtime-guard/internal/events"
)

func TestParseProcStat(t *testing.T) {
	line := "1234 (sh -c) S 1 1234 1234 0 -1 4194304 100 0 1 0 0 0 0 0 0 0 0 0 0 0 0"
	ppid, comm, err := ParseProcStat(line)
	if err != nil {
		t.Fatalf("ParseProcStat: %v", err)
	}
	if ppid != 1 {
		t.Fatalf("ppid = %d, want 1", ppid)
	}
	if comm != "sh -c" {
		t.Fatalf("comm = %q, want sh -c", comm)
	}
}

func TestApplyPreservesKernelPPIDWhenProcUnavailable(t *testing.T) {
	en := New(t.TempDir(), t.TempDir())
	ev := events.Event{Pid: 4242, Ppid: 99}

	res := en.Apply(&ev)

	if res.Ppid != 99 {
		t.Fatalf("result PPID = %d, want 99 (kernel value)", res.Ppid)
	}
	if ev.Ppid != 99 {
		t.Fatalf("event PPID = %d, want 99", ev.Ppid)
	}
}

func TestApplyUsesProcPPIDWhenAvailable(t *testing.T) {
	proc := t.TempDir()
	pidDir := filepath.Join(proc, "4242")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := "4242 (child) S 77 77 77 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	en := New(proc, t.TempDir())
	ev := events.Event{Pid: 4242, Ppid: 99}

	res := en.Apply(&ev)

	if res.Ppid != 77 {
		t.Fatalf("result PPID = %d, want 77 from /proc", res.Ppid)
	}
	if res.ParentComm != "child" {
		t.Fatalf("parent comm = %q, want parent comm from /proc", res.ParentComm)
	}
}

func TestExtractContainerID(t *testing.T) {
	cases := map[string]string{
		"/sys/fs/cgroup/docker/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": "0123456789ab",
		"/kubepods/burstable/cri-containerd-abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890.scope": "abcdef123456",
	}
	for path, want := range cases {
		if got := extractContainerID(path); got != want {
			t.Errorf("extractContainerID(%q) = %q, want %q", path, got, want)
		}
	}
}

package baseline

import (
	"testing"

	"github.com/subhajit/ebpf-runtime-guard/internal/events"
	"github.com/subhajit/ebpf-runtime-guard/internal/rules"
)

func baselineEvent(typ uint32, filename string, port uint32) events.Event {
	var ev events.Event
	ev.EventType = typ
	ev.DstPort = port
	copy(ev.Filename[:], filename)
	return ev
}

func TestIsAllowedExec(t *testing.T) {
	c := &Checker{}
	c.cfg.Allow.ExecFilenameAny = []string{"/usr/bin/runc"}
	c.cfg.Allow.ExecFilenamePrefix = []string{"/usr/local/bin/"}

	if !c.IsAllowed(baselineEvent(events.EventExec, "/usr/bin/runc", 0)) {
		t.Fatal("runc should be allowed by exact match")
	}
	if !c.IsAllowed(baselineEvent(events.EventExec, "/usr/local/bin/ebpf-runtime-guard", 0)) {
		t.Fatal("agent should be allowed by prefix")
	}
	if c.IsAllowed(baselineEvent(events.EventExec, "/bin/sh", 0)) {
		t.Fatal("shell should not be allowed")
	}
}

func TestApplyObserveSuppressesAllowed(t *testing.T) {
	c := &Checker{}
	c.cfg.Allow.ConnectDstPorts = []uint32{443}
	findings := []rules.Finding{{RuleID: "test"}}

	got := c.Apply(baselineEvent(events.EventConnect, "", 443), findings, "observe")
	if len(got) != 0 {
		t.Fatalf("allowed event should be suppressed, got %v", got)
	}
}

func TestApplyEnforceAddsViolation(t *testing.T) {
	c := &Checker{}
	got := c.Apply(baselineEvent(events.EventExec, "/bin/sh", 0), nil, "enforce")
	if len(got) != 1 || got[0].RuleID != "baseline-violation" {
		t.Fatalf("expected baseline-violation, got %v", got)
	}
}

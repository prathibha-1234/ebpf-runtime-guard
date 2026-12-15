package rules

import (
	"testing"

	"github.com/subhajit/ebpf-runtime-guard/internal/events"
)

func testEvent(t uint32, filename string) events.Event {
	var ev events.Event
	ev.EventType = t
	copy(ev.Filename[:], filename)
	return ev
}

func TestEvaluateFilenameRule(t *testing.T) {
	eng := &Engine{rules: []Rule{{
		ID:       "shell-exec",
		Severity: SeverityMedium,
		Event:    "exec",
		MITRE:    []string{"T1059.004"},
		Match:    Match{FilenameAny: []string{"/bin/sh"}},
	}}}

	findings := eng.Evaluate(testEvent(events.EventExec, "/bin/sh"))
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].MITRE[0] != "T1059.004" {
		t.Fatalf("mitre = %v", findings[0].MITRE)
	}
}

func TestEvaluateOpenRule(t *testing.T) {
	eng := &Engine{rules: []Rule{{
		ID:       "sensitive-open",
		Severity: SeverityHigh,
		Event:    "open",
		Match:    Match{FilenameAny: []string{"/etc/shadow"}},
	}}}

	if got := len(eng.Evaluate(testEvent(events.EventOpen, "/etc/shadow"))); got != 1 {
		t.Fatalf("open findings = %d, want 1", got)
	}
	if got := len(eng.Evaluate(testEvent(events.EventExec, "/etc/shadow"))); got != 0 {
		t.Fatalf("exec findings = %d, want 0", got)
	}
}

func TestEventTypeMatches(t *testing.T) {
	cases := []struct {
		rule string
		typ  uint32
		want bool
	}{
		{"*", events.EventExec, true},
		{"exec", events.EventExec, true},
		{"exec", events.EventConnect, false},
		{"open", events.EventOpen, true},
	}
	for _, c := range cases {
		if got := eventTypeMatches(c.rule, c.typ); got != c.want {
			t.Errorf("eventTypeMatches(%q,%d) = %v, want %v", c.rule, c.typ, got, c.want)
		}
	}
}

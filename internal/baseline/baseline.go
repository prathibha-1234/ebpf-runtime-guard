package baseline

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/subhajit/ebpf-runtime-guard/internal/events"
	"github.com/subhajit/ebpf-runtime-guard/internal/rules"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Version int `yaml:"version"`
	Allow   struct {
		ExecFilenameAny    []string `yaml:"exec_filename_any"`
		ExecFilenamePrefix []string `yaml:"exec_filename_prefix"`
		ExecCommAny        []string `yaml:"exec_comm_any"`
		ConnectDstPorts    []uint32 `yaml:"connect_dst_ports"`
		ConnectDstIPs      []string `yaml:"connect_dst_ips"`
		OpenFilenamePrefix []string `yaml:"open_filename_prefix"`
	} `yaml:"allow"`
}

type Checker struct {
	cfg Config
}

func Load(path string) (*Checker, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse baseline: %w", err)
	}
	return &Checker{cfg: cfg}, nil
}

// IsAllowed reports whether the event matches the allowlist.
func (c *Checker) IsAllowed(ev events.Event) bool {
	if c == nil {
		return false
	}

	filename := ev.FilenameString()
	comm := ev.CommString()
	base := filepath.Base(filename)

	switch ev.EventType {
	case events.EventExec:
		if matchAny(filename, base, c.cfg.Allow.ExecFilenameAny) {
			return true
		}
		if matchPrefix(filename, c.cfg.Allow.ExecFilenamePrefix) {
			return true
		}
		if containsEqual(comm, c.cfg.Allow.ExecCommAny) {
			return true
		}
	case events.EventConnect:
		if containsUint(ev.DstPort, c.cfg.Allow.ConnectDstPorts) {
			return true
		}
		if containsEqual(ev.DstIPString(), c.cfg.Allow.ConnectDstIPs) {
			return true
		}
	case events.EventOpen:
		if matchPrefix(filename, c.cfg.Allow.OpenFilenamePrefix) {
			return true
		}
	}
	return false
}

// Apply filters/supplements findings based on baseline mode.
// mode: "" | "observe" | "enforce"
func (c *Checker) Apply(ev events.Event, findings []rules.Finding, mode string) []rules.Finding {
	if c == nil {
		return findings
	}

	if c.IsAllowed(ev) {
		// Known-good activity: suppress rule noise.
		return nil
	}

	if strings.EqualFold(mode, "enforce") {
		findings = append(findings, rules.Finding{
			RuleID:      "baseline-violation",
			Severity:    rules.SeverityHigh,
			Description: "Runtime activity not present in baseline allowlist",
			Reason:      baselineReason(ev),
			MITRE:       []string{"T1082"},
		})
	}
	return findings
}

func baselineReason(ev events.Event) string {
	switch ev.EventType {
	case events.EventExec:
		return "unexpected_exec=" + ev.FilenameString()
	case events.EventConnect:
		return fmt.Sprintf("unexpected_connect=%s:%d", ev.DstIPString(), ev.DstPort)
	case events.EventOpen:
		return "unexpected_open=" + ev.FilenameString()
	default:
		return "unexpected_event=" + ev.TypeString()
	}
}

func matchAny(filename, base string, vals []string) bool {
	for _, v := range vals {
		if filename == v || base == v {
			return true
		}
	}
	return false
}

func matchPrefix(filename string, vals []string) bool {
	for _, v := range vals {
		if strings.HasPrefix(filename, v) {
			return true
		}
	}
	return false
}

func containsEqual(s string, vals []string) bool {
	for _, v := range vals {
		if s == v {
			return true
		}
	}
	return false
}

func containsUint(v uint32, vals []uint32) bool {
	for _, x := range vals {
		if v == x {
			return true
		}
	}
	return false
}

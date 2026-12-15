package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/subhajit/ebpf-runtime-guard/internal/events"
	"gopkg.in/yaml.v3"
)

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCrit     Severity = "critical"
)

type Match struct {
	FilenameAny     []string `yaml:"filename_any"`
	FilenamePrefix  []string `yaml:"filename_prefix"`
	CommAny         []string `yaml:"comm_any"`
	ArgsContains    []string `yaml:"args_contains"`
	DstPorts        []uint32 `yaml:"dst_ports"`
	DstIPs          []string `yaml:"dst_ips"`
	MinUID          *uint32  `yaml:"min_uid"`
	MaxUID          *uint32  `yaml:"max_uid"`
}

type Rule struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description"`
	Severity    Severity `yaml:"severity"`
	Event       string   `yaml:"event"` // exec | connect | open | *
	MITRE       []string `yaml:"mitre"`
	Match       Match    `yaml:"match"`
}

type Config struct {
	Rules []Rule `yaml:"rules"`
}

type Engine struct {
	rules []Rule
}

type Finding struct {
	RuleID      string   `json:"rule_id"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`
	Reason      string   `json:"reason"`
	MITRE       []string `json:"mitre,omitempty"`
}

func Load(path string) (*Engine, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	if len(cfg.Rules) == 0 {
		return nil, fmt.Errorf("no rules found in %s", path)
	}
	return &Engine{rules: cfg.Rules}, nil
}

func (e *Engine) Evaluate(ev events.Event) []Finding {
	var findings []Finding
	for _, r := range e.rules {
		if !eventTypeMatches(r.Event, ev.EventType) {
			continue
		}
		if ok, reason := r.matches(ev); ok {
			findings = append(findings, Finding{
				RuleID:      r.ID,
				Severity:    r.Severity,
				Description: r.Description,
				Reason:      reason,
				MITRE:       append([]string(nil), r.MITRE...),
			})
		}
	}
	return findings
}

func eventTypeMatches(ruleEvent string, t uint32) bool {
	switch strings.ToLower(ruleEvent) {
	case "", "*":
		return true
	case "exec":
		return t == events.EventExec
	case "connect":
		return t == events.EventConnect
	case "open":
		return t == events.EventOpen
	default:
		return false
	}
}

func (r *Rule) matches(ev events.Event) (bool, string) {
	m := r.Match
	matched := false
	reasons := []string{}

	filename := ev.FilenameString()
	comm := ev.CommString()
	args := ev.ArgsString()
	base := filepath.Base(filename)

	if len(m.FilenameAny) > 0 {
		hit := false
		for _, f := range m.FilenameAny {
			if filename == f || base == f {
				hit = true
				reasons = append(reasons, "filename="+filename)
				break
			}
		}
		if !hit {
			return false, ""
		}
		matched = true
	}

	if len(m.FilenamePrefix) > 0 {
		hit := false
		for _, p := range m.FilenamePrefix {
			if strings.HasPrefix(filename, p) {
				hit = true
				reasons = append(reasons, "filename_prefix="+p)
				break
			}
		}
		if !hit {
			return false, ""
		}
		matched = true
	}

	if len(m.CommAny) > 0 {
		hit := false
		for _, c := range m.CommAny {
			if comm == c {
				hit = true
				reasons = append(reasons, "comm="+comm)
				break
			}
		}
		if !hit {
			return false, ""
		}
		matched = true
	}

	if len(m.ArgsContains) > 0 {
		hit := false
		for _, s := range m.ArgsContains {
			if strings.Contains(args, s) || strings.Contains(filename, s) {
				hit = true
				reasons = append(reasons, "args_contains="+s)
				break
			}
		}
		if !hit {
			return false, ""
		}
		matched = true
	}

	if len(m.DstPorts) > 0 {
		hit := false
		for _, p := range m.DstPorts {
			if ev.DstPort == p {
				hit = true
				reasons = append(reasons, fmt.Sprintf("dst_port=%d", p))
				break
			}
		}
		if !hit {
			return false, ""
		}
		matched = true
	}

	if len(m.DstIPs) > 0 {
		hit := false
		for _, ip := range m.DstIPs {
			if ev.DstIPString() == ip {
				hit = true
				reasons = append(reasons, "dst_ip="+ip)
				break
			}
		}
		if !hit {
			return false, ""
		}
		matched = true
	}

	if m.MinUID != nil {
		if ev.Uid < *m.MinUID {
			return false, ""
		}
		matched = true
		reasons = append(reasons, fmt.Sprintf("uid=%d", ev.Uid))
	}
	if m.MaxUID != nil {
		if ev.Uid > *m.MaxUID {
			return false, ""
		}
		matched = true
		reasons = append(reasons, fmt.Sprintf("uid=%d", ev.Uid))
	}

	if !matched {
		return false, ""
	}
	return true, strings.Join(reasons, ", ")
}

package alert

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/subhajit/ebpf-runtime-guard/internal/enrich"
	"github.com/subhajit/ebpf-runtime-guard/internal/events"
	"github.com/subhajit/ebpf-runtime-guard/internal/rules"
)

type Alert struct {
	Timestamp   string          `json:"timestamp"`
	EventType   string          `json:"event_type"`
	PID         uint32          `json:"pid"`
	PPID        uint32          `json:"ppid,omitempty"`
	ParentComm  string          `json:"parent_comm,omitempty"`
	UID         uint32          `json:"uid"`
	Comm        string          `json:"comm"`
	ContainerID string          `json:"container_id,omitempty"`
	Filename    string          `json:"filename,omitempty"`
	Args        string          `json:"args,omitempty"`
	DstIP       string          `json:"dst_ip,omitempty"`
	DstPort     uint32          `json:"dst_port,omitempty"`
	OpenFlags   uint32          `json:"open_flags,omitempty"`
	Findings    []rules.Finding `json:"findings"`
	MITRE       []string        `json:"mitre,omitempty"`
}

type Printer struct {
	out      io.Writer
	jsonMode bool
}

func NewPrinter(out io.Writer, jsonMode bool) *Printer {
	return &Printer{out: out, jsonMode: jsonMode}
}

func Build(ev events.Event, e enrich.Result, findings []rules.Finding) Alert {
	mitre := []string{}
	seen := map[string]bool{}
	for _, f := range findings {
		for _, t := range f.MITRE {
			if !seen[t] {
				seen[t] = true
				mitre = append(mitre, t)
			}
		}
	}

	return Alert{
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		EventType:   ev.TypeString(),
		PID:         ev.Pid,
		PPID:        e.Ppid,
		ParentComm:  e.ParentComm,
		UID:         ev.Uid,
		Comm:        ev.CommString(),
		ContainerID: e.ContainerID,
		Filename:    ev.FilenameString(),
		Args:        ev.ArgsString(),
		DstIP:       ev.DstIPString(),
		DstPort:     ev.DstPort,
		OpenFlags:   ev.OpenFlags,
		Findings:    findings,
		MITRE:       mitre,
	}
}

func (p *Printer) Emit(a Alert) {
	if p.jsonMode {
		b, _ := json.Marshal(a)
		fmt.Fprintln(p.out, string(b))
		return
	}

	if len(a.Findings) == 0 {
		return
	}

	for _, f := range a.Findings {
		ctx := fmt.Sprintf("pid=%d ppid=%d uid=%d comm=%s", a.PID, a.PPID, a.UID, a.Comm)
		if a.ContainerID != "" {
			ctx += " container=" + a.ContainerID
		}
		switch a.EventType {
		case "exec":
			fmt.Fprintf(p.out, "[%s] %-8s rule=%s %s file=%s args=%q mitre=%v reason=%s\n",
				a.Timestamp, f.Severity, f.RuleID, ctx, a.Filename, a.Args, a.MITRE, f.Reason)
		case "connect":
			fmt.Fprintf(p.out, "[%s] %-8s rule=%s %s dst=%s:%d mitre=%v reason=%s\n",
				a.Timestamp, f.Severity, f.RuleID, ctx, a.DstIP, a.DstPort, a.MITRE, f.Reason)
		case "open":
			fmt.Fprintf(p.out, "[%s] %-8s rule=%s %s file=%s flags=%d mitre=%v reason=%s\n",
				a.Timestamp, f.Severity, f.RuleID, ctx, a.Filename, a.OpenFlags, a.MITRE, f.Reason)
		default:
			fmt.Fprintf(p.out, "[%s] %-8s rule=%s %s reason=%s\n",
				a.Timestamp, f.Severity, f.RuleID, ctx, f.Reason)
		}
	}
}

func (p *Printer) EmitRaw(a Alert) {
	if !p.jsonMode {
		return
	}
	b, _ := json.Marshal(a)
	fmt.Fprintln(p.out, string(b))
}

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/subhajit/ebpf-runtime-guard/bpf"
	"github.com/subhajit/ebpf-runtime-guard/internal/alert"
	"github.com/subhajit/ebpf-runtime-guard/internal/baseline"
	"github.com/subhajit/ebpf-runtime-guard/internal/dashboard"
	"github.com/subhajit/ebpf-runtime-guard/internal/enrich"
	"github.com/subhajit/ebpf-runtime-guard/internal/events"
	"github.com/subhajit/ebpf-runtime-guard/internal/export"
	"github.com/subhajit/ebpf-runtime-guard/internal/learn"
	"github.com/subhajit/ebpf-runtime-guard/internal/rules"
	"github.com/subhajit/ebpf-runtime-guard/internal/store"
)

func main() {
	rulesPath := flag.String("rules", "internal/rules/default_rules.yaml", "Path to YAML detection rules")
	baselinePath := flag.String("baseline", "internal/baseline/default_baseline.yaml", "Path to YAML baseline allowlist (empty string disables)")
	baselineMode := flag.String("baseline-mode", "observe", "Baseline mode: observe (suppress known-good) or enforce (also alert unexpected)")
	procRoot := flag.String("proc-root", "/proc", "Proc root used for PPID enrichment")
	cgroupRoot := flag.String("cgroup-root", "/sys/fs/cgroup", "Cgroup root used for container metadata enrichment")
	webhookURL := flag.String("webhook", "", "Optional HTTP endpoint to POST JSON alerts (SIEM/webhook)")
	webhookBuffer := flag.Int("webhook-buffer", 100, "Webhook queue size")
	dbPath := flag.String("db-path", "/app/data/alerts.db", "SQLite alert database path (empty string disables)")
	dbBuffer := flag.Int("db-buffer", 100, "SQLite write queue size")
	dashboardEnabled := flag.Bool("dashboard", false, "Enable read-only web dashboard")
	dashboardHost := flag.String("dashboard-host", "0.0.0.0", "Dashboard bind host (0.0.0.0 listens on all interfaces)")
	dashboardPort := flag.Int("dashboard-port", 8080, "Dashboard HTTP port")
	dashboardUser := flag.String("dashboard-user", "", "Dashboard basic-auth username (password from RG_DASHBOARD_PASSWORD)")
	learnSeconds := flag.Int("learn", 0, "Learning-mode duration in seconds; writes a starter baseline from observed events")
	learnOut := flag.String("learn-out", "learned_baseline.yaml", "Output path for learning mode")
	jsonMode := flag.Bool("json", false, "Emit JSON output (includes all events when --log-all is set)")
	logAll := flag.Bool("log-all", false, "Log all events, not just rule matches")
	debugLineage := flag.Bool("debug-lineage", false, "Log kernel pid->ppid map statistics every 5s")
	flag.Parse()

	engine, err := rules.Load(*rulesPath)
	if err != nil {
		log.Fatalf("load rules: %v", err)
	}

	checker, err := baseline.Load(*baselinePath)
	if err != nil {
		log.Fatalf("load baseline: %v", err)
	}

	enricher := enrich.New(*procRoot, *cgroupRoot)

	exporter, err := export.NewWebhookPOST(*webhookURL, *webhookBuffer)
	if err != nil {
		log.Fatalf("init webhook: %v", err)
	}
	defer exporter.Close()

	alertDB, err := store.NewSQLite(*dbPath, *dbBuffer)
	if err != nil {
		log.Fatalf("init sqlite store: %v", err)
	}
	defer func() {
		if err := alertDB.Close(); err != nil {
			log.Printf("close sqlite store: %v", err)
		}
	}()

	var dash *dashboard.Server
	if *dashboardEnabled {
		if *dbPath == "" {
			log.Fatalf("dashboard requires --db-path")
		}
		dashPass := os.Getenv("RG_DASHBOARD_PASSWORD")
		if (*dashboardUser == "") != (dashPass == "") {
			log.Fatalf("set both --dashboard-user and RG_DASHBOARD_PASSWORD, or neither")
		}
		dash, err = dashboard.New(*dbPath, *dashboardHost, *dashboardPort, *dashboardUser, dashPass)
		if err != nil {
			log.Fatalf("init dashboard: %v", err)
		}
		if err := dash.Start(); err != nil {
			log.Fatalf("start dashboard: %v", err)
		}
		defer dash.Close()
	}

	var learner *learn.Learner
	if *learnSeconds > 0 {
		learner = learn.New()
		writeOnce := sync.Once{}
		go func() {
			time.Sleep(time.Duration(*learnSeconds) * time.Second)
			writeOnce.Do(func() {
				if err := learner.Write(*learnOut); err != nil {
					log.Printf("write learned baseline: %v", err)
					return
				}
				log.Printf("learned baseline written to %s", *learnOut)
			})
		}()
	}

	// Required for loading eBPF resources on some kernels.
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("remove memlock rlimit: %v", err)
	}

	objs := bpf.MonitorObjects{}
	if err := bpf.LoadMonitorObjects(&objs, nil); err != nil {
		log.Fatalf("load bpf objects: %v", err)
	}
	defer objs.Close()

	tpFork, err := link.Tracepoint("sched", "sched_process_fork", objs.HandleFork, nil)
	if err != nil {
		log.Fatalf("attach fork tracepoint: %v", err)
	}
	defer tpFork.Close()

	tpExit, err := link.Tracepoint("sched", "sched_process_exit", objs.HandleExit, nil)
	if err != nil {
		log.Fatalf("attach exit tracepoint: %v", err)
	}
	defer tpExit.Close()

	tpExec, err := link.Tracepoint("syscalls", "sys_enter_execve", objs.HandleExecve, nil)
	if err != nil {
		log.Fatalf("attach execve tracepoint: %v", err)
	}
	defer tpExec.Close()

	tpConnect, err := link.Tracepoint("syscalls", "sys_enter_connect", objs.HandleConnect, nil)
	if err != nil {
		log.Fatalf("attach connect tracepoint: %v", err)
	}
	defer tpConnect.Close()

	tpOpen, err := link.Tracepoint("syscalls", "sys_enter_openat", objs.HandleOpenat, nil)
	if err != nil {
		log.Fatalf("attach openat tracepoint: %v", err)
	}
	defer tpOpen.Close()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("open ringbuf reader: %v", err)
	}
	defer rd.Close()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		log.Println("received signal, shutting down...")
		_ = rd.Close()
	}()

	selfPID := uint32(os.Getpid())

	if *debugLineage {
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				count := 0
				iter := objs.PpidMap.Iterate()
				var key, value uint32
				for iter.Next(&key, &value) {
					count++
				}
				if err := iter.Err(); err != nil {
					log.Printf("debug-lineage: iterate error: %v", err)
					continue
				}
				log.Printf("debug-lineage: ppid_map entries=%d", count)
			}
		}()
	}

	printer := alert.NewPrinter(os.Stdout, *jsonMode)
	log.Println("ebpf-runtime-guard started (fork/exit + execve + connect + openat tracepoints attached)")
	log.Printf("rules=%s baseline=%q mode=%s proc=%s cgroup=%s", *rulesPath, *baselinePath, *baselineMode, *procRoot, *cgroupRoot)
	if *webhookURL != "" {
		log.Printf("webhook export enabled -> %s", *webhookURL)
	}
	if *dbPath != "" {
		log.Printf("sqlite persistence enabled -> %s", *dbPath)
	}
	if *dashboardEnabled {
		log.Printf("dashboard enabled -> http://%s:%d (bind=%s)", dashboardDisplayHost(*dashboardHost), *dashboardPort, *dashboardHost)
		if *dashboardUser != "" {
			log.Printf("dashboard auth enabled for user=%s", *dashboardUser)
		} else {
			log.Printf("dashboard auth disabled (local/demo use only)")
		}
	}
	if *learnSeconds > 0 {
		log.Printf("learning mode enabled for %ds -> %s", *learnSeconds, *learnOut)
	}

	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			log.Printf("read ringbuf: %v", err)
			continue
		}

		ev, err := parseEvent(record.RawSample)
		if err != nil {
			log.Printf("parse event: %v", err)
			continue
		}

		// Avoid feedback: enrichment reads /proc and emits openat events.
		if ev.Pid == selfPID || ev.CommString() == "ebpf-runtime-gu" {
			continue
		}

		if *debugLineage {
			log.Printf("lineage: type=%s pid=%d ppid=%d comm=%s",
				ev.TypeString(), ev.Pid, ev.Ppid, ev.CommString())
		}

		if learner != nil {
			learner.Add(ev)
		}

		enriched := enricher.Apply(&ev)
		findings := engine.Evaluate(ev)
		findings = checker.Apply(ev, findings, *baselineMode)
		a := alert.Build(ev, enriched, findings)

		if len(findings) > 0 {
			printer.Emit(a)
			exporter.Send(a)
			alertDB.Send(a)
		} else if *logAll {
			// In JSON mode emit all events for observability.
			if *jsonMode {
				printer.EmitRaw(a)
			} else {
				printRaw(a)
			}
		}
	}
}

func parseEvent(raw []byte) (events.Event, error) {
	var ev events.Event
	if len(raw) < binary.Size(ev) {
		return ev, fmt.Errorf("short event: got %d bytes, want %d", len(raw), binary.Size(ev))
	}
	if err := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &ev); err != nil {
		return ev, err
	}
	return ev, nil
}

func dashboardDisplayHost(host string) string {
	if host == "" || host == "0.0.0.0" || host == "::" {
		return "localhost"
	}
	return host
}

func printRaw(a alert.Alert) {
	ctx := fmt.Sprintf("pid=%d ppid=%d uid=%d comm=%s", a.PID, a.PPID, a.UID, a.Comm)
	if a.ContainerID != "" {
		ctx += " container=" + a.ContainerID
	}
	switch a.EventType {
	case "exec":
		fmt.Printf("[event] exec %s file=%s args=%q\n", ctx, a.Filename, a.Args)
	case "connect":
		fmt.Printf("[event] connect %s dst=%s:%d\n", ctx, a.DstIP, a.DstPort)
	case "open":
		fmt.Printf("[event] open %s file=%s flags=%d\n", ctx, a.Filename, a.OpenFlags)
	}
}

package enrich

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/subhajit/ebpf-runtime-guard/internal/events"
)

// Enricher adds context not available directly in the BPF program.
type Enricher struct {
	procRoot   string
	cgroupRoot string
	cacheTTL   time.Duration

	mu          sync.Mutex
	procCache   map[uint32]procInfo
	procAt      map[uint32]time.Time
	cgroupCache map[uint64]containerInfo
	cgroupAt    map[uint64]time.Time
}

type procInfo struct {
	ppid uint32
	comm string
}

type containerInfo struct {
	id string
}

type Result struct {
	Ppid        uint32
	ParentComm  string
	ContainerID string
}

func New(procRoot, cgroupRoot string) *Enricher {
	if procRoot == "" {
		procRoot = "/proc"
	}
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	return &Enricher{
		procRoot:    procRoot,
		cgroupRoot:  cgroupRoot,
		cacheTTL:    10 * time.Second,
		procCache:   map[uint32]procInfo{},
		procAt:      map[uint32]time.Time{},
		cgroupCache: map[uint64]containerInfo{},
		cgroupAt:    map[uint64]time.Time{},
	}
}

func (en *Enricher) Apply(ev *events.Event) Result {
	// Start from the kernel-provided PPID (fork map / CO-RE). /proc is only a
	// refinement for parent command and a fallback for processes that predate
	// the agent; short-lived processes often have no /proc entry by the time
	// userspace reads the ring buffer.
	res := Result{Ppid: ev.Ppid}
	if en == nil {
		return res
	}

	if p, ok := en.readProc(ev.Pid); ok {
		if p.ppid != 0 {
			ev.Ppid = p.ppid
			res.Ppid = p.ppid
		}
		res.ParentComm = p.comm
	}

	if ev.CgroupID != 0 {
		if c, ok := en.readCgroup(ev.CgroupID); ok {
			res.ContainerID = c.id
		}
	}
	return res
}

func (en *Enricher) readProc(pid uint32) (procInfo, bool) {
	en.mu.Lock()
	defer en.mu.Unlock()

	if p, ok := en.procCache[pid]; ok && time.Since(en.procAt[pid]) < en.cacheTTL {
		return p, true
	}
	if pid == 0 {
		return procInfo{}, false
	}

	path := filepath.Join(en.procRoot, strconv.FormatUint(uint64(pid), 10), "stat")
	b, err := os.ReadFile(path)
	if err != nil {
		return procInfo{}, false
	}
	ppid, comm, err := parsePPIDFromProcStat(string(b))
	if err != nil {
		return procInfo{}, false
	}

	p := procInfo{ppid: ppid, comm: comm}
	en.procCache[pid] = p
	en.procAt[pid] = time.Now()
	return p, true
}

// readCgroup maps BPF cgroup id (inode) to a container id by scanning cgroup paths.
func (en *Enricher) readCgroup(id uint64) (containerInfo, bool) {
	en.mu.Lock()
	defer en.mu.Unlock()

	if c, ok := en.cgroupCache[id]; ok && time.Since(en.cgroupAt[id]) < en.cacheTTL {
		return c, true
	}

	match := containerInfo{}
	_ = filepath.Walk(en.cgroupRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || !info.IsDir() {
			return nil
		}
		fi, err := os.Stat(path)
		if err != nil {
			return nil
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || uint64(st.Ino) != id {
			return nil
		}
		match = containerInfo{id: extractContainerID(path)}
		return filepath.SkipDir
	})

	// Cache positives and negatives to avoid repeated full scans.
	en.cgroupCache[id] = match
	en.cgroupAt[id] = time.Now()
	return match, true
}

func extractContainerID(path string) string {
	parts := strings.Split(filepath.Clean(path), string(filepath.Separator))
	for i := len(parts) - 1; i >= 0; i-- {
		p := parts[i]
		if len(p) == 64 && isHex(p) {
			return p[:12]
		}
		for _, prefix := range []string{"cri-containerd-", "crio-", "docker-"} {
			if strings.HasPrefix(p, prefix) {
				v := strings.TrimPrefix(p, prefix)
				v = strings.TrimSuffix(v, ".scope")
				if len(v) >= 12 && isHex(v) {
					return v[:12]
				}
			}
		}
	}
	return ""
}

func isHex(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return len(s) > 0
}

func parsePPIDFromProcStat(line string) (uint32, string, error) {
	closeIdx := strings.LastIndex(line, ")")
	if closeIdx < 0 || closeIdx+2 >= len(line) {
		return 0, "", fmt.Errorf("invalid stat line")
	}
	rest := strings.Fields(line[closeIdx+2:])
	if len(rest) < 2 {
		return 0, "", fmt.Errorf("missing ppid")
	}
	ppid, err := strconv.ParseUint(rest[1], 10, 32)
	if err != nil {
		return 0, "", err
	}
	comm := ""
	if openIdx := strings.Index(line, "("); openIdx >= 0 {
		comm = strings.Trim(line[openIdx+1:closeIdx], " ")
	}
	return uint32(ppid), comm, nil
}

// ParseProcStat is exported for tests and for reading a supplied stat line.
func ParseProcStat(line string) (uint32, string, error) {
	return parsePPIDFromProcStat(line)
}

// ReadProcStat reads a fake/real /proc/<pid>/stat file.
func ReadProcStat(path string) (procInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return procInfo{}, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	if !s.Scan() {
		return procInfo{}, fmt.Errorf("empty stat")
	}
	ppid, comm, err := parsePPIDFromProcStat(s.Text())
	if err != nil {
		return procInfo{}, err
	}
	return procInfo{ppid: ppid, comm: comm}, nil
}

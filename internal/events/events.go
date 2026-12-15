package events

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
)

const (
	EventExec    uint32 = 1
	EventConnect uint32 = 2
	EventOpen    uint32 = 3

	DstFamilyNone uint32 = 0
	DstFamilyIPv4 uint32 = 2
	DstFamilyIPv6 uint32 = 10
)

// Event mirrors the BPF event struct in bpf/monitor.h.
// Keep field order and sizes in sync.
type Event struct {
	Pid       uint32
	Ppid      uint32
	Uid       uint32
	Gid       uint32
	EventType uint32
	Retval    uint32
	CgroupID  uint64
	Comm      [16]byte
	Filename  [256]byte
	Args      [128]byte
	DstPort   uint32
	DstAddr4  uint32
	DstFamily uint32
	DstAddr6  [16]byte
	OpenFlags uint32
	Reserved  uint32
}

func (e Event) CommString() string {
	return cString(e.Comm[:])
}

func (e Event) FilenameString() string {
	return cString(e.Filename[:])
}

func (e Event) ArgsString() string {
	return cString(e.Args[:])
}

func (e Event) TypeString() string {
	switch e.EventType {
	case EventExec:
		return "exec"
	case EventConnect:
		return "connect"
	case EventOpen:
		return "open"
	default:
		return fmt.Sprintf("unknown(%d)", e.EventType)
	}
}

// DstIPString decodes both IPv4 and IPv6 destinations.
func (e Event) DstIPString() string {
	if e.DstFamily == DstFamilyIPv6 {
		ip := net.IP(e.DstAddr6[:])
		if ip.IsUnspecified() {
			return "::"
		}
		return ip.String()
	}

	// Backward-compatible fallback for events with no family set.
	if e.DstFamily == DstFamilyNone && e.DstAddr4 == 0 && isAllZero(e.DstAddr6[:]) {
		return ""
	}

	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, e.DstAddr4)
	if e.DstFamily == DstFamilyNone && isAllZero(b) {
		return ""
	}
	return net.IP(b).String()
}

func isAllZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func cString(b []byte) string {
	n := bytes.IndexByte(b, 0)
	if n == -1 {
		n = len(b)
	}
	return string(b[:n])
}

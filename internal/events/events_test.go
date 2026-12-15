package events

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestCString(t *testing.T) {
	b := [256]byte{}
	copy(b[:], []byte("/bin/sh"))
	if got := cString(b[:]); got != "/bin/sh" {
		t.Fatalf("cString = %q, want /bin/sh", got)
	}
}

func TestDstIPStringIPv4(t *testing.T) {
	b := []byte{127, 0, 0, 1}
	ev := Event{DstFamily: DstFamilyIPv4, DstAddr4: binary.LittleEndian.Uint32(b)}
	if got := ev.DstIPString(); got != "127.0.0.1" {
		t.Fatalf("DstIPString = %q, want 127.0.0.1", got)
	}
}

func TestDstIPStringIPv6(t *testing.T) {
	ip := net.ParseIP("2001:db8::1")
	ev := Event{DstFamily: DstFamilyIPv6}
	copy(ev.DstAddr6[:], ip.To16())
	if got := ev.DstIPString(); got != "2001:db8::1" {
		t.Fatalf("DstIPString = %q, want 2001:db8::1", got)
	}
}

func TestTypeStringOpen(t *testing.T) {
	if got := (Event{EventType: EventOpen}).TypeString(); got != "open" {
		t.Fatalf("TypeString = %q, want open", got)
	}
}

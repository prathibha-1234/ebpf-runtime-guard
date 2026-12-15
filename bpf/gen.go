package bpf

// Generate Go bindings for the eBPF program.
// Run inside the Linux build container (see Dockerfile / Makefile):
//
//   go generate ./bpf
//
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.16.0 -cc clang -cflags "-O2 -g -Wall -I/app/bpf -I/usr/include -I/usr/include/bpf -I/usr/include/x86_64-linux-gnu" -target amd64 -go-package bpf Monitor monitor.c

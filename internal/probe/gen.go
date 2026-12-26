//go:build linux

package probe

// Compile bpf/probes.bpf.c with clang into an object embedded in the Go
// binary. Needs clang and the libbpf headers:
//
//	go generate ./internal/probe
//
//go:generate go tool bpf2go -tags linux -target amd64 -cc clang probes ../../bpf/probes.bpf.c -- -I../../bpf -O2 -g -Wall -Werror

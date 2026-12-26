module github.com/Esoteriikos/ebpf-process-network-probes

go 1.25.3

require (
	github.com/cilium/ebpf v0.22.0
	golang.org/x/sys v0.43.0
)

tool github.com/cilium/ebpf/cmd/bpf2go

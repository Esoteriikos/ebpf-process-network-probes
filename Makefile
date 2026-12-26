.PHONY: all generate build test integration image container-integration

all: generate build

# Compile bpf/ into an object the Go binary embeds. Needs clang and libbpf headers.
generate:
	go generate ./internal/probe

build:
	go build -o bin/ ./cmd/probes

test:
	go vet ./...
	go test ./...

# Loads the probes into the running kernel, so the test binaries run as root.
integration:
	go test -tags integration -exec sudo -p 1 -count=1 -timeout 3m -v ./...

# The same tests in a container, for machines without clang or Go.
image:
	docker build --target toolchain -t ebpf-probes-toolchain .
container-integration: image
	docker run --rm --privileged --pid=host \
	  -v /sys/kernel/debug:/sys/kernel/debug -v /sys/fs/bpf:/sys/fs/bpf \
	  -v "$(CURDIR)":/src -v ebpf-probes-cache:/root/.cache -w /src ebpf-probes-toolchain \
	  sh -c 'go generate ./internal/probe && go test -tags integration -p 1 -count=1 -timeout 3m -v ./...'

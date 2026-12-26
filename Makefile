.PHONY: all generate build test integration benchmark image container-integration

all: generate build

# Compile bpf/ into an object the Go binary embeds. Needs clang and libbpf headers.
generate:
	go generate ./internal/probe

build:
	go build -o bin/ ./cmd/probes ./benchmarks

test:
	go vet ./...
	go test ./...

# Loads the probes into the running kernel, so the test binaries run as root.
integration:
	go test -tags integration -exec sudo -p 1 -count=1 -timeout 3m -v ./...

# Level of load, runs per rate and seconds per run. The sources run one at a time.
RATES ?= 100,500,1000,2000
REPEAT ?= 3
RUN = sudo ./bin/benchmarks run --rates $(RATES) --repeat $(REPEAT) --duration 5s
# UDP only, fast enough to overflow a small ring buffer.
FLOOD = sudo ./bin/benchmarks run --source ebpf --classes udp --rates 20000,100000,400000 --repeat $(REPEAT) --duration 5s
benchmark: build
	$(RUN) --source ebpf --ringbuf-bytes 16MiB --out results/probes-16MiB.json
	$(RUN) --source ebpf --ringbuf-bytes 64KiB --out results/probes-64KiB.json
	$(RUN) --source poll --interval 100ms --out results/poller-100ms.json
	$(RUN) --source poll --interval 10ms --out results/poller-010ms.json
	$(FLOOD) --ringbuf-bytes 16MiB --out results/udp-probes-16MiB.json
	$(FLOOD) --ringbuf-bytes 64KiB --out results/udp-probes-64KiB.json
	./bin/benchmarks table results/*.json

# The same tests in a container, for machines without clang or Go.
image:
	docker build --target toolchain -t ebpf-probes-toolchain .
container-integration: image
	docker run --rm --privileged --pid=host \
	  -v /sys/kernel/debug:/sys/kernel/debug -v /sys/fs/bpf:/sys/fs/bpf \
	  -v "$(CURDIR)":/src -v ebpf-probes-cache:/root/.cache -w /src ebpf-probes-toolchain \
	  sh -c 'go generate ./internal/probe && go test -tags integration -p 1 -count=1 -timeout 3m -v ./...'

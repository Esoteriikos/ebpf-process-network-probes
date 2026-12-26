.PHONY: all generate build test integration kernel-test benchmark pressure soak image container-integration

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

# The same tests on another kernel, in a virtual machine. Needs vimto and QEMU.
KERNEL ?= stable
kernel-test:
	vimto -kernel ghcr.io/cilium/ci-kernels:$(KERNEL) -sudo -memory size=2G -smp cpus=2 -- \
	  go test -tags integration -p 1 -count=1 -timeout 5m -v ./...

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

# A UDP flood into a small ring buffer and a slow output, while programs run
# and connect at a steady rate. Each configuration changes one thing.
PRESSURE = sudo ./bin/benchmarks run --source ebpf --rates 400000 --hold exec=200,connect=200 --ringbuf-bytes 64KiB --output-rate 5MiB --repeat $(REPEAT) --duration 5s
pressure: build
	$(PRESSURE) --transport single --policy drop-oldest --fixed-records --name "1. one ring, fixed records, drop-oldest" --out results/pressure-1.json
	$(PRESSURE) --transport single --policy drop-oldest --name "2. and compact records" --out results/pressure-2.json
	$(PRESSURE) --transport watermark --policy drop-oldest --name "3. and watermarks" --out results/pressure-3.json
	$(PRESSURE) --transport watermark --policy shed-low --name "4. and shed-low queue" --out results/pressure-4.json
	$(PRESSURE) --transport split --policy shed-low --name "5. as 4, with a ring per class" --out results/pressure-5.json
	$(PRESSURE) --transport single --policy shed-low --name "6. as 4, without watermarks" --out results/pressure-6.json
	./bin/benchmarks table results/pressure-*.json

# One tracer for a long time, with quiet and flood in turn. Fails if an exec or
# connect is lost, the counts do not add up or memory passes its bound.
SOAK ?= 10m
soak: build
	sudo ./bin/benchmarks soak --total $(SOAK) --out results/soak.json

# The same tests in a container, for machines without clang or Go.
image:
	docker build --target toolchain -t ebpf-probes-toolchain .
container-integration: image
	docker run --rm --privileged --pid=host \
	  -v /sys/kernel/debug:/sys/kernel/debug -v /sys/fs/bpf:/sys/fs/bpf \
	  -v "$(CURDIR)":/src -v ebpf-probes-cache:/root/.cache -w /src ebpf-probes-toolchain \
	  sh -c 'go generate ./internal/probe && go test -tags integration -p 1 -count=1 -timeout 3m -v ./...'

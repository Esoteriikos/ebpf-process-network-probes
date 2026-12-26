# toolchain: Go, clang and the libbpf headers. Used for generate and tests.
FROM golang:1.25-bookworm AS toolchain
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang llvm libbpf-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

FROM toolchain AS build
COPY . .
RUN go generate ./internal/probe && CGO_ENABLED=0 go build -o /out/ ./cmd/probes ./benchmarks

FROM debian:bookworm-slim
COPY --from=build /out/ /usr/local/bin/
ENTRYPOINT ["probes"]
CMD ["trace"]

# Build stage (Linux)
FROM golang:1.22-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    llvm \
    libbpf-dev \
    linux-libc-dev \
    bpftool \
    pkg-config \
    make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY go.mod go.sum* ./
RUN go mod download || true

COPY . .

# Generate eBPF Go bindings, test, and build the agent
RUN go mod tidy
RUN bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
RUN go generate ./bpf
RUN go test ./...
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/ebpf-runtime-guard ./cmd/agent

# Runtime stage
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    netcat-openbsd \
    sqlite3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN mkdir -p /app/data
COPY --from=builder /out/ebpf-runtime-guard /usr/local/bin/ebpf-runtime-guard
COPY --from=builder /app/internal/rules/default_rules.yaml /app/internal/rules/default_rules.yaml
COPY --from=builder /app/internal/baseline/default_baseline.yaml /app/internal/baseline/default_baseline.yaml

EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ebpf-runtime-guard"]
CMD ["--rules", "/app/rules/default_rules.yaml"]

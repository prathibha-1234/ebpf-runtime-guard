.PHONY: generate build test docker-build docker-run dashboard demo clean

BINARY=ebpf-runtime-guard
VOL_FLAGS=-v /sys/kernel/debug:/sys/kernel/debug:ro -v /sys/fs/bpf:/sys/fs/bpf -v /proc:/host/proc:ro -v /sys/fs/cgroup:/host/sys/fs/cgroup:ro -v ebpf-alerts:/app/data
CFG_FLAGS=--rules /app/internal/rules/default_rules.yaml --baseline /app/internal/baseline/default_baseline.yaml --proc-root /host/proc --cgroup-root /host/sys/fs/cgroup --db-path /app/data/alerts.db

generate:
	go generate ./bpf

build: generate
	CGO_ENABLED=0 GOOS=linux go build -o bin/$(BINARY) ./cmd/agent

test:
	go test ./...

docker-build:
	docker build -t ebpf-runtime-guard:latest .

docker-run:
	docker run --rm -it \
		--name ebpf-runtime-guard \
		--privileged \
		--pid=host \
		--cgroupns=host \
		-p 8080:8080 \
		$(VOL_FLAGS) \
		ebpf-runtime-guard:latest $(CFG_FLAGS) --dashboard --log-all

dashboard: docker-build
	@echo "Dashboard: http://localhost:8080"
	@$(MAKE) docker-run

demo:
	@echo "Starting agent in background..."
	@echo "In another terminal, run: docker exec -it ebpf-runtime-guard sh -c 'curl http://example.com; nc -z 127.0.0.1 4444; /bin/sh -c \"echo hi\"'"
	@docker run --rm -it \
		--name ebpf-runtime-guard-demo \
		--privileged \
		--pid=host \
		--cgroupns=host \
		$(VOL_FLAGS) \
		ebpf-runtime-guard:latest $(CFG_FLAGS) --log-all

learn:
	docker run --rm -it \
		--name ebpf-runtime-guard-learn \
		--privileged \
		--pid=host \
		--cgroupns=host \
		$(VOL_FLAGS) \
		ebpf-runtime-guard:latest $(CFG_FLAGS) --learn 60 --learn-out /app/data/learned_baseline.yaml --log-all

clean:
	rm -rf bin/
	rm -f bpf/vmlinux.h bpf/monitor_bpfel.go bpf/monitor_bpfel.o bpf/monitor_bpfeb.go bpf/monitor_bpfeb.o

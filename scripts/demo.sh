#!/usr/bin/env bash
set -euo pipefail

IMAGE="ebpf-runtime-guard:latest"
NAME="ebpf-runtime-guard-demo"

echo "[+] Building image..."
docker build -t "$IMAGE" .

echo "[+] Starting agent (Ctrl+C to stop)..."
echo "[+] In another terminal, trigger suspicious activity:"
echo "    docker exec -it $NAME sh -c \"sh -c 'echo hello'; curl -I https://example.com; nc -z 127.0.0.1 4444 || true; ls /tmp\""

docker run --rm -it \
  --name "$NAME" \
  --privileged \
  --pid=host \
  --cgroupns=host \
  -v /sys/kernel/debug:/sys/kernel/debug:ro \
  -v /sys/fs/bpf:/sys/fs/bpf \
  "$IMAGE" --rules /app/rules/default_rules.yaml --log-all

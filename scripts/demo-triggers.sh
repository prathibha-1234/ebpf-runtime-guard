#!/bin/sh
# Safe demo triggers for eBPF Runtime Guard.
#
# These commands are harmless: they create tiny scripts whose names match
# suspicious-tool rules, make short connection attempts, and read sensitive
# files. They are meant only to generate deterministic rule matches.

echo "== shell-exec =="
sh -c 'echo shell-exec-demo'

echo "== reverse-shell-port (IPv4 + IPv6) =="
nc -z 127.0.0.1 4444 || true
nc -6 -z 2001:db8::1 4444 || true

echo "== cloud-metadata-access + ssh-outbound =="
# Port 80 is allowlisted by the default baseline, so use a non-standard port
# to make the metadata-IP rule visible in observe mode.
nc -z 169.254.169.254 12345 || true
nc -z 127.0.0.1 22 || true

echo "== sensitive-file-read-attempt + private-key-open =="
cat /etc/shadow >/dev/null 2>&1 || true
mkdir -p /root/.ssh
printf '%s\n' 'demo-private-key' > /root/.ssh/id_rsa
cat /root/.ssh/id_rsa >/dev/null

echo "== suspicious-tmp-exec + tool-name rules =="
for name in nsenter sudo apt-get curl; do
  printf '%s\n' '#!/bin/sh' "echo demo-$name" > "/tmp/$name"
  chmod +x "/tmp/$name"
  "/tmp/$name"
done

echo "== done =="

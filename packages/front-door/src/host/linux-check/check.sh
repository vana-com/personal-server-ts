#!/bin/bash
# Runs the launcher with real Linux networking and a fake Firecracker: first
# who can reach whom, then start/stop rounds that must leave nothing behind.
#
#   sudo check.sh DIR_WITH_BUNDLES [ROUNDS]     (bundles: ../bundle.sh)
#
# All of it is in network namespaces: "host" is the machine, "world" is
# everything outside it and answers on every address and port tried below, so
# a refusal can only come from the firewall.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

if [ "${INSIDE:-}" != 1 ]; then
  bundles=$(cd "$1" && pwd)
  # PID 1 exiting ends only this run's helpers, including orphaned guests.
  if [ "$$" != 1 ]; then
    exec unshare --mount --pid --fork --mount-proc --kill-child "$0" "$@"
  fi
  mount -t tmpfs tmpfs /run
  modprobe -a tun nf_conntrack 2>/dev/null || true
  ip netns add fd-host
  ip netns add fd-world
  ip link add up0 netns fd-host type veth peer name host0 netns fd-world
  ip -n fd-host address add 203.0.113.2/24 dev up0
  ip -n fd-world address add 203.0.113.1/24 dev host0
  for address in 198.51.100.7 10.1.2.3 169.254.169.253 169.254.169.254; do
    ip -n fd-world address add $address/32 dev lo
  done
  for ns in fd-host fd-world; do ip -n $ns link set lo up; done
  ip -n fd-host link set up0 up
  ip -n fd-world link set host0 up
  ip -n fd-host -6 address add 2001:db8::2/64 dev up0 nodad
  ip -n fd-world -6 address add 2001:db8::1/64 dev host0 nodad
  ip -n fd-world route add 10.9.1.1/32 via 203.0.113.2
  ip -n fd-host route add default via 203.0.113.1
  if [ "${2:-}" != guest ]; then
    ip netns exec fd-world python3 "$here/listen.py" 22 53 80 443 7000 &
  fi
  ip netns exec fd-host python3 "$here/listen.py" 22 &
  INSIDE=1 ip netns exec fd-host "$0" "$bundles" "${2:-50}"
  exit
fi

bundles=$1 rounds=$2
work=$(mktemp -d)
trap 'cat "$work/log"; rm -rf "$work"' EXIT
# Where the Nitro driver's files would be. This mount is ours alone.
mount -t tmpfs tmpfs /sys/class/misc
mkdir -p /sys/class/misc/nitro_enclaves/mem_pool
echo 0 >/sys/class/misc/nitro_enclaves/pcie_slots
echo $((4096 * 1024 * 1024)) >/sys/class/misc/nitro_enclaves/mem_pool/free
echo "not an image" >"$work/image"
cat >"$work/config.json" <<J
{ "image": "$work/image", "firecracker": "$here/fake_firecracker.py",
  "runDir": "/run/front-door", "capacity": 3,
  "front": { "memoryMib": 1024, "vcpus": 2 },
  "person": { "memoryMib": 512, "vcpus": 1 } }
J

if [ "$rounds" = guest ]; then
  source "$here/guest.sh"
  exit
fi

echo "== recovery after a hard stop"
ready() {
  for _ in $(seq 100); do
    if grep -q '"event":"ready","role":"front"' "$work/log"; then return; fi
    sleep 0.1
  done
  return 1
}
ip tuntap add dev tap99 mode tap
node "$bundles/launcher.mjs" "$work/config.json" >"$work/log" 2>&1 &
launcher=$!
ready
previous=$(pgrep -P "$launcher" -f "config-file /run/front-door/1/")
kill -KILL "$launcher"
wait "$launcher" || test "$?" = 137
nft list table inet front_door >/dev/null
echo "== who can reach whom"
node "$bundles/launcher.mjs" "$work/config.json" >"$work/log" 2>&1 &
launcher=$!
in_place() { # PLACE COMMAND...
  local pid
  pid=$(pgrep -P "$launcher" -f "config-file /run/front-door/$1/")
  shift
  nsenter --target "$pid" --net "$@"
}
ready
ip link show tap99 >/dev/null
if [ -e "/proc/$previous/cmdline" ] && grep -q -- --config-file "/proc/$previous/cmdline"; then exit 1; fi
for _ in 1 2; do
  in_place 1 curl -sSf -X POST http://10.9.1.1:8080/v1/sandboxes
  echo
done

failed=0
try() { # WANT PLACE ADDRESS PORT
  local got=refused
  in_place "$2" timeout 2 bash -c "exec 3<>/dev/tcp/$3/$4 && read -rt 1 -u 3 || [ \$? -gt 128 ]" \
    2>/dev/null && got=open
  echo "place $2 -> $3 port $4: $got"
  [ $got = "$1" ] || { echo "  WRONG, wanted $1"; failed=1; }
}
front=1 alice=2 bob=3
try open $front 10.9.2.2 7000
try open $front 10.9.1.1 8080
try open $front 198.51.100.7 443
try open $alice 198.51.100.7 443
try open $front 169.254.169.253 53
try open $alice 169.254.169.253 53
for place in $front $alice; do
  try refused $place 198.51.100.7 80
  try refused $place 169.254.169.254 80
  try refused $place 169.254.169.254 443
  try refused $place 10.1.2.3 443
  try refused $place 203.0.113.2 22
done
try refused $front 10.9.1.1 22
try refused $front 10.9.2.2 22
try refused $alice 10.9.3.2 7000
try refused $alice 10.9.1.2 443
try refused $alice 10.9.1.1 8080
try refused $alice 10.9.2.1 8080
try refused $alice 10.9.2.1 22
# With another sandbox's address, and over IPv6, which both ends have by themselves.
in_place $bob ip address add 10.9.1.2/32 dev eth0
in_place $bob ip route replace default via 10.9.3.1 src 10.9.1.2
try refused $bob 10.9.1.1 8080
try refused $bob 198.51.100.7 443
host6=$(ip -6 -oneline address show dev tap2 scope link | grep -o 'fe80[^/]*')
nc -6 -z -w 2 "$host6%tap2" 22 # the host does answer there
in_place $alice timeout 2 python3 -c "
import socket, sys
try: socket.create_connection(('$host6%eth0', 22), 1.5)
except OSError: sys.exit(0)
sys.exit(1)" && echo "place 2 -> host over IPv6: refused" || { echo "IPv6 is open"; failed=1; }
# From outside, port 443 of the machine is the front door and nothing else is open.
in_place $front python3 "$here/listen.py" 443 &
sleep 1
# Bind a real IPv6 listener for the test. Port 22 proves the route works.
python3 - <<'IPV6'
import socket, subprocess
address = "2001:db8::2"
probe = ["nsenter", "--net=/run/netns/fd-world", "nc", "-6", "-z", "-w", "2", address]
with socket.create_server((address, 8080), family=socket.AF_INET6):
    subprocess.run(probe + ["22"], check=True, timeout=4)
    if subprocess.run(probe + ["8080"], timeout=4).returncode != 1:
        raise SystemExit("expected IPv6 control refusal")
print("world -> IPv6 control port 8080: refused")
IPV6
# Route directly to the listener address from the uplink.
nsenter --net=/run/netns/fd-world python3 - <<'PYEND'
import socket
with socket.socket() as client:
    client.settimeout(2)
    if client.connect_ex(("10.9.1.1", 8080)) == 0:
        raise SystemExit("outside reached control")
PYEND
for port in 443 7000 8080; do
  hello=$(nsenter --net=/run/netns/fd-world timeout 2 bash -c "cat </dev/tcp/203.0.113.2/$port" 2>/dev/null || true)
  echo "world -> host port $port: ${hello:-refused}"
  [ "$port:$hello" = 443:hello ] || [ "$port:$hello" = "$port:" -a $port != 443 ] || { echo "  WRONG"; failed=1; }
done

kill -TERM $launcher
wait $launcher || { echo "the launcher failed"; failed=1; }
[ $failed = 0 ]

grep -q '"event":"drained"' "$work/log"
grep -q '"event":"closed"' "$work/log"
ip link delete tap99
echo "== $rounds rounds (network only, no Nitro proof)"
node "$bundles/rounds.mjs" "$work/config.json" "$rounds"

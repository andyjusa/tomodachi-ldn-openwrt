
#!/bin/sh

set -eu

duration="${1:-180}"
ssid_hex="${2:-33333333333333333333333333333333}"
host_binary="${3:-/tmp/tomodachi-ldn-host}"
prod_keys="${4:-/tmp/rust-prod.keys}"
capture="${5:-/tmp/rust-association.pcap}"
ap_log="${6:-/tmp/rust-ap.log}"
display_name="${8:-Rust-Native-6}"
source_mac="${7:-02:00:00:00:00:01}"

phy="phy0"
ap_interface="ldn"
monitor_interface="ldn-mon"
server_random="44444444444444444444444444444444"
challenge="0102030405060708"
participant_state="/tmp/rust-participant.state"
advertisement_pid=""
capture_pid=""
ap_pid=""

cleanup() {
    status=$?
    trap - EXIT INT TERM
    for process in "$advertisement_pid" "$capture_pid" "$ap_pid"; do
        if [ -n "$process" ]; then
            kill "$process" 2>/dev/null || true
            wait "$process" 2>/dev/null || true
        fi
    done
    iw dev "$monitor_interface" del 2>/dev/null || true
    iw dev "$ap_interface" del 2>/dev/null || true
    rm -f "$prod_keys"
    rm -f "$participant_state"
    wifi up >/dev/null 2>&1 || true
    if [ -x /etc/init.d/repeater ]; then
        /etc/init.d/repeater restart >/dev/null 2>&1 || true
    fi
    echo "Probe stopped; normal Wi-Fi restoration requested."
    exit "$status"
}
trap cleanup EXIT INT TERM
trap 'exit 129' HUP

case "$duration" in
    *[!0-9]*|'') echo "duration must be an integer" >&2; exit 2 ;;
esac
if [ "$duration" -lt 1 ] || [ "$duration" -gt 600 ]; then
    echo "duration must be between 1 and 600 seconds" >&2
    exit 2
fi
if [ "${#ssid_hex}" -ne 32 ]; then
    echo "SSID must be exactly 16 bytes encoded as 32 hex characters" >&2
    exit 2
fi
case "$ssid_hex" in
    *[!0-9A-Fa-f]*) echo "SSID contains a non-hex character" >&2; exit 2 ;;
esac
if [ ! -x "$host_binary" ]; then
    echo "Rust host binary is missing: $host_binary" >&2
    exit 2
fi
if [ ! -f "$prod_keys" ]; then
    echo "prod.keys is missing: $prod_keys" >&2
    exit 2
fi
chmod 0600 "$prod_keys"
rm -f "$participant_state"

if [ -x /etc/init.d/repeater ]; then
    /etc/init.d/repeater stop >/dev/null 2>&1 || true
    sleep 3
fi
wifi down >/dev/null 2>&1 || true
waited=0
while iw dev wlan0 info >/dev/null 2>&1; do
    waited=$((waited + 1))
    if [ "$waited" -ge 15 ]; then
        echo "wlan0 did not stop; refusing to start a competing AP" >&2
        exit 1
    fi
    sleep 1
done

iw phy "$phy" interface add "$ap_interface" type __ap
ip link set dev "$ap_interface" address "$source_mac"
ip link set "$ap_interface" up
iw phy "$phy" interface add "$monitor_interface" type monitor
ip link set "$monitor_interface" up

tcpdump -U -s 0 -i "$monitor_interface" -y IEEE802_11_RADIO -w "$capture" > /tmp/rust-tcpdump.log 2>&1 &
capture_pid=$!
"$host_binary" host-ap \
    --prod-keys "$prod_keys" \
    --interface "$ap_interface" \
    --monitor-interface "$monitor_interface" \
    --source-mac "$source_mac" \
    --ssid "$ssid_hex" \
    --server-random "$server_random" \
    --challenge "$challenge" \
    --participant-state "$participant_state" >"$ap_log" 2>&1 &
ap_pid=$!

ready=0
attempt=0
while [ "$attempt" -lt 30 ]; do
    if grep -q 'AP_READY' "$ap_log" 2>/dev/null; then
        ready=1
        break
    fi
    if ! kill -0 "$ap_pid" 2>/dev/null; then
        echo "Rust AP stopped before enabling the AP" >&2
        tail -80 "$ap_log" >&2 || true
        exit 1
    fi
    attempt=$((attempt + 1))
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    echo "Rust AP did not enable within 30 seconds" >&2
    tail -80 "$ap_log" >&2 || true
    exit 1
fi

"$host_binary" advertise \
    --prod-keys "$prod_keys" \
    --interface "$monitor_interface" \
    --source-mac "$source_mac" \
    --ssid "$ssid_hex" \
    --server-random "$server_random" \
    --challenge "$challenge" \
    --name "$display_name" \
    --participant-state "$participant_state" \
    --duration "$duration" &
advertisement_pid=$!

echo "READY: Rust LDN advertisement and matching AP are active for ${duration}s."
wait "$advertisement_pid"
advertisement_pid=""
sleep 2

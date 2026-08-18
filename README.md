# tomodachi-ldn-openwrt

Experimental OpenWrt tooling for observing and hosting the Nintendo Switch
local wireless mode used by *Tomodachi Life: Living the Dream*.

The repository contains an experimental native Rust implementation of the
Tomodachi LDN discovery and join path. It has been hardware-tested on an
unmodified retail Switch 2 through association, authentication, encrypted
ARP/UDP, and bidirectional TCP handshakes. It does not yet maintain the TCP
stream or complete the Tomodachi CLTP exchange.

The tested rollback implementation is the public GPL-3.0 project
[`sbjessee/LDN-TL-LTD`](https://github.com/sbjessee/LDN-TL-LTD), pinned at
revision `06c92bdae510b995f8256049388c2109c9dfb5a8`, with the small
compatibility patches under `patches/`.

## Scope

- prepare and inspect an OpenWrt/mac80211 radio endpoint;
- capture and identify Tomodachi LDN ActionFrames;
- run the native Rust AP/authentication/CCMP join path on OpenWrt;
- run the patched public host with cleanup-safe GL.iNet radio handling;
- encode and inspect local CLTP fixtures; and
- document the remaining retail-Switch and CLTP acceptance gates.

Pokémon LAN tooling, private protocol prototypes, firmware, keys, game dumps,
save data, packet captures, and user identities are intentionally excluded.

## Requirements

- Python 3.13+
- [uv](https://docs.astral.sh/uv/)
- Wireshark's `tshark` on `PATH` for PCAP inspection
- a user-owned OpenWrt/mac80211 router administered over Ethernet

The tested router is a GL.iNet GL-AR300M running OpenWrt 22.03.4 with its
QCA9533/ath9k radio. Read [OPENWRT.md](OPENWRT.md) before changing radio state.

## Setup

```sh
uv sync
uv run pytest
uv run nxldn-router doctor
uv run tomodachi-link profile
```

## Capture

```sh
uv run nxldn-router configure --channel 6
uv run tomodachi-link capture private/tomodachi.pcap --duration 120
uv run tomodachi-link inspect private/tomodachi.pcap
uv run nxldn-router restore
```

## Public host

Prepare the pinned public upstream and apply all five patches in `patches/`
before copying its `ldn`, patched `netlink`, and `examples/host.py` to
`/mnt/sda1/nxldn/LDN-TL-LTD` on the router. Then run:

```sh
uv run tomodachi-link prepare-runtime
uv run tomodachi-link host --prod-keys /absolute/path/to/prod.keys
```

The wrapper validates the user-supplied key file, uploads it to router RAM,
temporarily stops the conflicting GL.iNet AP/repeater, starts the public host,
and restores Wi-Fi while removing the key on handled exit. Run
`prepare-runtime` again after a router reboot because Python is installed in
RAM to avoid exhausting persistent flash.

The native Rust host has completed discovery, association, challenge
authentication, ARP, UDP, and both TCP handshake directions with a retail
Switch. A persistent TCP/CLTP transfer remains the next hardware acceptance
gate. The Python host remains the rollback path while that work is unfinished.

See [TOMODACHI.md](TOMODACHI.md) for the exact workflow and
[PORTING_CONTRACT.md](PORTING_CONTRACT.md) for the Python-to-Rust acceptance
contract. The native host is experimental until every hardware gate passes.

## License

GPL-3.0-only. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

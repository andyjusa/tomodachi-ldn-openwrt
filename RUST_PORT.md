# Rust host status

No public Rust implementation was found that creates the required Linux
`nl80211` AP/monitor/TAP path for an unmodified retail Switch. The public
Python implementation therefore remains the behavioral oracle while
`rust-host/` is ported in reviewable, differentially tested slices.

The current native milestone builds as an approximately 803 KiB statically
linked MIPS32r2 binary and runs on the GL-AR300M without Python. On 2026-08-18,
an unmodified retail Switch 2 completed the native join path through:

- encrypted Tomodachi LDN ActionFrame discovery;
- `nl80211` station authentication and association;
- Nintendo challenge authentication and participant allocation;
- CCMP-protected ARP and UDP exchange; and
- both outgoing and incoming TCP three-way handshakes.

The successful private hardware capture is intentionally excluded from Git.
Persistent TCP stream handling, retransmission, application framing, and the
Tomodachi CLTP transfer remain before this can perform an in-game exchange or
replace the Python rollback path.

## Public candidates checked

- `spacemeowx2/slp-server-rust` is a Rust LAN-play relay server. It transports
  LAN packets between clients but does not create an `nl80211` LDN AP for an
  unmodified retail Switch.
- `spacemeowx2/ldn_mitm_rs` is an unfinished Switch-side MITM prototype. Its
  public tree does not implement the Linux `nl80211`/TAP host used here, and no
  repository license was present when checked.

Neither candidate is substituted for the working public Python radio host. If
another public Rust repository is selected, record its URL, immutable revision,
license, supported target, and upstream modifications before adding any binary
or source.

## Acceptance gates

The Rust host must:

1. build for the GL-AR300M's MIPS/OpenWrt target;
2. create and clean up its AP, monitor, TAP, station, and key state;
3. emit ActionFrames accepted by `tomodachi-link inspect`;
4. associate with an unmodified retail Switch and complete UDP/TCP setup;
5. maintain the TCP stream and complete the Tomodachi CLTP transfer; and
6. restore the router's normal Wi-Fi after success, error, or interruption.

Gates 1-4 and cleanup after both normal exit and interruption have hardware
evidence. Gate 5 remains open. Until all gates pass, the tested implementation
and rollback path remains public
`sbjessee/LDN-TL-LTD` revision
`06c92bdae510b995f8256049388c2109c9dfb5a8` plus the compatibility-only patches
under `patches/`.

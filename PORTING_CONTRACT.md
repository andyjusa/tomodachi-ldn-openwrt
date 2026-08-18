# Python-to-Rust host equivalence contract (v1)

## Identity

- Source: `sbjessee/LDN-TL-LTD` revision
  `06c92bdae510b995f8256049388c2109c9dfb5a8` plus the five patches in this
  repository.
- Candidate: `rust-host`, built as the `tomodachi-ldn-host` executable.
- Shared boundary: encoded LDN frames, AP/participant event traces, IPv4 packet
  bytes, CLTP stream bytes, Linux interface side effects, and process exit.
- Environments: macOS unit/differential tests and GL-AR300M OpenWrt 22.03.4
  (`mips_24kc`, ath9k) hardware tests.
- Compatibility horizon: Tomodachi Life: Living the Dream, LDN protocol
  `0x0101`, local communication ID `010051f0207b2000`, scene 1, app version 2.

## Observable behavior

| Surface | Required observation | Comparison rule |
| --- | --- | --- |
| Configuration | channel 1-13, phy name, key path, optional CLTP file | same accepted/rejected classes |
| Advertisement | network ID, participant table, nonce, integrity and ciphertext | exact bytes with fixed randomness |
| Authentication | request validation, response status, challenge and participant allocation | exact response bytes and event trace |
| Reauthentication | repeated request from one MAC keeps one participant and IP | exact state snapshot |
| Data plane | CCMP, ARP, UDP and TCP packet construction/parsing | exact bytes |
| CLTP | null-terminated `SUPPLY`, `ACCEPT`, and `REJECT` messages | exact bytes and payload |
| Radio state | AP/monitor/TAP creation and cleanup; normal Wi-Fi restoration | ordered operation trace |
| Secrets | key exists only in RAM during a run and is removed on every handled exit | filesystem trace |
| Cancellation | SIGINT/SIGTERM stops tasks, removes LDN interfaces, restores Wi-Fi | bounded cleanup trace |
| Performance | advertisement cadence and handshake retransmission remain Switch-compatible | hardware observation |

Logs are diagnostic except for the stable lifecycle markers `Creating network`,
`Network running`, participant join/leave, CLTP result, and `Network stopped`.
Random SSID, server random, nonces, TCP sequence numbers, and ephemeral ports may
differ in live runs; differential tests freeze their input bytes.

## Semantic authority

1. Frames accepted by an unmodified retail Switch.
2. Captured successful/failed hardware traces and CLTP behavior.
3. Differential golden vectors from the pinned public Python source.
4. Public source behavior.
5. Implementation accidents.

The duplicate-participant behavior is explicitly a source defect and is not
preserved. Reauthentication by an already-connected MAC is idempotent.

## Language hazards and guards

- Integer fields use explicit widths, checked parsing, wrapping only for
  protocol counters, and declared endianness.
- Binary layouts are encoded field-by-field; Rust struct layout is never put on
  the wire.
- Invalid UTF-8 participant names remain bytes until display.
- Parsing rejects truncation before indexing.
- Randomness comes from the operating system; tests inject fixed bytes.
- Socket and interface ownership use RAII cleanup plus an outer process cleanup
  guard.
- Blocking radio and TAP descriptors are polled with bounded shutdown rather
  than relying on async cancellation semantics.

## Acceptance gate

1. Python and Rust golden/differential cases have zero unexplained mismatches.
2. Rust unit, malformed-input, and state-machine regression tests pass.
3. A reproducible MIPS/OpenWrt binary is produced without Python at runtime.
4. The binary creates advertisements recognized by `tomodachi-link inspect`.
5. A retail Switch associates once under retransmission and completes UDP/TCP.
6. A Tomodachi CLTP transfer completes.
7. Normal router Wi-Fi and key state are restored after success and interruption.

Until gates 1-7 pass, the Python implementation remains the rollback path and
the Rust executable is experimental.

## Current hardware evidence

On 2026-08-18, gates 1-5 and gate 7 passed on the GL-AR300M with an unmodified
retail Switch 2. The observed lifecycle was AP ready, station association,
challenge authentication, ARP reply, UDP handshake, outgoing TCP handshake,
and incoming TCP handshake. Router Wi-Fi and temporary key/state cleanup were
verified after the run. The private capture, device addresses, and key material
are not part of this repository.

Gate 6 remains open: the Rust host currently exits its data-plane worker after
the two TCP handshakes and does not yet maintain ACK/retransmission state or
carry the Tomodachi CLTP stream.

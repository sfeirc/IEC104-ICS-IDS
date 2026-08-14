# IEC104-ICS-IDS

A rule-based intrusion/anomaly detector for **IEC 60870-5-104** ("IEC 104") traffic — the telecontrol protocol running most of the world's electrical substations over TCP port 2404. Every alert is explainable: it names the exact rule that fired and why, tied to a documented real-world ICS attack pattern rather than an opaque ML score.

This is a sibling project to [ICS-Modbus-IDS](https://github.com/sfeirc/ICS-Modbus-IDS), whose own Roadmap explicitly listed IEC 60870-5-104 support as unimplemented future work. This repo closes that gap.

[![CI](https://github.com/sfeirc/IEC104-ICS-IDS/actions/workflows/ci.yml/badge.svg)](https://github.com/sfeirc/IEC104-ICS-IDS/actions/workflows/ci.yml)
![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Why this exists

IEC 60870-5-104 is the standard SCADA/telecontrol protocol used to operate substation breakers, switches and reclosers across most of Europe's transmission and distribution grid. Like Modbus, it was designed in an era (and for a threat model) that assumed a trusted, isolated network — it has **no authentication and no encryption**, so any command that reaches port 2404 with the right bytes is obeyed.

**Industroyer / CrashOverride (December 2016)** is the reason this matters: the malware that caused a blackout in Kyiv sent **legitimate-looking IEC-104 control commands** to substation circuit breakers, opening them and cutting power to part of the city. It didn't need a protocol exploit — the commands were perfectly valid IEC-104 traffic, just issued by an attacker instead of the real control center. That's exactly the class of attack this project targets: a *protocol-valid* command can still be malicious if it targets a breaker it has no business touching, or if the session carrying it doesn't behave the way a real, uninterrupted SCADA connection should.

Industroyer isn't an isolated case. **Stuxnet** (discovered 2010) physically damaged uranium-enrichment centrifuges by manipulating Siemens PLCs while masking the sensor readings operators relied on, and **TRITON/TRISIS** (discovered 2017) targeted the Triconex *safety-instrumented systems* at a Saudi petrochemical plant, attempting to disable the safeguards meant to prevent a physical catastrophe. All three are public, well-documented cases of attackers going after the control-system layer of physical infrastructure rather than a conventional IT network — and any organization that operates that kind of infrastructure (oil & gas, utilities, manufacturing) has to defend that same layer. The detection approach here is also deliberately not a black box: every alert names the specific rule and real-world attack pattern that fired it, which is the same explainability that compliance-minded security work — audits, control reviews, consulting engagements — needs from a detection control, as opposed to an opaque anomaly score nobody can justify after the fact.

## What it actually does

1. **Parses** the two-layer IEC-104 frame structure:
   - **APCI** (Application Protocol Control Information) — the 6-byte header (start byte `0x68` + length + 4-byte control field) that distinguishes I-format (information transfer, carries an ASDU), S-format (supervisory acknowledgment) and U-format (STARTDT/STOPDT/TESTFR connection control) frames, and decodes the 15-bit send/receive sequence numbers I- and S-frames carry.
   - **ASDU** (Application Service Data Unit), carried only inside I-frames — type ID, cause of transmission, common address of the station, and information objects, for the 3 type IDs described below.
2. **Inspects** every frame against 5 explainable rules (see below), each producing an `Alert{severity, rule, message}`.
3. Ships a **synthetic traffic generator** and a **replay tool** so you can see it catch real, labeled attacks end to end without needing a live substation network.

```mermaid
flowchart LR
    A[IEC-104 APDU bytes] --> B[apci::parse]
    B -->|Apdu, format I/S/U| C[asdu::parse -- I-frames only]
    C --> D[detector::Iec104Detector::inspect]
    D -->|Alert list| E[iec104-replay: print + score]
    F[generate_dataset] -->|synthetic trace + ground truth| A
```

## ASDU type IDs implemented

| Type ID | Name | Meaning |
|---|---|---|
| 1 | `M_SP_NA_1` | Single-point information — a breaker/switch status report |
| 45 | `C_SC_NA_1` | Single command — a breaker/switch **control** command (Industroyer's target) |
| 46 | `C_DC_NA_1` | Double command |

## Detection rules

| Rule | Severity | Fires when | Real-world pattern |
|---|---|---|---|
| `sequence-gap` | Critical | An I-frame's send-sequence-number isn't exactly `previous + 1` (mod 2^15) for that direction | Replay, a dropped/injected frame, or a desynced/spoofed session |
| `control-command-to-unexpected-object` | Critical | A `C_SC_NA_1`/`C_DC_NA_1` command targets an information-object-address outside a configured allow-list | The exact Industroyer pattern: a valid-looking command hitting a breaker it shouldn't |
| `unauthorized-common-address` | Critical | Traffic uses a common-address-of-ASDU outside a configured allow-list | Unprovisioned/rogue station, address spoofing |
| `u-format-flood` | Warning | Excessive STARTDT/STOPDT/TESTFR frames in a 1-second window | Connection-handshake abuse / reconnect storming |
| `command-flood` | Warning | More than N commands/second to the same (station, object) pair | Compromised master or fuzzing |

## Honest scope — what this is *not*

- **IEC 60870-5-104 only.** The serial variant, IEC 60870-5-101, uses different link-layer framing (with a CRC) and is **not implemented** — same discipline ICS-Modbus-IDS applied to DNP3: don't ship a variant whose framing details can't be verified here.
- **Only 3 ASDU type IDs are implemented** (`M_SP_NA_1`, `C_SC_NA_1`, `C_DC_NA_1`) — chosen because they're exactly the ones relevant to the Industroyer attack pattern. IEC-104 defines dozens more (measured values, counters, time-tagged events, file transfer, etc.); none of those are parsed here.
- **The information-object value is fixed at 1 byte** (correct for the SIQ/SCO/DCO fields these 3 types use). ASDU types whose value is wider (e.g. scaled measured values) are out of scope.
- **This trace format doesn't parse Ethernet/IP/TCP** — only the APCI/ASDU payload, same simplification ICS-Modbus-IDS made. Since IEC-104 sequence numbers are tracked independently per *direction* of a TCP connection, and there's no real IP/TCP framing here to derive direction from, the trace format tags each record with a logical direction (`ToOutstation` / `ToController`) as a stand-in for what a real deployment would get from the TCP 5-tuple.
- **The detection evaluation below uses synthetic, self-generated traffic** (`generate_dataset`), not a captured real-world attack dataset, not a PCAP from a real substation, and not an independent third-party benchmark. It proves the rules fire correctly on the exact patterns they were designed for — it is not a claim about real-world detection rates against unknown/adversarial traffic.
- **No conformance-suite validation.** The APCI bit-layout (sequence-number packing, U-format function encoding) follows the structure described in the standard and is verified here by hand-computed unit test vectors and round-trip (parse ∘ serialize = identity) checks, not against an official IEC-104 conformance test suite or a captured real device's traffic — I don't have access to either. If a real device's byte layout ever disagreed with this implementation, I'd rather that be visible as a documented limitation than glossed over.
- This is a **detection** engine, not a firewall/IPS — it observes and alerts, it does not block traffic.

## Try it

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build

# Generate a labeled synthetic trace (normal IEC-104 polling + 15 injected attacks)
./build/generate_dataset data/demo_trace.bin data/demo_ground_truth.csv

# Replay it through the detector, scored against the known ground truth
./build/iec104-replay data/demo_trace.bin data/demo_ground_truth.csv
```

Or with Docker (builds the two release binaries, no test/benchmark deps pulled in):

```bash
docker build -t iec104-ics-ids .
docker run --rm --entrypoint /bin/sh iec104-ics-ids \
  -c "./generate_dataset /tmp/t.bin /tmp/gt.csv && ./iec104-replay /tmp/t.bin /tmp/gt.csv"
```

### Verified detection result

Running the commands above (checked into CI, not hand-picked):

```
Records: 100 (parse errors: 0)
True positives:  15
False negatives: 0
False positives: 0
True negatives:  85
Recall: 100.0%
```

The 15 labeled attacks cover all 5 rules: 1 sequence-gap, 1 control-command-to-unexpected-object, 1 unauthorized-common-address, 5 u-format-flood, and 7 command-flood records (each individual record with an alert is scored, not just the overall attack).

## Testing

- **37 Catch2 test cases, 153 assertions** — APCI parsing (I/S/U formats individually, each control-field hand-computed and commented bit-by-bit), ASDU parsing (all 3 type IDs, both `SQ=0` and `SQ=1` structure qualifiers), malformed-frame error paths at both layers, every detector rule fired and *not* fired individually (including per-direction sequence tracking), and trace-file round-tripping.
- Same test suite additionally run under **AddressSanitizer + UndefinedBehaviorSanitizer** in CI (separate job) — 0 issues.
- CI also runs the end-to-end generate→replay flow above, so a regression in the detection logic (not just a crash) would fail the build.

## Benchmarks

Measured on this repo's own dev machine (4-core VM @ 2.5GHz — a modest, shared VM, not a tuned benchmark rig; same hardware-disclosure honesty policy as ICS-Modbus-IDS):

| Benchmark | Latency | Throughput |
|---|---|---|
| `apci::parse()` (I-frame header) | 50.3 ns | 19.9M msg/s |
| `asdu::parse()` (single information object) | 39.5 ns | 25.3M msg/s |
| `apci::serialize()` | 58.1 ns | 17.2M msg/s |
| `detector.inspect()` (benign I-frame) | 288 ns | 3.47M msg/s |
| `apci::parse()` + `detector.inspect()` end-to-end | 337 ns | 2.96M msg/s |

Reproduce with `cmake --build build --target iec104_bench && ./build/iec104_bench --benchmark_repetitions=3`.

## License

MIT — see [LICENSE](LICENSE).

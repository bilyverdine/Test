# CLAUDE.md

This file provides guidance for AI assistants working in this repository.

## Project Overview

This is a single-file Python CLI utility for analyzing network packet capture files (`.pcap` / `.pcapng`). It produces human-readable reports covering general statistics, TCP session reconstruction, and anomaly detection.

**Main file:** `analyze_tcp_dump.py` (332 lines)
**Language:** Python 3
**External dependency:** [`scapy`](https://scapy.net/)

---

## Setup

```bash
pip install scapy
```

No virtual environment, build step, or lock file is required. The script runs directly.

---

## Usage

```bash
# Basic analysis
python analyze_tcp_dump.py capture.pcap

# Show payload samples for each TCP session
python analyze_tcp_dump.py capture.pcap --payloads

# Export a JSON summary
python analyze_tcp_dump.py capture.pcap --json summary.json

# Filter traffic to/from a specific IP
python analyze_tcp_dump.py capture.pcap --filter-ip 192.168.1.1
```

---

## Code Structure

The file is organized into clearly delimited sections separated by `# ── Section Name ──` comments:

| Section | Function(s) | Purpose |
|---|---|---|
| Helpers | `flow_key()`, `flag_str()` | Canonical flow key and TCP flag string |
| 1. General Statistics | `general_stats()` | Packet/byte counts, protocol breakdown, top talkers |
| 2. Session Reconstruction | `TCPSession` class, `reconstruct_sessions()`, `dump_payloads()` | Rebuild TCP flows, classify state |
| 3. Anomaly Detection | `detect_anomalies()` | Retransmissions, RSTs, half-open, large flows, port scans |
| Main | `parse_args()`, `main()` | CLI entry point |

### `TCPSession` class

Tracks per-flow state:
- `syn`, `syn_ack`, `fin`, `rst` — boolean flags derived from observed packets
- `payload_a_to_b`, `payload_b_to_a` — raw payload bytes in each direction
- `.complete` — True if SYN + SYN-ACK + FIN all seen
- `.total_bytes` — sum of payload in both directions

### Flow key convention

`flow_key(pkt)` returns a canonical 2-tuple `((ip, port), (ip, port))` where the lexicographically smaller endpoint is always first. This ensures both directions of a TCP conversation share the same key in the `sessions` dict.

### Session state classification (in priority order)

1. `RST` — any RST flag seen
2. `COMPLETE` — SYN + SYN-ACK + FIN observed
3. `ESTABLISHED` — SYN + SYN-ACK seen (no FIN)
4. `SYN_ONLY` — SYN seen, no SYN-ACK
5. `PARTIAL` — none of the above

---

## Key Conventions

- **Python 3** only (shebang `#!/usr/bin/env python3`).
- **No third-party dependencies** beyond `scapy`. Keep it that way unless strictly necessary.
- **Import guard:** scapy import is wrapped in `try/except ImportError` with a clear error message and `sys.exit(1)`.
- **Output style:** Sections are framed with `═` borders and indented two spaces. Columns are aligned with f-string width specifiers. Do not change the output format without a good reason—downstream tooling may parse it.
- **No global mutable state.** All state lives in `sessions` (a `defaultdict(TCPSession)`) that is created inside `reconstruct_sessions()` and returned.
- **`argparse` with `RawTextHelpFormatter`** is used for the CLI. Keep help strings readable as plain text.
- **JSON export** schema:
  ```json
  {
    "file": "<path>",
    "total_packets": <int>,
    "total_sessions": <int>,
    "anomalies": {
      "retransmissions": <int>,
      "rst_sessions": <int>,
      "half_open": <int>,
      "large_flows": <int>,
      "port_scanners": ["<ip>", ...]
    }
  }
  ```

---

## Testing

There are currently no automated tests. When adding tests:

- Use `pytest` (install with `pip install pytest`).
- Place tests in a `tests/` directory with filenames matching `test_*.py`.
- Use small synthetic `.pcap` files or `scapy` packet crafting to create fixtures rather than committing real capture files.
- Run tests with:
  ```bash
  pytest
  ```

---

## Development Workflow

1. Work directly in `analyze_tcp_dump.py` — it is the only source file.
2. Test manually with a sample `.pcap` file.
3. Keep each logical change in a single focused commit.
4. Commit messages should follow the pattern:
   ```
   <verb> <short description>

   <optional body explaining why>
   ```
   Example: `Add DNS query counting to general_stats`

---

## What to Avoid

- Do not add a dependency that requires a non-pure-Python install (e.g., C extensions other than scapy) without documenting it clearly.
- Do not change the canonical `flow_key()` logic without verifying that session reconstruction still works correctly — many parts of the code rely on the same key for both directions of a flow.
- Do not print debug output to stdout; it will corrupt the formatted report. Use stderr if needed.
- Do not store large payloads in memory for long captures; the `max_bytes` parameter in `dump_payloads()` exists for this reason.

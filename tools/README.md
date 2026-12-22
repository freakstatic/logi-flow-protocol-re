# Capture & Decryption Tools

Utilities for capturing, key-trapping, and decrypting Logitech Flow traffic.

**Prerequisites:** Python 3.10+ with `pip install cryptography` (for `flow_crypto.py`). Windows capture/key-trap scripts also require Wireshark `dumpcap.exe` and (for `capture_flow_session.py`) `cdb.exe` from WinDbg / Windows SDK in an Administrator shell.

## Quick workflow

### 1. Capture packets + trap session key (Windows, Admin)

Verify `AGENT_SHA256` and CDB breakpoint offsets in `capture_flow_session.py` match your `logioptionsplus_agent.exe` build (currently set for **2.9.994631**).

```cmd
python tools\capture_flow_session.py --peer 192.168.1.20 --name win_a_to_win_b_pairing --timeout 420
```

Pass `--interface`, `--cdb`, `--dumpcap`, or `--post-key-wait <secs>` (default `15`) if needed.

Outputs under `captures/<name>/`:
- `<name>.pcapng` — Flow TCP `59869` + UDP `59870`/`59871` capture (including broadcast discovery)
- `flow_keys.log` — CDB session-key dump
- `capture_metadata.json` — capture metadata

### 2. Extract reusable keys & decrypt offline

```bash
python3 tools/flow_crypto.py extract-keys \
  captures/win_a_to_win_b_pairing/win_a_to_win_b_pairing.pcapng \
  --key-log captures/win_a_to_win_b_pairing/flow_keys.log \
  --out captures/win_a_to_win_b_pairing/session_keys.json

python3 tools/flow_crypto.py decrypt \
  captures/win_a_to_win_b_pairing/win_a_to_win_b_pairing.pcapng \
  --keys-file captures/win_a_to_win_b_pairing/session_keys.json \
  --outdir captures/win_a_to_win_b_pairing/decrypted
```

(Or pass `--key-log` directly to `decrypt` without creating `session_keys.json`.)

Outputs include per-frame `.bin` dumps, `.inner.bin` for `DeviceDataPacket`, decompressed `.payload.<ext>` for `FileDataPacket`, and `summary.txt` / `summary.json` / `summary.csv` (JSON/CSV include AES keys and plaintext snippets).

Compare two captures:

```bash
diff -u captures/good/decrypted/summary.txt captures/bad/decrypted/summary.txt
jq '.[] | {frame, proto, packetClass, nestedPacketClass, decrypted}' captures/bad/decrypted/summary.json
```

### 3. Packet-only follow-up capture (Windows)

While the same session key is still active (a reconnect rotates keys):

```cmd
python tools\capture_flow_packets.py --peer 192.168.1.20 --name follow_up --duration 90
```

```bash
python3 tools/flow_crypto.py decrypt captures/follow_up/follow_up.pcapng \
  --keys-file captures/win_a_to_win_b_pairing/session_keys.json \
  --outdir captures/follow_up/decrypted
```

### 4. Memory-dump key recovery fallback (Windows, Admin)

If the CDB key trap missed the handshake:

```cmd
python tools\dump_windows_logi_memory.py --dry-run
python tools\dump_windows_logi_memory.py --name after_pairing
```

```bash
python3 tools/flow_crypto.py extract-keys captures/<session>/<session>.pcapng \
  --dump dumps/after_pairing/after_pairing.<pid>.dmp \
  --out captures/<session>/session_keys.json
```

## Script reference

- **`capture_flow_session.py`** (Windows, Admin): runs `dumpcap` + attaches `cdb.exe` to `logioptionsplus_agent.exe` to trap the derived AES-256 session key and capture post-handshake traffic.
- **`capture_flow_packets.py`** (Windows): `dumpcap`-only capture for Flow ports.
- **`dump_windows_logi_memory.py`** (Windows, Admin): creates a full minidump of `logioptionsplus_agent` via `comsvcs.dll,MiniDump` for offline key scanning (use a space-free `--dumps-dir`).
- **`flow_crypto.py`** (cross-platform):
  - `keyids <pcap>` — list Marconi `keyId`s and frame counts
  - `extract-keys <pcap> [--key-log ... | --dump ... | --keys-file ...] [--out session_keys.json]` — verify candidate keys against capture frames
  - `decrypt <pcap> [--key ... | --key-log ... | --keys-file ... | --dump ... | --private-key ... | --manual-secret ... | --salt ...] [--outdir dir]` — reassemble TCP streams, decrypt outer/inner frames, extract `FileData` payloads, and write summaries
  - `derive --secret <hex> --salt <hex> [--hash SHA512 --count 1 --key-length 32]` — run thekogans `SymmetricKey::FromSecretAndSalt`

## Analysis limits

- **TCP vs. `GlobalData` reassembly:** `flow_crypto.py` reassembles TCP streams into Marconi frames; multi-fragment `GlobalDataPacket` payloads still need fragment concatenation across frames before decoding the inner clipboard packet.
- **TCP gaps & ordering:** Missing TCP bytes up to 4 MiB are zero-filled (larger gaps abort stream assembly to avoid OOM on wraparound or port reuse). A reassembled frame's number/timestamp reflects its first TCP segment; UDP frames are listed before directional TCP streams sorted by 4-tuple.
- **Capture scope:** IPv4-only Ethernet / Linux SLL / SLL2 linktypes; pcapng EPB blocks with `if_tsresol` and `if_tsoffset` support (defaulting to microseconds). For strict cross-stream chronology, cross-check with `tshark` `frame.time_epoch`.

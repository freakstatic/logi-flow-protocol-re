# Reverse Engineering the Logitech Flow Protocol — A Methodology Guide

This guide walks through the exact process we used to reverse engineer Logitech Flow's Marconi protocol.

---

## Phase 0: Define the Target

**What is Logitech Flow?** It's the feature in Logi Options+ that lets you move your mouse cursor between computers on the same LAN, as if they were one multi-monitor setup. Keyboard and clipboard follow the cursor.

**The problem:** Logitech ships this only for Windows and macOS. The protocol is undocumented, encrypted, and has no public specification.

**Our goal:** Document the Marconi protocol specification.

**Success criteria:**

1. Discover other Flow hosts on the network
2. Pair with them (encrypted handshake)
3. Maintain a stable tunnel
4. Switch mouse/keyboard/clipboard between hosts

---

## Phase 1: Network Reconnaissance

### 1.1 Find the ports

First question: what ports does Flow use?

```
Run Wireshark on Windows, trigger Flow pairing, capture everything.
```

Wireshark's `dumpcap.exe` was used with a display filter for the peer's IP. The capture immediately revealed:

| Port  | Proto | Purpose                  |
| ----- | ----- | ------------------------ |
| 59870 | UDP   | Broadcast discovery      |
| 59871 | UDP   | Directed discovery pings |
| 59869 | TCP   | Encrypted Flow tunnel    |

### 1.2 Characterize the traffic

UDP 59870 showed broadcast packets to `192.168.1.255` — typical LAN discovery. TCP 59869 showed the real action: TLS-length records but with a custom framing layer.

**Key observation:** The traffic was NOT standard TLS. The handshake looked custom, and Wireshark couldn't parse it. This confirmed we were dealing with a proprietary protocol.

### 1.3 Decode the discovery protocol

Discovery packets were not standard plaintext application messages. Repeated captures, decryption with the bootstrap key, and byte-diffing across sessions revealed the discovery packet set:

```
InitiateDiscoveryPacket  — "I'm searching for peers"
BeaconPacket             — "I'm here, these are my peers"
PingPacket               — "Are you there?"
```

In observed traffic, directed replies reuse `PingPacket` and `BeaconPacket`; no distinct `PingReplyPacket` class was required to explain the captures.

The payload structure uses thekogans' FARS serialization layer (Flow Application Remote Serialization), not protobuf on the wire.

---

## Phase 2: Identify the Crypto

### 2.1 Find the binary

The Flow logic lives in `logioptionsplus_agent.exe` (~180MB). We pulled it from `C:\Program Files\LogiOptionsPlus\` on a Windows test box.

### 2.2 Find the encryption

We searched the binary for crypto-related strings:

```bash
strings logioptionsplus_agent.exe | grep -i "aes\|gcm\|hkdf\|derive\|encrypt\|decrypt"
```

This returned hits for `AES-256-GCM`, `HKDF`, `EVP_PKEY_derive`, and notably:

```
thekogans::crypto::SymmetricKey::FromSecretAndSalt
```

This function name was the Rosetta Stone. "thekogans" is an internal Logitech library namespace. The function suggests:

- **FromSecretAndSalt**: a KDF (Key Derivation Function)
- Takes a "secret" (likely ECDH output) and a "salt"
- Produces a "SymmetricKey"

### 2.3 Locate the key derivation function

Using x64dbg and later CDB (Microsoft Console Debugger), we found `DeriveSharedSymmetricKey` at RVA `0x19b6ae0`. This is where the X25519 ECDH shared secret gets turned into an AES-256-GCM session key.

**The call chain:**

```
Handshake → DeriveSharedSymmetricKey → FromSecretAndSalt → SHA2-512 PBKDF → AES-256 key
```

---

## Phase 3: Extract the Bootstrap Key

### 3.1 The bootstrap key is hardcoded

Before any session key exists, the first few handshake frames are encrypted with a hardcoded bootstrap key. The key was found by:

1. Dumping all unique 32-byte hex strings from the binary
2. Testing each as an AES-256-GCM key against captured ClientHello frames
3. Finding the one that decrypts successfully

The bootstrap key:

```
1316ee2215da62321e1e7257104dc24fd6a865e90eca357aa663c66f93da7182
```

This key decrypts: `ClientHelloPacket`, `ServerHelloPacket`, `PromoteConnectionPacket`, and the inner frames of `DeviceDataPacket`.

### 3.2 Verify the decryption

A Python script was used to:

1. Read a pcap and extract TCP streams on port 59869
2. Strip the Marconi frame headers
3. Attempt AES-256-GCM decryption with the bootstrap key
4. Output decrypted payloads

It worked on the first real capture. We could now read the handshake messages.

---

## Phase 4: Derive Session Keys

### 4.1 The key exchange

Looking at decrypted handshake frames, the following were identified:

```
ClientHelloPacket:
  └─ DHEParams
      ├─ client_public_key (32 bytes)  ← X25519 ephemeral public key
      └─ keyId (32 bytes)              ← identifies this session

ServerHelloPacket:
  └─ DHEParams
      ├─ server_public_key (32 bytes)  ← X25519 ephemeral public key
      └─ keyId (32 bytes)              ← same session ID

PromoteConnectionPacket:
  └─ Confirms session key established
```

Both sides generate ephemeral X25519 keypairs, exchange public keys, and derive a shared secret via ECDH. The shared secret feeds into `FromSecretAndSalt` to produce the AES-256 session key. **See [docs/crypto.md](docs/crypto.md) for KDF details and [docs/appbroker-crypto-re.md](docs/appbroker-crypto-re.md) for the AppBroker-specific salt construction.**

### 4.2 Capture the shared secret with CDB

To get the session key, we needed the ECDH shared secret _before_ it feeds into the KDF. CDB was used (Microsoft Console Debugger) to trap the function call:

```python
# CDB breakpoint script (flow_trap_v31.txt)
bp logioptionsplus_agent+0x19b6ae0 "r rdx; r r8; r r9; dq @rsp+28 L8; g"
```

This captures:

- `RDX` → shared secret pointer (32 bytes)
- `R8` → secret length (0x20 = 32)
- `R9` → salt buffer pointer
- `RSP+0x28` → salt length (0xbd = 189 bytes)

### 4.3 Automate the parallel capture

The problem: the shared secret exists for milliseconds. We need to capture both the network traffic AND the debugger output simultaneously.

Our solution: `capture_flow_session.py` orchestrates:

1. Start `dumpcap.exe` capturing Flow traffic
2. Attach CDB to `logioptionsplus_agent.exe` with breakpoints
3. Wait while the user triggers pairing/reconnect
4. Read the breakpoint output from CDB logs
5. Stop the capture
6. Parse keys from CDB output into `flow_keys.log`

### 4.4 The first successful key recovery

After many failed attempts (wrong breakpoints, timing issues, process crashes), a clean capture was obtained on v31:

```
Shared secret: 90ffdde6de4301a5a2b6d07ef6db4bb13d183d1dd7a3eaa1527f028ef38db45c
Salt length: 189 bytes
Derived AES-256 key: ac7b51c63fdf5dcba9473eac7b91f1a6597186c1b49a0e61787ebc2e1c3dd894
Session keyId: 94d5de8fe511ffc6a3424993ac749d651eb1eaccc97f8b75e36286ce2ed4d403
```

Verification: decryption verified 93/93 session frames. This was the breakthrough.

### 4.5 Memory dump fallback

CDB breakpoints can crash the agent or miss the window entirely. As a fallback, memory dump extraction was developed extraction:

1. Take a full process dump of `logioptionsplus_agent.exe` immediately after pairing
2. Scan the dump for 32-byte strings that match keyIds seen in the pcap
3. Test candidate keys against the captured ciphertext

### 5.1 Marconi frame format

Every TCP frame on port 59869 follows a structured layout. **See [docs/packet-reference.md](docs/packet-reference.md) for the complete wire format specification.**

### 5.2 FARS packet types

Decrypted payloads are FARS-serialized binary messages. We identified these packet classes:

| Class                     | Direction            | Purpose                                   |
| ------------------------- | -------------------- | ----------------------------------------- |
| `ClientHelloPacket`       | TCP initiator→server | X25519 key exchange, cipher suite         |
| `ServerHelloPacket`       | TCP server→initiator | X25519 public key, session keyId          |
| `PromoteConnectionPacket` | initiator→server     | Confirms session key                      |
| `DeviceDataPacket`        | bidirectional        | Mouse movements, keyboard keys, clipboard |
| `GlobalDataPacket`        | bidirectional        | SetOwner, role negotiation                |
| `HeartbeatPacket`         | bidirectional        | Keepalive (~15s interval)                 |
| `SettingsPacket`          | bidirectional        | Flow preferences and peer list            |
| `SetCurrentHostPacket`    | bidirectional        | Mouse has moved to this host              |
| `SetOwnerPacket`          | bidirectional        | This host is the active owner             |
| `InitiateFlowPacket`      | bidirectional        | Request mouse/keyboard flow               |

### 5.3 The Settings packet

The `SettingsPacket` carries Flow configuration. After the FARS header, the payload contains: `identity(8) + channel(4) + counter(4) + layout string + state blob + rows`. The blob is variable-length (20–28 bytes, most commonly 22 bytes). Fixed-offset claims do not hold across versions because the layout string length varies.

After the blob, host rows follow:

```
hostname (1-byte length prefix + ASCII)
enabled (1 byte)
channel (4 bytes, u32be)
keyboardChannel (4 bytes, u32be)
```

This was mapped by:

1. Capturing Settings packets from two different hosts
2. Toggling individual Flow options in Logi Options+ UI
3. Diffing the captured Settings payloads byte-by-byte
4. Correlating changes with the XML config files on disk

### 5.4 Diff-driven reverse engineering

This byte-diffing approach became our primary methodology:

```
1. Capture: record a session in a known state
2. Change: toggle one setting or perform one action
3. Capture: record the new state
4. Diff: compare frames byte-by-byte
5. Hypothesis: which bytes changed and why
6. Verify: reproduce with a different change
```

This was applied to keyboard-link toggling, clipboard transfers, host switching, and heartbeat timing.

---

## Phase 6: Protocol Validation

With the protocol decoded and encryption keys recovered, the next step was validating our understanding against live Logi Options+ instances.

### 6.1 Testing against real peers

Protocol behavior was validated by interacting with live Windows Logi Options+ peers:

- Initiating discovery and observing peer responses
- Performing the handshake and verifying session key derivation
- Exchanging Settings packets and observing peer state changes
- Triggering Flow switches and capturing resulting traffic

### 6.2 Key protocol behaviors discovered

**Settings packet construction.** Settings packets must use correct host rows, channel assignments, and counter values. Getting this wrong causes the peer to reject the session.

**Keyboard-link 84-byte tail.** The outer `DeviceDataPacket` wrapping a Settings packet contains an 84-byte tail after the encrypted inner frame. This tail is normally zero-filled. When keyboard link is active, captures show a structured UTF-16-like field containing the keyboard UUID and device type.

**Heartbeat behavior.** Sessions initiated from a non-Windows host must stay _passive_ on heartbeats — only echo peer heartbeats, never send proactive ones. Proactive heartbeats cause Windows Logi Options+ to close the tunnel.

**UDP discovery choreography.** Discovery responses must follow a specific pattern: broadcast Beacon on 59870 and unicast Ping to the searching host. Self-origin loop avoidance is critical, and `InitiateDiscoveryPacket` must be sent to trigger Windows to open a TCP connection inbound.

**TCP initiation.** Logi Options+ on Windows sometimes requires an active `InitiateDiscoveryPacket` before opening TCP, but in established sessions can initiate proactively. This means a peer should be prepared for either direction.

### 6.3 Documented protocol constraints

Every behavioral quirk we discovered is documented in [docs/protocol.md](docs/protocol.md), [docs/packet-reference.md](docs/packet-reference.md), and [docs/protocol-behavior-notes.md](docs/protocol-behavior-notes.md). These aren't bugs — they're protocol constraints discovered through testing.

---

## Phase 7: What We Learned

### General RE principles

1. **Start with the network.** Ports and traffic patterns are the easiest thing to observe and hardest to hide.
2. **Strings are treasure.** Binary strings reveal function names, crypto suites, and internal namespaces.
3. **Diff everything.** Capture known states, change one variable, capture again, diff byte-by-byte.
4. **Breakpoints are fragile.** CDB crashes the target process ~50% of the time. Have a fallback (memory dumps).

### Protocol design observations

- Logitech put real engineering effort into Flow's security (X25519 ECDH, AES-256-GCM, per-session keys).
- The protocol is complex but not over-engineered — every packet type serves a clear purpose.
- The FARS serialization layer adds complexity without security benefit — it's likely an internal framework reused across products.
- Windows Logi Options+ has fragile TCP state handling. Many disconnects initially seemed like implementation errors but turned out to be reproducible Windows-side bugs.

---

## Tool Reference

See [tools/README.md](tools/README.md) for full usage documentation.

| Tool                          | Purpose                                                 |
| ----------------------------- | ------------------------------------------------------- |
| `capture_flow_session.py`     | One-shot: capture packets + trap keys via CDB           |
| `capture_flow_packets.py`     | Packet-only capture (reuse existing keys)               |
| `dump_windows_logi_memory.py` | Fallback: dump process memory for key scanning          |
| `flow_crypto.py`              | Swiss army knife: keyids, extract-keys, decrypt, derive |

---

## Further Reading

- [docs/protocol.md](docs/protocol.md) — Full protocol architecture reference
- [docs/crypto.md](docs/crypto.md) — Key hierarchy and crypto details
- [docs/packet-reference.md](docs/packet-reference.md) — Packet-level wire format
- [docs/protocol-behavior-notes.md](docs/protocol-behavior-notes.md) — Protocol behavioral quirks

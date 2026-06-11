# Marconi Protocol — Cryptography

This document describes the Logitech Flow host-to-host LAN cryptography used by the Marconi protocol. The separate peripheral/AppBroker protocol is documented in [appbroker-crypto-re.md](appbroker-crypto-re.md).

## Key Hierarchy

```
Bootstrap Key (hardcoded in logioptionsplus_agent.exe)
  │
  └─ encrypts handshake frames:
       ClientHelloPacket, ServerHelloPacket, PromoteConnectionPacket
       │
       └─ X25519 ECDH key exchange inside bootstrap channel
            │
            └─ Session Key (AES-256-GCM)
                 │
                 └─ encrypts all subsequent frames:
                      DeviceData, GlobalData, Heartbeat, Settings, etc.
```

## Cipher Suite

| Component          | Algorithm                                                                        |
| ------------------ | -------------------------------------------------------------------------------- |
| Encryption         | AES-256-GCM                                                                      |
| Key Exchange       | X25519 ECDH                                                                      |
| KDF                | PBKDF1-style SHA2-512 (count=1) via `thekogans::SymmetricKey::FromSecretAndSalt` |
| Key Identification | 32-byte key identifier carried in `DHEParams` and frame headers                  |
| Authentication     | GCM tag (16 bytes)                                                               |

## Bootstrap Key

The bootstrap key is hardcoded in `logioptionsplus_agent.exe`. It's a raw AES-256 key, not derived from any input.

```
Bootstrap key:  1316ee2215da62321e1e7257104dc24fd6a865e90eca357aa663c66f93da7182
Bootstrap keyId: 10512c128c6053cea372259d74b8438e60e88d25e5ab463fed92bacde551f394
```

This key decrypts:

- `ClientHelloPacket` — contains initiator X25519 public key, hostname, cipher suite
- `ServerHelloPacket` — contains server X25519 public key, session keyId
- `PromoteConnectionPacket` — confirmation of session key
- Inner frames of `DeviceDataPacket` (e.g., nested `SettingsPacket` during pairing before session key is established)

The bootstrap key was found by extracting all 32-byte strings from the binary and testing each as an AES-256-GCM key against captured ClientHello frames.

## Session Key Derivation

### ECDH Exchange

Both sides generate ephemeral X25519 keypairs:

```
Initiator:
  private_key_A → public_key_A (sent in ClientHelloPacket.DHEParams)

Server:
  private_key_B → public_key_B (sent in ServerHelloPacket.DHEParams)

Shared secret = X25519(private_key_A, public_key_B)
              = X25519(private_key_B, public_key_A)
```

### FromSecretAndSalt

The shared secret (32 bytes) and a serialized salt block feed into `thekogans::crypto::SymmetricKey::FromSecretAndSalt`:

```
Input:  shared_secret (32 bytes) + salt = 0x01 || clientSerializedObject || serverSerializedObject
KDF:    PBKDF1-style SHA2-512 loop, count=1
Output: AES-256 session key (32 bytes), associated on the wire with the negotiated session keyId
```

In current captures that serialized salt block is 189 bytes long.

Function signature (observed via CDB):

```
RCX = output buffer
RDX = shared secret (32 bytes)
R8  = secret length (0x20)
R9  = salt buffer pointer
[RSP+0x28] = salt length (0xBD / 189 bytes in captured v31 sessions)
[RSP+0x30] = output key length (0x20)
[RSP+0x40] = count (1)
[RSP+0x48] = DHEParams.keyId
```

## Binary Analysis Details

### Key Functions in logioptionsplus_agent.exe

| Function                    | RVA         | Purpose                                   |
| --------------------------- | ----------- | ----------------------------------------- |
| `DeriveSharedSymmetricKey`  | `0x19b6ae0` | Entry point for ECDH → AES key derivation |
| `FromSecretAndSalt`         | `0x1989760` | PBKDF1-SHA512 KDF (called internally)     |
| `EVP_aes_256_gcm` (OpenSSL) | runtime     | AES-256-GCM encrypt/decrypt               |

### Source File Strings

```
C:\builds\kiros\kiros\thekogans\crypto\src\SymmetricKey.cpp
Build date: Mar 20 2026 22:13:20
Class: thekogans::crypto::SymmetricKey::FromSecretAndSalt
Namespace: logitech::marconi
```

The thekogans libraries are open-source C++ projects by Boris Kogan (https://github.com/thekogans). Logitech statically links them in logioptionsplus_agent.exe.

## Key Extraction Methods

### Method 1: CDB Breakpoint Trap (preferred)

The cleanest path — trap `DeriveSharedSymmetricKey` before/during handshake:

1. Start `dumpcap` capturing Flow traffic
2. Attach CDB to `logioptionsplus_agent.exe` with breakpoints at `+0x19b6ae0`
3. Trigger pairing/reconnect in Logi Options+
4. CDB hits breakpoint → log RDX (shared secret), R9 (salt), stack params
5. Stop capture, parse `flow_keys.log`
6. Derive session key offline via `flow_crypto.py derive`

**Success rate:** ~50%. CDB can crash the agent or miss the window due to timing.

### Method 2: Post-Pairing Memory Dump (fallback)

When CDB fails or wasn't available during pairing:

1. Take a full process dump: `rundll32.exe comsvcs.dll, MiniDump <PID>`
2. Scan the dump for 32-byte strings matching keyIds seen in the pcap
3. Test each candidate as an AES key against captured ciphertext
4. Use `flow_crypto.py extract-keys` to automate scanning

**Success rate:** Dependent on keyId still being in memory. Works for settled Windows-to-Windows sessions if dumped immediately after the stable tunnel is established. Key rotation during reconnect can invalidate the dump.

### Method 3: Offline ECDH (theoretical)

If both private keys can be extracted from process memory, compute ECDH manually. More invasive than the other methods and requires two successful extractions.

## Key Rotation

- Keys rotate on each new pairing or reconnect
- `DHEParams.keyId` changes with each session
- Active sessions can rotate during reconnection (observed during memory dump windows)
- A pcap and a memory dump must be from the same session for `extract-keys` to work

---

_See [tools/README.md](tools/README.md) for usage of `flow_crypto.py` and related tools._

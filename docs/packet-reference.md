# Logitech Flow / Marconi — Wire Packet Reference

Field layouts, sizes, versions, and encoding for the Flow LAN protocol (`logioptionsplus_agent.exe` **2.9.994631**, SHA-256 `0d7149a8ded851cb492f75e3b78306cc68b60dc623b2341267db17bb15b1f03c`; additional routing/discovery behavior verified in **3.0.1033036**).

Related references: [protocol.md](protocol.md), [crypto.md](crypto.md), [settings-and-reconciliation.md](settings-and-reconciliation.md), [host-switching.md](host-switching.md), [clipboard.md](clipboard.md), [STATUS.md](../STATUS.md).

---

## 1. Layers & Keys

| Layer | Transport | Outer Key | Purpose |
| --- | --- | --- | --- |
| Discovery | UDP `59870` (broadcast), `59871` (directed) | Per-device master (bootstrap) | Peer discovery and presence |
| Handshake | TCP `59869` | Per-device master (bootstrap) | X25519 key exchange, session promotion |
| Session | TCP `59869` | Session | Settings, switching, heartbeats, clipboard |

| Key | Scope | KeyId | Key |
| --- | --- | --- | --- |
| **Per-device master (bootstrap)** | Discovery, handshake, inner `DeviceDataPacket` frames | `SHA-256("Master device key for: <deviceId>:<serialNumber>.")` | `SHA-256(u32be(id) \|\| u32be(serial) \|\| Buffer(random) \|\| Buffer(password))` ([crypto.md](crypto.md#per-device-master-key-bootstrap-key)) |
| **Session** | Post-`PromoteConnection` outer TCP frames | Negotiated in `DHEParams` | Derived via X25519 + SHA-512 KDF |

- `DeviceDataPacket` inner payload: **master-key encrypted** Marconi frame.
- `GlobalDataPacket` inner payload: **plaintext** FARS object (protected by outer session AES-GCM).

---

## 2. Framing & Serialization

### 2.1 Encrypted Frame Layout

| Offset | Size | Type | Field | Notes |
| --- | --- | --- | --- | --- |
| `0x00` | 32 | bytes | `keyId` | Key selector |
| `0x20` | 4 | `u32be` | `frameCiphertextLength` | `8 + ivLength + ciphertextLength + macLength` |
| `0x24` | 2 | `u16be` | `ivLength` | `12` |
| `0x26` | 4 | `u32be` | `ciphertextLength` | Ciphertext body length |
| `0x2A` | 2 | `u16be` | `macLength` | `16` (GCM tag) |
| `0x2C` | `ivLength` | bytes | `nonce` | AES-256-GCM IV |
| `0x2C+iv` | `ciphertextLength` | bytes | `ciphertext` | AES-256-GCM ciphertext (no AAD) |
| `0x2C+iv+ct` | `macLength` | bytes | `tag` | GCM authentication tag |

`totalFrameSize = 36 + frameCiphertextLength` (72 bytes overhead for 12B IV / 16B tag).

### 2.2 Plaintext Wrapper

| Offset | Size | Type | Field | Notes |
| --- | --- | --- | --- | --- |
| `0x00` | 1 | `u8` | `randomLength` | Random padding byte count (thekogans picks `1..100`) |
| `0x01` | 1 | `u8` | `flags` | Bit `0` (`FLAGS_SESSION_HEADER`): 24-byte session header present. Observed Flow traffic uses `flags = 0` across UDP, TCP, and inner `DeviceData` frames; receivers still skip 24 bytes if bit `0` is set. |
| `0x02` | `randomLength` | bytes | `randomBytes` | Random padding |
| — | 24 (if `flags & 1`) | — | `sessionHeader` | `GUID[16] + u64be sequence` |
| — | … | — | `farsBody` | FARS packet |

### 2.3 FARS Header & `SizeT`

| Field | Type | Notes |
| --- | --- | --- |
| `magic` | 4 ASCII | `"FARS"` (`46 41 52 53`) |
| `classNameLength` | `SizeT` | Byte length of `className` |
| `className` | ASCII | e.g. `"HeartbeatPacket"`, `"DeviceDataPacket"` |
| `version` | `u16be` | Usually `1`; `BeaconPacket` / `PingPacket` use `2` |
| `payloadLength` | `SizeT` | Payload byte length |
| `payload` | bytes | Packet-specific payload |

**`SizeT` encoding** (thekogans prefix-width varint, not LEB128):
- 1–8 bytes: `encoded = ((value << 1) | 1) << (bytes - 1)`, little-endian. Trailing zero bits in byte 0 plus 1 = byte width (1-byte values: `2*n + 1`).
- 9 bytes: `0x00` followed by `u64be` (serializer endianness).
- Shorthand used below: `V(n)` = `SizeT(n)`, `S(str)` = `SizeT(utf8Len) + bytes` (no NUL terminator), `F(class, payload)` = `"FARS" + S(class) + u16be(1) + V(len) + payload`. `bool` is 1 byte; integers/floats are big-endian (`u16be`, `u32be`, `u64be`, `i64be`, `f32be`).

Common 1-byte `classNameLength` prefixes:

| Prefix | Classes |
| --- | --- |
| `0x1d` (len 14) | `SettingsPacket`, `SetOwnerPacket` |
| `0x1f` (len 15) | `HeartbeatPacket` |
| `0x21` (len 16) | `DeviceDataPacket`, `GlobalDataPacket` |
| `0x23` (len 17) | `ClientHelloPacket`, `ServerHelloPacket` |
| `0x25` (len 18) | `InitiateFlowPacket` |
| `0x27` (len 19, ASCII `'`) | `X25519AsymmetricKey` |
| `0x29` (len 20) | `SetCurrentHostPacket` |
| `0x2f` (len 23) | `InitiateDiscoveryPacket`, `PromoteConnectionPacket` |

---

## 3. Discovery Packets (UDP, Master Key)

### 3.1 `InitiateDiscoveryPacket` (v1)

UDP broadcast `:59870` (also directed `:59871`). Total payload: **13 bytes**.

| Offset | Size | Type | Field | Notes |
| --- | --- | --- | --- | --- |
| `0x00` | 4 | `u32be` | `deviceId` | Options+ device/model ID |
| `0x04` | 4 | `u32be` | `serialNumber` | 4-byte hardware unit serial number |
| `0x08` | 4 | `u32be` | `channel` | Flow channel (`0, 1, 2`) |
| `0x0C` | 1 | `bool` | `force` | `1` = explicit user discovery (`on_discover`), `0` = background/watchdog reconnect |

### 3.2 `BeaconPacket` (v2)

UDP broadcast `:59870` / directed `:59871`.

| Offset | Size | Type | Field | Notes |
| --- | --- | --- | --- | --- |
| `0x00` | 4 | `u32be` | `deviceId` | Options+ device/model ID |
| `0x04` | 4 | `u32be` | `serialNumber` | 4-byte hardware unit serial number |
| `0x08` | 4 | `u32be` | `channel` | Flow channel |
| `0x0C` | var | `S(str)` | `hostName` | Sender hostname |
| — | 1 | `bool` | `force` | Force flag |
| — | 2 | `u16be` | `pingPort` | `0xe9de` (59870) on broadcast beacons, `0xe9df` (59871) on directed beacons |

### 3.3 `PingPacket` (v2)

UDP unicast `:59870` / `:59871`.

| Offset | Size | Type | Field | Notes |
| --- | --- | --- | --- | --- |
| `0x00` | 4 | `u32be` | `deviceId` | Options+ device/model ID |
| `0x04` | 4 | `u32be` | `serialNumber` | 4-byte hardware unit serial number |
| `0x08` | 4 | `u32be` | `channel` | Flow channel (`localChannel < ping.channel` initiates TCP; `localChannel >= ping.channel` waits as TCP server) |
| `0x0C` | var | `S(str)` | `hostName` | Sender hostname |
| — | 1 | `bool` | `force` | Force flag |
| — | 2 | `u16be` | `connectPort` | `0xe9dd` (TCP 59869) |

---

## 4. Handshake Packets (TCP, Master Key)

### 4.1 `ClientHelloPacket` (v1)

Payload prefix: `S(hostName) + S(cipherSuite) + F("DHEKeyExchange::DHEParams", ...)`:
- `cipherSuite`: `"ECDHE_ECDSA_AES-256-GCM_SHA2-512"` (32 bytes; `SizeT(32)` = `0x41`, ASCII `'A'`)
- `DHEKeyExchange::DHEParams` (see [crypto.md](crypto.md#dheparams-and-x25519asymmetrickey) for full field list):
  - Inherited `KeyExchange::Params`: `id[32]`, `signature` (`0x01` = empty), `signatureKeyId[32]` (all `0xff`), `S(signatureMessageDigestName)` (`0x01` = empty) — signatures are never populated or verified in Options+ Flow
  - `X25519Params` FARS object (v1)
  - `salt` vector (`0x01` = empty `SizeT(0)`)
  - `keyLength` (`SizeT(32)`), `messageDigestName` (`"SHA2-512"`), `count` (`SizeT(1)`)
  - `sessionKeyId[32]`, `S(keyName)`, `S(keyDescription)` (when both strings are empty, `sessionKeyId` precedes `"FARS" + 0x27 + "X25519AsymmetricKey"` by 34 bytes)
  - `X25519AsymmetricKey` v1 object: `"FARS" + SizeT(19) [0x27] + "X25519AsymmetricKey" + u16be(1) + SizeT(size) + objectId[32] + S(name) + S(desc) + bool isPrivate (0x00) + publicKey[32]`

### 4.2 `ServerHelloPacket` (v1)

Payload prefix: `S(hostName) + serverId[32] + S(cipherSuite) + F("DHEKeyExchange::DHEParams", ...)`, echoing the client's `sessionKeyId`, leaving `KeyExchange::Params` signature fields empty/unset, and carrying the server's ephemeral `X25519AsymmetricKey` object.

### 4.3 `PromoteConnectionPacket` (v1)

| Field | Type | Notes |
| --- | --- | --- |
| `hostName` | `S(str)` | Client hostname. No server ACK is sent; both endpoints switch subsequent outer TCP frames to the derived session key. |

**Key derivation:**

```text
sharedSecret = X25519(localPrivate, remotePublic)
salt         = serialize(DHEParams.salt) || clientX25519Object || serverX25519Object
sessionKey   = SHA512(sharedSecret || salt)[0:32]
```

See [crypto.md](crypto.md).

---

## 5. Session Packets (TCP, Session Key)

### 5.1 `HeartbeatPacket` (v1)

Total payload: **16 bytes**.

| Offset | Size | Type | Field | Notes |
| --- | --- | --- | --- | --- |
| `0x00` | 8 | `i64be` | `lastReceivedPacketTime` | Tunnel receive timestamp (Unix seconds) |
| `0x08` | 8 | `i64be` | `currentTime` | Sender `_time64` (Unix seconds) |

`ConnectionMgr` runs a periodic **5 s** alarm timer:
- **Pending (unpromoted) tunnels:** shut down after **25 s** without receiving a packet (`now > lastReceivedPacketTime + 25`).
- **Promoted tunnels (`state == 4`), send:** both TCP client and server send `HeartbeatPacket` when `now > lastSentPacketTime + 10` (sampled every 5 s → `~15 s` cadence when idle).
- **Promoted tunnels, receive timeout:** shut down when `now > lastReceivedPacketTime + 20` (`2 × 10 s`; sampled every 5 s → triggers at `21–25 s`).
- **Clock skew:** incoming `HeartbeatPacket` timestamp fields are logged only and never compared against the local clock.

### 5.2 `GlobalDataPacket` (v1)

Outer frame uses the **session key**; inner `Buffer` holds **plaintext** FARS (`SetOwnerPacket` or clipboard packets).

| Field | Type | Notes |
| --- | --- | --- |
| `hostName` | `S(str)` | Sender hostname |
| `fragmentNumber` | `SizeT` | 1-based (`03` = 1) |
| `fragmentCount` | `SizeT` | Total fragments (`03` = 1) |
| `bufferEndianness` | `u8` | `0`=unknown, `1`=little, `2`=big/network |
| `bufferLength` | `SizeT` | Full allocated `Buffer` capacity |
| `readOffset` | `SizeT` | Start of valid data (`01` = 0) |
| `writeOffset` | `SizeT` | End of valid data |
| `allocator` | `S(str)` | Ordinarily `"DefaultAllocator"` |
| `bufferData` | `bufferLength` bytes | Valid payload is `bufferData[readOffset:writeOffset]` |

Payloads exceeding the per-tunnel **`0x200000` (2 MiB)** packet budget minus header overhead are split into `1..fragmentCount` fragments. On receive, `fragmentNumber == 1` allocates a fresh reassembly buffer (`0x200000 * fragmentCount`, discarding any prior incomplete transfer), subsequent fragments append `[readOffset:writeOffset]` in TCP order, and the inner FARS object is decoded when `fragmentNumber == fragmentCount`. No per-fragment NACK or retransmission exists beyond TCP.

### 5.3 `DeviceDataPacket` (v1)

Outer frame uses the **session key**; inner `Buffer` holds a **master-key encrypted** Marconi frame.

| Offset | Size | Type | Field | Notes |
| --- | --- | --- | --- | --- |
| `0x00` | 8 | bytes | `deviceIdentity` | `u32be deviceId + u32be serialNumber` |
| `0x08` | 4 | `u32be` | `channel` | Sender Flow channel |
| — | `SizeT` | `SizeT` | `fragmentNumber` | 1-based (`03` = 1) |
| — | `SizeT` | `SizeT` | `fragmentCount` | Total fragments (`03` = 1) |
| — | 1 | `u8` | `bufferEndianness` | `02` (network) |
| — | `SizeT` | `SizeT` | `bufferLength` | Allocated length (`innerFrameLen + 84` in ordinary AES-GCM path) |
| — | `SizeT` | `SizeT` | `readOffset` | Normally `0` (`01`) |
| — | `SizeT` | `SizeT` | `writeOffset` | End of inner frame |
| — | `S(str)` | `S(str)` | `allocator` | `"DefaultAllocator"` |
| — | `bufferLength` | bytes | `bufferData` | Inner master-key Marconi frame in `[readOffset:writeOffset]`, followed by `bufferLength - writeOffset` unused `malloc` slack bytes |

`DeviceDataPacket` uses the same **`0x200000` (2 MiB)** per-tunnel fragmentation threshold and single-buffer reassembly logic as `GlobalDataPacket`.

**Why 84 slack bytes appear:** the cipher allocates `plaintext + 156` (`36+8+16+32+64`) via non-zeroing `malloc`, AES-GCM writes `plaintext + 72` (`36+8+12+16`), and the `Buffer` writer serializes full capacity, leaving `84` uninitialized bytes past `writeOffset`. They are **not** metadata.

---

## 6. Nested Session Packets

### 6.1 `SetOwnerPacket`

Version 1 — plaintext inside `GlobalDataPacket`.

| Field | Type | Notes |
| --- | --- | --- |
| `previousHost` | `S(str)` | Previous owner hostname (may be empty) |
| `previousOS` | `u8` | `0`=Unknown, `1`=Windows, `2`=Linux, `3`=macOS |
| `currentHost` | `S(str)` | Current owner hostname (may be empty) |
| `currentOS` | `u8` | `0`=Unknown, `1`=Windows, `2`=Linux, `3`=macOS |

### 6.2 `SettingsPacket`

Version 1 — master-key encrypted inside `DeviceDataPacket`.

| Offset | Size | Type | Field | Notes |
| --- | --- | --- | --- | --- |
| `0x00` | 8 | bytes | `deviceIdentity` | `u32be deviceId + u32be serialNumber` |
| `0x08` | 4 | `u32be` | `channel` | Sender Flow channel |
| `0x0C` | 4 | `u32be` | `counter` | Settings revision |
| — | var | `S(str)` | `layout` | `"horizontal"`, `"vertical"`, `"left-top"`, `"right-top"`, `"left-bottom"`, `"right-bottom"` |
| `+0x00` | 1 | `bool` | `on` | Flow enabled |
| `+0x01` | 1 | `bool` | `ctrlKey` | Require Ctrl held to switch |
| `+0x02` | 1 | `bool` | `copyPaste` | Clipboard sync enabled |
| `+0x03` | 1 | `bool` | `dragDrop` | Drag & drop enabled |
| `+0x04` | 1 | `bool` | `hotCorners` | Corner exclusion enabled (75-unit native inset) |
| `+0x05` | 1 | `bool` | `keyboardLink` | Linked keyboard switching enabled |
| `+0x06` | 4 | `u32be` | `keyboardId` | Unset when both `keyboardId` and `keyboardSerialNumber` are `0xffffffff` |
| `+0x0A` | 4 | `u32be` | `keyboardSerialNumber` | Unset when both are `0xffffffff` |
| `+0x0E` | var | `row[3]` | `peers` | Exactly 3 full rows (no row count) |

Each row:

| Field | Type | Notes |
| --- | --- | --- |
| `channel` | `u32be` | Flow slot (`0, 1, 2`) |
| `keyboardChannel` | `u32be` | Independent keyboard slot (`0` is valid, `0xffffffff` = unset) |
| `hostName` | `S(str)` | Hostname, `""` for vacant slot, or `"--remove-from-flow"` on removal |
| `enabled` | `u8` | `0x01` = enabled, `0x00` = disabled |

Row order encodes spatial screen topology for `layout`. Vacant slots are identified by empty `hostName` and may carry either `0xffffffff` or another valid `keyboardChannel`. See [settings-and-reconciliation.md](settings-and-reconciliation.md).

### 6.3 `InitiateFlowPacket`

Version 1 — master-key encrypted inside `DeviceDataPacket`. Total payload: **8 bytes**.

| Offset | Size | Type | Field | Notes |
| --- | --- | --- | --- | --- |
| `0x00` | 4 | `u32be` | `direction` | Source host exited edge across all 6 layouts: `0` = Left, `1` = Right, `2` = Top, `3` = Bottom |
| `0x04` | 4 | `f32be` | `normalizedPosition` | `[0.0, 1.0]` normalized cursor coordinate along the exited edge |

### 6.4 `SetCurrentHostPacket`

Version 1 — master-key encrypted inside `DeviceDataPacket`. Total payload: **4 bytes**.

| Offset | Size | Type | Field | Notes |
| --- | --- | --- | --- | --- |
| `0x00` | 4 | `u32be` | `destinationFlowChannel` | Destination Flow channel (`0, 1, 2`); switch ACK |

### 6.5 `ClientDeviceConnectPacket` & `ServerDeviceConnectPacket`

Version 1 — master-key encrypted inside `DeviceDataPacket`.

| Offset | Size | Type | Field | Notes |
| --- | --- | --- | --- | --- |
| `0x00` | 8 | bytes | `deviceIdentity` | `u32be deviceId + u32be serialNumber` |
| `0x08` | 4 | `u32be` | `channel` | Sender Flow channel |
| `0x0C` | var | `S(str)` | `hostName` | Sender hostname |

### 6.6 `KeyPacket` (unused legacy)

`logitech::flow::keyboard::KeyPacket` (class name `"KeyPacket"`, version 1) serializes **6 bytes**: `u32be` + `u8` + `u8`. Registered in the FARS factory via `StaticInit`, but never constructed, sent, or handled in `Device::OnDevicePacket` / `Keyboard::OnDevicePacket`.

---

## 7. Clipboard Packets (v1 — plaintext inside `GlobalDataPacket`)

`C = S(hostName) S(clipboardId) S(requestId)`. `V(...)` and `F(...)` are defined in §2.3. Full schemas (`Directory::Entry`, `Exception`, normalized RGBA `image`, ranges, and Windows OLE activation) are in [clipboard.md](clipboard.md).

| FARS class | Payload |
| --- | --- |
| `ClipboardUpdatePacket` | `S(hostName) S(clipboardId) V(count) S(format)[count]` |
| `GetFormatDataPacket` | `C S(format)` |
| `FormatDataPacket` | `C S(format) Buffer(zlib data)` |
| `GetFileDescriptorsPacket` | `C bool topLevelOnly` |
| `GetFolderFileDescriptorsPacket` | `C S(folderPath) bool topLevelOnly` |
| `FileDescriptorsPacket` | `C V(count) {S(path) F("Directory::Entry", entry)}[count] u8 senderOS` |
| `GetFileDataPacket` | `C S(path) F("Directory::Entry", entry) u64be offset u32be requestedCount` |
| `FileDataPacket` | Same metadata/range as `GetFileData`, then `Buffer(zlib data)` |
| `ErrorPacket` | `C Exception` |

---

## 8. Action-to-Packet Summary

| Action | Outer | Inner | Key detail |
| --- | --- | --- | --- |
| Enable / disable peer | `DeviceDataPacket` | `SettingsPacket` | Peer row `enabled` = `0x01` / `0x00` |
| Toggle Hold Ctrl | `DeviceDataPacket` | `SettingsPacket` | `ctrlKey` flag + incremented `counter` |
| Reorder peers | `DeviceDataPacket` | `SettingsPacket` | `layout` + 3-row order + incremented `counter` |
| Remove peer | `DeviceDataPacket` | `SettingsPacket` | `"--remove-from-flow"` row(s), 250 ms drain |
| Switch request | `DeviceDataPacket` | `InitiateFlowPacket` | `direction` (`0..3` source edge), `normalizedPosition` |
| Switch ACK | `DeviceDataPacket` | `SetCurrentHostPacket` | `destinationFlowChannel` |
| Keepalive | `HeartbeatPacket` | — | Symmetric (`> 10 s` send / `> 20 s` receive timeout) |
| Announce owner | `GlobalDataPacket` | `SetOwnerPacket` | Previous/current host + OS enum |
| Clipboard | `GlobalDataPacket` | `Clipboard*` / `*File*` / `ErrorPacket` | Plaintext FARS, zlib Buffers |

---

## Appendix A: Constants & Sentinels

| Value | Meaning |
| --- | --- |
| `1316ee2215da62321e1e7257104dc24fd6a865e90eca357aa663c66f93da7182` | Example per-device master AES-256 key (`438307:1279751315`) |
| `10512c128c6053cea372259d74b8438e60e88d25e5ab463fed92bacde551f394` | Example per-device master `keyId` (`SHA-256("Master device key for: 438307:1279751315.")`) |
| `0xe9dd` / `0xe9de` / `0xe9df` | Ports `59869` / `59870` / `59871` |
| `0x200000` | Per-tunnel `GlobalData` / `DeviceData` packet fragmentation budget (2 MiB) |
| `0xffffffff` | Unset `keyboardChannel` / unset `keyboardId`+`keyboardSerialNumber` |
| `"--remove-from-flow"` | Removal sentinel in `SettingsPacket` row `hostName` |

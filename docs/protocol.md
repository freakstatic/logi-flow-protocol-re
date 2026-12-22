# Marconi Protocol Walkthrough

End-to-end overview of how Logitech Flow (`logitech::marconi`) discovers peers, establishes encrypted tunnels, synchronizes device settings, switches hosts, and transfers clipboards. For exact byte layouts see [packet-reference.md](packet-reference.md).

## 1. Device identity and channel namespaces

Flow identifies a shared physical mouse (and optional linked keyboard) across computers with an **8-byte device identity**:

- **`deviceId` (`u32be`):** Logitech Options+ internal device/model identifier.
- **`serialNumber` (`u32be`):** The hardware's 4-byte unit serial number (from HID++ device info / Bolt or Unifying unique ID).

Both peers must advertise the **same** `(deviceId, serialNumber)` for a mouse to be recognized as the same Flow device. Because a single TCP tunnel between two computers can multiplex traffic for one or more Flow devices, every `DeviceDataPacket`, `ClientDeviceConnectPacket`, `ServerDeviceConnectPacket`, and `SettingsPacket` carries that 8-byte `deviceIdentity` (and `SettingsPacket` carries an analogous 8-byte `keyboardId` + `keyboardSerialNumber` for a linked keyboard).

Keep the three channel namespaces distinct:
- **UI Easy-Switch labels:** 1-based (`1, 2, 3`).
- **Wire Flow channels:** 0-based (`0, 1, 2`).
- **Linked keyboard channels (`keyboardChannel`):** 0-based (`0, 1, 2`), independent of the mouse's Flow channel, passed verbatim to HID++ `0x1814` without subtracting 1. `0` is valid; `0xffffffff` means unset.

## 2. Transports, UDP discovery, and TCP role election

| Port | Transport | Purpose |
| --- | --- | --- |
| `59870` | UDP | Broadcast discovery/search and unicast replies |
| `59871` | UDP | Directed discovery/ping |
| `59869` | TCP | Encrypted Flow tunnel |

Discovery packets are encrypted with the per-device master key derived from `(deviceId, serialNumber, HID++ 0x0021 random, password)` (see [crypto.md](crypto.md#per-device-master-key-bootstrap-key)):
- `InitiateDiscoveryPacket` (v1): `deviceId`, `serialNumber`, `channel`, `force`.
  - Explicit user discovery (`DeviceEndpoint::on_discover`) sets `force = 1`.
  - Background reconnect (`Watchdog`) sets `force = 0` with exponential backoff (15 s test / 20 s interval, doubling up to 3,600 s).
- `BeaconPacket` (v2): same fields plus `hostName`, `force`, and `pingPort` (`59870` on broadcast beacons, `59871` on directed beacons). Periodic presence beacons run roughly every 30 s.
- `PingPacket` (v2): same fields plus `hostName`, `force`, and `connectPort` (`59869`).

**Reply filtering and TCP role election** (`BroadcastDiscovery` / `NodeStoreDiscovery`):
1. A host answers a `BeaconPacket` with a unicast `PingPacket` only if `beacon.channel != localChannel` and (`beacon.force == 1` or `beacon.hostName == knownPeerHost(beacon.channel)`).
2. A host accepts a `PingPacket` only if `ping.hostName == knownPeerHost(ping.channel)` or `ping.force == 1` (updating its stored peer mapping on `force == 1`).
3. **TCP role election:** comparing the peer's channel against the local channel:
   - If **`localChannel < ping.channel`**, this host initiates the outbound TCP connection (`ConnectionMgr::InitiateConnection`) and becomes the TCP client (`ClientHello`).
   - If **`localChannel >= ping.channel`**, this host waits for the lower-channel peer to connect and acts as the TCP server (`ServerHello`).

Filter self-origin UDP packets, sanitize advertised hostnames, and support both TCP client and server roles.

## 3. Framing, encryption, and containers

Every UDP datagram and TCP frame uses the Marconi envelope (`totalFrameSize = 36 + frameCiphertextLength`, 72 bytes overhead for AES-256-GCM with 12B IV and 16B tag):

1. Read complete Marconi frames from the TCP byte stream.
2. Select the per-device master key or session key by `keyId` and authenticate AES-256-GCM (no AAD).
3. Strip the plaintext wrapper: `u8 randomLength`, `u8 flags`, `randomPad[randomLength]`, optional 24-byte session header (`GUID[16] + u64be seq` if `flags & 1`; observed Flow traffic uses `flags = 0`).
4. Parse the FARS header: `"FARS" + SizeT(classLen) + className + u16be(version) + SizeT(payloadLen) + payload`. `SizeT` is thekogans' prefix-width varint (not LEB128).
5. For `DeviceDataPacket` and `GlobalDataPacket`, slice the serialized `Buffer` to `backing[readOffset:writeOffset]` (ignoring unused capacity slack — ordinary `DeviceDataPacket` frames carry 84 uninitialized `malloc` slack bytes past `writeOffset`).
6. Both `GlobalDataPacket` and `DeviceDataPacket` split payloads exceeding **`0x200000` (2 MiB)** minus header overhead into `1..fragmentCount` fragments. On receive, each tunnel keeps a single reassembly buffer: `fragmentNumber == 1` allocates `0x200000 * fragmentCount` (discarding any incomplete prior transfer), subsequent fragments append in TCP order, and the inner payload dispatches when `fragmentNumber == fragmentCount`. There is no per-fragment NACK or retry beyond TCP.
7. Decrypt `DeviceDataPacket` inner frames with the **per-device master key** (even after session promotion); `GlobalDataPacket` inner payloads are plaintext FARS objects.

Keep TCP segments, Marconi frames, `GlobalData`/`DeviceData` fragments, and clipboard file ranges as separate layers.

## 4. Handshake, settings, and heartbeat timeouts

1. **Key exchange (per-device master key):** `ClientHelloPacket` → `ServerHelloPacket` → `PromoteConnectionPacket` (no server ACK; both sides immediately switch outer TCP frames to the derived X25519 + SHA-512 session key; `KeyExchange::Params` signatures are always empty; see [crypto.md](crypto.md)).
2. **Device attach (session outer / master-key inner):** `DeviceData(ClientDeviceConnectPacket)` → `DeviceData(ServerDeviceConnectPacket)` per Flow device, exchanging `deviceIdentity`, Flow `channel`, and `hostName`.
3. **Settings negotiation (session outer / master-key inner):** Immediately upon `OnDevicePeerHandshakeCompleted`, **both** peers transmit their current `DeviceData(SettingsPacket)` (3 peer rows, 6 layouts, 6 flags, keyboard identity, revision counter). Incoming packets with `revision < localRevision` are rejected; `revision >= localRevision` overwrites local state. See [settings-and-reconciliation.md](settings-and-reconciliation.md).
4. **Symmetric heartbeats and idle timeouts (`ConnectionMgr`):** A periodic **`5 s`** alarm checks every tunnel:
   - **Pending (unpromoted) TCP tunnels:** shut down if `now > lastReceivedPacketTime + 25` (`25 s` handshake timeout).
   - **Promoted tunnels (`state == 4`), send:** both TCP client and server send `HeartbeatPacket(lastReceivedPacketTime, _time64())` when `now > lastSentPacketTime + 10` (`> 10 s` since last outbound packet; sampled every `5 s`, yielding `~15 s` cadence when idle).
   - **Promoted tunnels, receive timeout:** shut down if `now > lastReceivedPacketTime + 20` (`2 × 10 s` since last inbound packet; sampled every `5 s`, triggering at `21–25 s`).
   - **Clock skew:** received `HeartbeatPacket` timestamp fields are logged only and never compared against the local clock.

## 5. Host switching and clipboard

- **Host switching:** Source sends `DeviceData(InitiateFlowPacket(edge, pos))` where `edge` is the source exited edge (`0=Left, 1=Right, 2=Top, 3=Bottom`) → destination replies `DeviceData(SetCurrentHostPacket)` → source switches mouse via HID++ `0x1814` first, then linked keyboard if `keyboardLink` is on and `keyboardChannel != 0xffffffff`. Ownership is announced separately via `GlobalData(SetOwnerPacket)`. See [host-switching.md](host-switching.md).
- **Clipboard:** Runs over `GlobalDataPacket` (plaintext inner FARS, zlib-deflated `Buffer`s for all formats, ranged `GetFileData` reads up to 8 MiB). See [clipboard.md](clipboard.md).

## 6. Peer implementation checklist

- Derive the per-device master key from `(deviceId, serialNumber, HID++ 0x0021 random, password)` and randomize `ClientHello` `sessionKeyId` per connection, verifying `ServerHello` echoes the same non-zero, non-master `sessionKeyId` before promoting.
- Track transport connectivity, pairing confirmation, Settings revision, and Flow ownership separately.
- Always serialize all 3 full Settings rows; treat empty `hostName` as a vacant slot regardless of `keyboardChannel`.
- Send symmetric periodic heartbeats from both TCP client and server roles (`> 10 s` send idle / `> 20 s` receive timeout); do not blindly echo `SetOwner` or emit unbounded `Settings` bursts.
- Serve repeated `GetFormatData` requests for the same `clipboardId` (Windows OLE installation commonly fetches formats multiple times before paste).
- Keep HID++ switching, file I/O, and desktop clipboard calls off the TCP read loop.

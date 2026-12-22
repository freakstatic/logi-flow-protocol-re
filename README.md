# Logitech Flow / Marconi Protocol Reference

Reverse-engineered LAN protocol specification for **Logi Options+** Flow (hardware host switching and clipboard sharing).

Reference builds: Windows `logioptionsplus_agent.exe` **2.9.994631** and **3.0.1033036**. See [STATUS.md](STATUS.md) for binary hashes and coverage.

## Protocol profile

| Component | Definition |
| --- | --- |
| Discovery | Master-key-encrypted UDP on ports **59870** (broadcast) and **59871** (directed). |
| Tunnel | Custom Marconi framing over TCP **59869** (not TLS); strictly lower Flow channel initiates TCP. |
| Serialization | FARS objects with thekogans `SizeT` lengths (big-endian integers); 2 MiB per-tunnel fragmentation cap. |
| Cryptography | AES-256-GCM; per-device SHA-256 master key (`deviceId`, `serialNumber`, HID++ `0x0021`); X25519 + SHA-512 KDF session key. |
| Device actions | Session-encrypted `DeviceDataPacket` wrapping a master-key-encrypted inner frame. |
| Ownership / clipboard | Session-encrypted `GlobalDataPacket` wrapping plaintext inner FARS objects. |
| Host selection | Independent Flow and keyboard indices; keyboard index **0** is valid (`0xffffffff` = unset). |

## UDP Discovery Overview

```text
Searching Host                                       Other Host
    |                                                    |
    |── InitiateDiscoveryPacket (force=1/0) ────────────>|  UDP broadcast :59870 [master key]
    |── BeaconPacket (pingPort=59870) ──────────────────>|  UDP broadcast :59870 [master key]
    |                                                    |
    |<─ PingPacket (connectPort=59869) ──────────────────|  UDP unicast   :59870 [master key]
    |<─ BeaconPacket (pingPort=59871, directed) ─────────|  UDP unicast   :59871 [master key]
    |                                                    |
    |── PingPacket (connectPort=59869) ─────────────────>|  UDP unicast   :59871 [master key]
    |══ TCP connect (lower Flow channel initiates) ═════>|  TCP           :59869
```

`force=1` is used for explicit user discovery (`on_discover`); `force=0` is used for background reconnect (`Watchdog`, exponential backoff up to 3,600 s). Broadcast beacons advertise `pingPort=59870`; directed beacons advertise `pingPort=59871`. On `PingPacket`, the host with `localChannel < ping.channel` initiates TCP; the higher-channel peer accepts.

## Protocol Handshake Overview

```text
TCP Client (lower channel)                         TCP Server (higher channel)
    |                                                  |
    |── ClientHelloPacket ────────────────────────────>|  [master key]
    |                                                  |  hostName, cipherSuite, DHEParams (X25519 + sessionKeyId)
    |                                                  |
    |<─ ServerHelloPacket ─────────────────────────────|  [master key]
    |                                                  |  hostName, serverId[32], cipherSuite, DHEParams (echoed sessionKeyId)
    |                                                  |
    |── PromoteConnectionPacket ──────────────────────>|  [master key] (no server ACK)
    |                                                  |  Both sides switch outer frames to derived session key
    |                                                  |
    |══ Outer frames now use derived session key ══════|
    |                                                  |
    |── DeviceData(ClientDeviceConnect) ──────────────>|  [session outer / master-key inner]
    |                                                  |  Device identity, Flow channel, hostName
    |<─ DeviceData(ServerDeviceConnect) ───────────────|  [session outer / master-key inner]
    |                                                  |  Device identity, Flow channel, hostName
    |                                                  |
    |<─ DeviceData(SettingsPacket) ───────────────────>|  [session outer / master-key inner]
    |                                                  |  Both peers send on handshake completion;
    |                                                  |  remote accepted iff revision >= local
    |                                                  |
    |<─ HeartbeatPacket ──────────────────────────────>|  [session] send idle >10s (~15s); recv timeout >20s
    |<─ GlobalData(SetOwner / Clipboard) ─────────────>|  [session outer / plaintext inner]
    |<─ DeviceData(InitiateFlow / SetCurrentHost) ────>|  [session outer / master-key inner]
```

## Frame & Encryption Layering

```text
Outer Marconi Frame (UDP 59870/59871 or TCP 59869)
+-----------------------------------------------------------------------------+
| keyId[32] | frameLen | ivLen | ctLen | macLen | IV[12] | AES-256-GCM | Tag  |
+-----------------------------------------------------------------------------+
                                                               |
                                                      decrypt (master or session key)
                                                               v
Plaintext Wrapper
+-----------------------------------------------------------------------------+
| padLen[1] | flags[1] | randomPad[padLen] | [sessionHdr 24B] | FARS Packet   |
+-----------------------------------------------------------------------------+
                                                               |
                   +-------------------------------------------+------------------------------------------+
                   v                                                                                      v
    DeviceDataPacket [session outer]                                       GlobalDataPacket [session outer]
    +---------------------------------------------------+                  +----------------------------------------------+
    | deviceId | channel | frag | Buffer[read:write]    |                  | senderHost | frag | Buffer[read:write]       |
    |   └─ (2 MiB reassembly)                           |                  |   └─ (2 MiB reassembly)                      |
    |        └─ nested Marconi Frame [master key!]      |                  |        └─ plaintext FARS:                    |
    |             └─ Settings / DeviceConnect /         |                  |             SetOwner or Clipboard*           |
    |                InitiateFlow / SetCurrentHost      |                  |             (FormatData/FileData = zlib)     |
    |   (+ ~84B unused Buffer capacity in ordinary path)|                  |                                              |
    +---------------------------------------------------+                  +----------------------------------------------+
```

## Host Switching & Clipboard Overview

```text
Source Host                                          Destination Host
    |                                                    |
    |  (edge hit passes in-flow, ctrlKey, hotCorners)    |
    |── DeviceData(InitiateFlow(edge 0..3, pos)) ───────>|  [session / master key]
    |<─ DeviceData(SetCurrentHost(destChannel)) ─────────|  [session / master key]
    |                                                    |
    |  1. HID++ 0x1814 mouse ChangeHost                  |
    |  2. If mouse ok & keyboardLink & kbdCh != 0xffffffff:
    |     HID++ 0x1814 keyboard ChangeHost               |
    |                                                    |
    |<─ GlobalData(SetOwner(prev, prevOS, cur, curOS)) ─>|  [session / plaintext] independent
    |                                                    |
    |── GlobalData(ClipboardUpdate(id, formats[])) ─────>|  advertise (no payload yet)
    |<─ GlobalData(GetFormatData / GetFileDescriptors) ──|  lazy / OLE-triggered requests
    |── GlobalData(FormatData / FileDescriptors) ───────>|  zlib-deflated / Directory::Entry[]
    |<─ GlobalData(GetFileData(path, offset, <=8MiB)) ───|  ranged file reads
    |── GlobalData(FileData(zlib chunk)) ───────────────>|  may span 2 MiB GlobalData & TCP fragments
```

## Documentation

| Document | Contents |
| --- | --- |
| [Protocol walkthrough](docs/protocol.md) | End-to-end protocol lifecycle, device identity, TCP role election, timeouts, and implementation checklist. |
| [Wire packet reference](docs/packet-reference.md) | Complete field layouts, FARS/`SizeT` encoding, and constants. |
| [Cryptography](docs/crypto.md) | Per-device master key derivation, `DHEParams`, X25519 salt serialization, and SHA-512 KDF. |
| [Settings & layouts](docs/settings-and-reconciliation.md) | 3-row schema, 6 layouts, spatial routing, revision reconciliation, and multi-host removal. |
| [Host switching](docs/host-switching.md) | `InitiateFlow`/`SetCurrentHost`/`SetOwner`, linked keyboards, and HID++ `0x1814`. |
| [Clipboard](docs/clipboard.md) | Nine clipboard packets, format dispatch, zlib Buffers, `Directory::Entry`, ranges, and Windows OLE activation. |
| [Status & coverage](STATUS.md) | Reference binary hashes, coverage summary, and remaining cross-OS test notes. |
| [Tools](tools/README.md) | Capture, key-trapping, memory-dump, and decryption scripts. |
| [Application architecture](docs/app-architecture.md) | Options+ Windows processes, local protobuf IPC context, and cloud endpoints. |

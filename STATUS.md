# Protocol Status & Coverage

## Reference binaries

| Attribute | Primary | Secondary |
| --- | --- | --- |
| Executable | Windows `logioptionsplus_agent.exe` | Windows `logioptionsplus_agent.exe` |
| Version | **2.9.994631** | **3.0.1033036** |
| Size | 68,391,064 bytes | 73,202,328 bytes |
| SHA-256 | `0d7149a8ded851cb492f75e3b78306cc68b60dc623b2341267db17bb15b1f03c` | `748e42f0eddcc033d87b2cad5e75d7b24f69cacb18d0385fb3eede4d0e3a9033` |

## Coverage summary

| Area | Verified behavior |
| --- | --- |
| Discovery & role election | UDP `59870`/`59871`, packet versions, identity/channel/port fields, `force` (`1`=user, `0`=watchdog), watchdog exponential backoff, `Beacon`/`Ping` peer filtering, and TCP role election (`localChannel < ping.channel` initiates TCP; higher channel accepts). |
| Marconi / FARS | Outer frame header, plaintext wrapper (`flags=0` observed), `SizeT`, FARS header, `ClientHello`/`ServerHello` DHE layout (`KeyExchange::Params` signatures are never populated or verified). |
| Cryptography | Per-device master key derived from `(deviceId, serialNumber, HID++ 0x0021 random, password)` via SHA-256 (`keyId = SHA-256("Master device key for: <id>:<serial>.")`); AES-256-GCM; X25519 + SHA-512 session KDF. |
| Settings & removal | All 6 flags (`ctrlKey`, `hotCorners`, etc.), keyboard identity, all 6 layouts, 3-row spatial routing, vacant slots, both peers send `SettingsPacket` on `OnDevicePeerHandshakeCompleted`, `Device::SetSettings` accepts `incoming >= local` / rejects `incoming < local`, 250 ms drain before disconnect, self-removal vs. selective 3-host peer removal. |
| Heartbeat & timeouts | `ConnectionMgr` 5 s alarm: 25 s pending handshake timeout, `> 10 s` send idle heartbeat (`~15 s` effective), `> 20 s` (`2 × 10 s`) receive idle disconnect (`21–25 s` effective); peer timestamps logged only (no clock-skew check). |
| Containers & fragmentation | `DeviceDataPacket` and `GlobalDataPacket` both fragment against a 2 MiB (`0x200000`) per-tunnel budget; single reassembly buffer per tunnel (`fragmentNumber == 1` resets; no NACK/retry beyond TCP); `Buffer` offsets and 84-byte malloc slack. |
| Host switching | `InitiateFlow` (`direction` = source exited edge `0=Left, 1=Right, 2=Top, 3=Bottom` across all 6 layouts) / `SetCurrentHost`, mouse-first + linked-keyboard lookup, 2 s suppression timer, connect-event retry, no-response HID++ `0x1814` semantics. |
| Ownership | `SetOwnerPacket` (`previousHost`, `previousOS`, `currentHost`, `currentOS`), sent on local ownership acquisition (not echoed). |
| Clipboard | All 9 packets, format dispatch, zlib Buffers, `Directory::Entry`, ranged `FileData` (up to 8 MiB), normalized RGBA `image`, Windows `CF_HTML`/`RTF`/`\r\n`/OLE virtual-file activation & repeated fetches. |
| Unused legacy packets | `keyboard::KeyPacket`: 6-byte payload (`u32be`, `u8`, `u8`), registered in FARS factory (`StaticInit`) with no sender or handler in Options+ Flow. |

## Remaining non-Windows / hardware test notes

All wire formats, state machines, timeouts, and cryptographic derivations in the Windows Options+ Flow binary are resolved. The only untested runtime areas sit outside the Windows binary itself:

1. **macOS peer runtime interop:** Rich-format clipboard conversions (`text/rtf`, `text/html`, `image`), recursive folder transfers, and `SetOwnerPacket` edge cases have been verified against Windows binaries and captures, not against a live macOS Options+ binary.
2. **Rapid keyboard return drops:** Software-side switching is fully characterized (no-response HID++ `0x1814` write without device verification); intermittent drops on fast back-to-back returns occur at the keyboard/RF firmware layer.

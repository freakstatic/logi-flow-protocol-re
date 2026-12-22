# Settings Negotiation, Layouts & Channels

Version-1 `SettingsPacket` schema, spatial routing, revision reconciliation, and multi-host removal (`logioptionsplus_agent.exe` 2.9.994631 & 3.0.1033036). See [packet-reference.md](packet-reference.md#62-settingspacket) for byte offsets.

## Wire schema

```text
u32be deviceId, serialNumber, senderChannel, counter
S(layout)
bool  on, ctrlKey, copyPaste, dragDrop, hotCorners, keyboardLink
u32be keyboardId, keyboardSerialNumber
row[3]:
  u32be channel, keyboardChannel
  S(hostName)
  bool  enabled
```

- `S(...)` uses thekogans `SizeT` byte length.
- Exactly **14 fixed bytes** follow `layout`, then **3 complete rows** with no serialized row count.
- `deviceId`/`serialNumber` (and `keyboardId`/`keyboardSerialNumber`) are the 8-byte `(Options+ device/model ID, 4-byte hardware serial)` identity. Keyboard identity is unset only when **both** `u32be` fields are `0xffffffff`.
- `ctrlKey` propagates the "hold Ctrl to switch" setting across paired peers.
- `hotCorners` enables corner exclusion along switching edges (default native inset: **75 coordinate units**, inclusive).

## Layouts and 3-row spatial routing

Rows always cover Flow channels **0, 1, 2** (not sender-first). Their array order (`row[0]`, `row[1]`, `row[2]`) encodes screen topology for the active `layout`:

| `layout` | Middle row (`row[1]`) → `row[0]` | Middle row (`row[1]`) → `row[2]` |
| --- | --- | --- |
| `"horizontal"` | Left | Right |
| `"vertical"` | Top | Bottom |
| `"left-top"` | Right | Bottom |
| `"right-top"` | Left | Bottom |
| `"left-bottom"` | Top | Right |
| `"right-bottom"` | Top | Left |

- When routing from an outer row, Options+ checks the adjacent middle row before falling back to the opposite outer row.
- **Connectivity is checked before enablement:** a connected-but-disabled middle row blocks fallback to the opposite outer row.
- **Vacant rows** are identified by an empty `hostName` (`""`) and may carry `0xffffffff` or another valid `keyboardChannel`.
- **`keyboardChannel`** is independent of Flow channel: `0` is valid (passed verbatim to HID++ `0x1814` without subtracting 1); `0xffffffff` means unset.

## Startup exchange and `Device::SetSettings` reconciliation

1. **Peer discovery (`OnDevicePeerDiscovered`):** inserts the newly discovered peer's `(channel, hostName)` into local settings and persists immediately.
2. **Handshake completion (`OnDevicePeerHandshakeCompleted`):** **both** endpoints immediately invoke `Device::SetSettings(localSettings, isLocal=true, sourceChannel=-1)`, so both peers transmit their current `SettingsPacket` (no TCP-role asymmetry).
3. **Revision conflict resolution (`Device::SetSettings`):**
   - **Local changes** (`sourceChannel == -1` or `sourceChannel == localChannel`): always accepted, persisted, and broadcast to peers.
   - **Remote `SettingsPacket`** (`sourceChannel != localChannel`):
     - If `incoming.counter < local.counter`: **rejected** (local settings are not overwritten).
     - If `incoming.counter >= local.counter`: **accepted** and overwrites local settings.
   - **Local slot / keyboard convergence:** after accepting a remote `SettingsPacket`, if the local host's own channel slot has an empty `hostName`, or the linked keyboard identity/channel is unset while a Flow keyboard is attached locally, the receiver fills in its own slot/keyboard, **increments `counter` (`+1`)**, and broadcasts the updated `SettingsPacket`. This accounts for observed sequences such as `r, r, r+1, r+1`.

## Multi-host removal (`"--remove-from-flow"`)

`Device::SetSettings` scans all 3 rows for `"--remove-from-flow"` or (on local edits) slots cleared from non-empty to empty:

1. **Wire broadcast:** on a local removal, any newly cleared slot is temporarily populated with `"--remove-from-flow"`, broadcast in `SettingsPacket` to all connected peers, and then cleared back to `""` locally.
2. **Drain delay:** before dropping Marconi links, `Device::SetSettings` sleeps **`250 ms`** so the outbound `SettingsPacket` flushes over TCP.
3. **Self-removal** (local host's own row is empty / `"--remove-from-flow"`, or `on == false`): disables Flow monitoring, disconnects **all** Marconi peers after the `250 ms` drain, and clears all 3 local `hostName` rows to `""`.
4. **Selective peer removal** (3-host group where a remote peer's row carries `"--remove-from-flow"` while the local row remains populated): iterates over all 3 slots, sleeps `250 ms` once if any peer changed, and updates Marconi's per-channel peer mapping (`SetPeerHostId`). Only the removed peer's channel is disconnected; the remaining third peer stays connected with the updated topology.

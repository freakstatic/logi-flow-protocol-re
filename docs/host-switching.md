# Host Switching, Ownership & Linked Keyboards

Flow handoff pairs a wire request/ACK with local HID++ `0x1814` host switching (`logioptionsplus_agent.exe` 2.9.994631 & 3.0.1033036).

## Wire exchange

```text
Source -> Destination: DeviceData(InitiateFlow(direction, normalizedPosition))
Destination -> Source: DeviceData(SetCurrentHost(destinationFlowChannel))
Destination -> Source: GlobalData(SetOwner(previousHost, previousOS, currentHost, currentOS))
```

| Packet | Payload | Meaning |
| --- | --- | --- |
| `InitiateFlowPacket` | `u32be direction; f32be normalizedPosition` | Edge-crossing request. `direction` is always the **source host's exited edge** across all 6 layouts: `0` = Left, `1` = Right, `2` = Top, `3` = Bottom (`normalizedPosition` in `[0.0, 1.0]`). |
| `SetCurrentHostPacket` | `u32be destinationFlowChannel` | Destination Flow channel (`0, 1, 2`); switch ACK. |
| `SetOwnerPacket` | `S(previousHost) u8 previousOS S(currentHost) u8 currentOS` | Independent Flow ownership announcement (`0`=Unknown, `1`=Windows, `2`=Linux, `3`=macOS). |

- UI Easy-Switch labels are 1-based; wire Flow/Settings indices are **0, 1, 2**.
- `Device::OnEdgesEdgeHit` copies `(edge, normalizedPosition)` from `Edges::HitEdge` verbatim into `InitiateFlowPacket` without flipping. The receiver maps each received source edge to its opposite entry edge (`0→Right`, `1→Left`, `2→Bottom`, `3→Top`) and places the cursor along that edge using `normalizedPosition`.
- Each destination Settings row carries an independent `keyboardChannel` passed verbatim to HID++ `0x1814` (`0` is valid, `0xffffffff` = unset). Do not substitute the mouse's channel.
- **When `SetOwnerPacket` is sent:** a host sends `SetOwnerPacket` when it establishes or acquires local mouse/Flow ownership (after `Device::OnConnected` when no owner is set, or when the physical mouse arrives locally), placing the prior known owner in `previousHost`/`previousOS` (or `""`/`0` when unknown) and itself in `currentHost`/`currentOS`. Do not blindly echo incoming `SetOwnerPacket` updates.

## Edge gating and source-side order

On edge hit, Options+ checks:
1. Not in-flow suppressed, Flow enabled, `ctrlKey` satisfied (Ctrl held when set), and cursor inside edge bounds inset by the `hotCorners` margin (default **75 coordinate units**, inclusive).
2. Exited edge enum: `0` = Left, `1` = Right, `2` = Top, `3` = Bottom, `4` = None (routed to a peer row via the 6-layout spatial table in [settings-and-reconciliation.md](settings-and-reconciliation.md#layouts-and-3-row-spatial-routing)).

On receiving `SetCurrentHost` ACK (verified in both 2.9.994631 and 3.0.1033036):
1. Call mouse `ChangeHost`. If it returns `false`, skip the keyboard.
2. Check `keyboardLink == true` and resolve destination `keyboardChannel`; if off or `0xffffffff`, skip.
3. Call keyboard `ChangeHost` with the resolved channel.
4. If the keyboard call fails, store the pending target for retry on the next keyboard connect event.

## Suppression and retries

| Mechanism | Behavior |
| --- | --- |
| In-flow suppression | Nonperiodic **2-second** timer clearing the in-flow flag (asynchronous; not a sleep before keyboard switch). |
| Pending keyboard target | Stored on the `Device` object on keyboard switch failure until a qualifying keyboard connect event. |
| Connect-event retry | Verifies enabled/link/device match, clears the pending target **before** calling `ChangeHost`, and does not re-queue on failure. |
| Reset | Reconnect and incoming `InitiateFlow` clear pending keyboard state. |
| HID transport retry | Interruptible backoff `~(10 << retryIndex) + rand() % 500` ms when retry flags allow. |

## HID++ `0x1814` completion semantics

`Feature1814ChangeHost` function `1` (`SetCurrentHost`) sends a 1-byte destination index (plus a `false` flag in the native call). The worker/executor translates queued requests into the final HID report (e.g., 20-byte long report `0x11`).

| Level | What it actually confirms |
| --- | --- |
| `SetCurrentHost` wire ACK | Remote peer accepted the handoff request. |
| Native helper returns `true` | Request future completed; does **not** query the device's active host. |
| Worker result `0` (empty response) | No-response (`flags & 1`) write completed; not a device ACK. |
| `WriteFile` error `997` | `ERROR_IO_PENDING` (async submission, not a failure). |
| `GetOverlappedResult` success | OS HID transfer finished; does not confirm radio reception or host switch. |

Because the no-response path never queries the device afterward, a successful OS write can still fail to move the keyboard physically (e.g., on rapid back-to-back returns) without triggering the connect-event retry. Keep HID I/O off the TCP read loop.

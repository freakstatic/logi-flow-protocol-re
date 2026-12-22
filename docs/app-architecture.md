# Logi Options+ Application Architecture

## Processes (Windows)

1. **`logioptionsplus.exe`** (210,949,784 bytes in reference package) — Electron/Chromium UI shell (`app.asar` contains `app_permissions.json`, `data/devices.json`, `data/DeviceCompatibility.json`).
2. **`logioptionsplus_agent.exe`** (68,391,064 bytes in 2.9.994631; 73,202,328 bytes in 3.0.1033036) — C++ core engine (HID++, Flow/Marconi, cloud sync; imports `Qt5Core.dll`, `Qt5Gui.dll`, `Qt5Widgets.dll`).
3. **`logioptionsplus_appbroker.exe`** (7,157,912 bytes; SHA-256 `21a6584d19c8f19591f3e5a564ffff4f6f242d0c1557b00340ed78986dd74d28`) — Local IPC bridge between agent and UI (links the same `thekogans::crypto` X25519/AES-GCM library, separate from the Flow LAN protocol).
4. **`logioptionsplus_updater.exe`** (23,079,576 bytes) — Self-updater.
5. **`LogiAiPromptBuilder.exe`** — Separate Flutter app for AI prompt builder.

## Agent internal components

- **`logitech::marconi::DiscoveryMgr`, `BroadcastDiscovery`, `NodeStoreDiscovery`** — UDP discovery/presence (config switches: `marconi_broadcast_discovery_enabled`, `marconi_nodestore_discovery_enabled`, `marconi_discovery_listen_only`, `flow_sentry_verbose`).
- **`ConnectionMgr`, `Tunnel`, `Watchdog`** — TCP tunnel lifecycle, symmetric heartbeats, and reconnect backoff.
- **Flow `Device`** — Device settings, 3-row spatial routing, and HID++ `0x1814` (`Feature1814ChangeHost`) / `0x1815` (host metadata) host switching.
- **`thekogans::{packet,crypto,util,stream}`** — Framing, AES-GCM/X25519/KDF, `SizeT`, `Buffer`, intrusive heaps, `rw_lock`, pub/sub events.

Embedded source paths in `logioptionsplus_agent.exe`:

```text
logi\provider\flow\lib\flow\src\Device.cpp
logi\marconi\lib\marconi\src\BroadcastDiscovery.cpp
logi\marconi\lib\marconi\src\DiscoveryMgr.cpp
logi\marconi\lib\marconi\src\Tunnel.cpp
logi\provider\devices\src\devio\features\feature_1814_change_host.cpp
```

## Local IPC protobuf inventory

Options+ uses protobuf for local UI↔agent IPC and cloud APIs (72 `.proto` files: 63 in `logi/protocol/`, 9 in `logi/common_protocol/`; 1,162 messages, 259 enums). None of this protobuf surface goes over the Flow LAN wire.

### Flow local IPC (`logi.protocol.flow`)

```text
DeviceLocation   — device_channel, self_channel
Discover         — tries, timeout
DiscoverResult   — changed
DiscoverProgress — Status (DUMMY, IDLE, STARTED, FOUND, CANCELED)
PeerStatus       — HostConfig[] (channel, keyboard_channel, id, enabled, connected)
Config           — on, hot_corners, control_key, copy_paste, drag_drop, keyboard_link,
                   keyboard_id, Arrangement (LEFT_TOP, RIGHT_TOP, LEFT_BOTTOM,
                   RIGHT_BOTTOM, HORIZONTAL, VERTICAL), HostConfig[]
EdgeHit          — Edge (LEFT/RIGHT/TOP/BOTTOM, position, range, monitor),
                   position, is_ctrl_key_down
```

Major IPC proto groups: `devices` (196 msgs), `lps` (114), `profiles_v2` (75), `integrations` (64), `macros` (55), `unified_profiles` (40), `updates` (40), `haptics` (33), `mouse` (31), `firmware_lighting` (28), `util` (25), `scarif` (24), `audio` (23), `siminput` (21), `notifications` (17), `microphone` (15), `backlight` (14), `applications` (14), `dfu` (13), `flow` (13), `devices_support` (13), `accounts` (6, PKCE OAuth2 against `id.logi.com`), `cloud` (5), `api` (4), `settings` (3), `message` (1), `keyboard` (1).

## Cloud endpoints referenced in binaries

| URL | Purpose |
| --- | --- |
| `https://id.logi.com/` | SSO identity provider (PKCE OAuth2) |
| `https://accounts.logi.com` | Account management (`/accounts/login_websso`, `/accounts/is_authenticated`) |
| `https://flow.logitech.io` | Flow service |
| `https://optionsbackup.logitech.com` | Settings backup |
| `https://pipeline.logitech.io`, `https://datapipeline.logitech.io` | Telemetry pipeline |
| `https://updates.logitech.com`, `https://updates-beta.logitech.com` | Software updates |
| `https://device-compatibility.np.logitech.io` | Device compatibility DB |
| `https://kiros.logitech.io` | AI prompt builder backend |
| `https://offer-service.logitech.com` | Offers/promotions |
| `https://geo-location-finder.logitech.com` | Geo lookup |
| `https://svcs-aps.logitech.com` | APS services |
| `https://cpgbackup.logitech.com` | CPG backup |
| `https://sandbox.accounts.logi.com/`, `https://sandbox.id.logi.com/` | Sandbox SSO |
| `https://logi-prestage-65.logitech.com/`, `https://stg.optionsbackup.logitech.com`, `https://stg-pipeline.np.logitech.io`, `https://raviga-dev.np.logitech.io` | Staging/dev |
| `https://datapipeline.services.logitechg.com.cn`, `https://geo-location-finder.logitechg.com.cn` | China endpoints |
| `http://util.logitech.io/brand`, `https://2pipeline.s3.amazonaws.com` | Brand utility / S3 pipeline |

## `app_permissions.json` flags

`analytics`, `flow`, `sso`, `update`, `backlight`, `logivoice`, `dfu`, `aipromptbuilder`, `device_recommendation`, `smartactions`, `actions_ring`.

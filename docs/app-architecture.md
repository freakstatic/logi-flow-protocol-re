# Logi Options+ Reverse Engineering Notes

## Architecture Overview

Logi Options+ is a multi-process application:

1. **logioptionsplus.exe** (210MB) — Main Electron/Qt5 shell. Renders the UI via Chromium.
2. **logioptionsplus_agent.exe** (63MB) — Core protocol engine. Handles HID++, device communication, Flow, cloud sync. This is the gold mine.
3. **logioptionsplus_appbroker.exe** (6MB) — IPC bridge between agent and UI.
4. **logioptionsplus_updater.exe** (22MB) — Self-update mechanism.
5. **LogiAiPromptBuilder.exe** — Separate Flutter app for the AI prompt feature.

The agent and UI communicate via protobuf over IPC (likely named pipes on Windows).

## Tech Stack (from Binary Analysis)

- C++ core agent (thekogans framework)
- Qt5 for daemon/service layer
- Electron + Chromium for UI shell
- Protobuf for internal IPC and cloud communication
- PKCE OAuth2 for SSO against `id.logi.com`

## Protobuf Protocol — Descriptor Extraction

Descriptor data for all 72 recovered protobuf files was extracted from the agent binary. A binary `FileDescriptorSet` and text `.proto` outputs were generated during analysis, but are not included in this repo snapshot.

### Summary

- **72 recovered protobuf descriptors** corresponding to `logi/protocol/` (63) + `logi/common_protocol/` (9)
- **1,162 messages**, **259 enums** total
- Binary FileDescriptorSet recovered during analysis

### Top Protos by Complexity

| Proto                   | Msgs | Enums | Purpose                                           |
| ----------------------- | ---- | ----- | ------------------------------------------------- |
| devices.proto           | 196  | 50    | All device descriptors, settings, capabilities    |
| lps.proto               | 114  | 9     | LPS protocol (Low Power State)                    |
| profiles_v2.proto       | 75   | 9     | User profiles, app rules, smart actions           |
| integrations.proto      | 64   | 14    | Third-party integrations (O365, Zoom, etc.)       |
| macros.proto            | 55   | 25    | Macro definitions, key sequences, delays          |
| unified_profiles.proto  | 40   | 7     | Unified profile system                            |
| updates.proto           | 40   | 13    | Software update protocol                          |
| scarif.proto            | 24   | 3     | Smart Actions/Scarif engine                       |
| audio.proto             | 23   | 19    | Audio device management                           |
| util.proto              | 25   | 1     | Utility types (Rect, Point, Size, Duration, etc.) |
| microphone.proto        | 15   | 5     | Microphone settings                               |
| dfu.proto               | 13   | 6     | Device Firmware Update                            |
| flow.proto              | 13   | 3     | Flow cross-device switching                       |
| devices_support.proto   | 13   | 1     | Device support/compatibility                      |
| haptics.proto           | 33   | 6     | Haptic feedback                                   |
| firmware_lighting.proto | 28   | 5     | Firmware-controlled lighting                      |
| siminput.proto          | 21   | 9     | Simulated input                                   |
| keyboard.proto          | 1    | 0     | Keyboard (minimal - mostly in devices)            |
| mouse.proto             | 31   | 4     | Mouse settings (DPI, pointer, scroll, thumbwheel) |
| notifications.proto     | 17   | 4     | Notification system                               |
| backlight.proto         | 14   | 3     | Backlight control                                 |
| applications.proto      | 14   | 1     | Application detection/rule matching               |
| cloud.proto             | 5    | 0     | Cloud server/settings sync                        |
| accounts.proto          | 6    | 4     | SSO/Account login                                 |
| message.proto           | 1    | 0     | Core Result message                               |
| settings.proto          | 3    | 2     | Settings key-value store                          |
| api.proto               | 4    | 0     | API routing                                       |

### Flow Protocol Detail

```
logi.protocol.flow:
  DeviceLocation  — device_channel, self_channel
  Discover        — tries, timeout
  DiscoverResult  — changed
  DiscoverProgress — Status enum (IDLE, STARTED, FOUND, CANCELED)
  PeerStatus      — HostConfig (channel, keyboard_channel), status
  Config          — on, hot_corners, control_key, copy_paste, drag_drop,
                   keyboard_link, Arrangement (6 layouts), HostConfig[]
  EdgeHit         — Edge (LEFT/RIGHT/TOP/BOTTOM), Point, Range, Rectangle,
                   cursor position, is_ctrl_key_down

Clipboard relay (in logitech::flow::clipboard C++ namespace):
  ClipboardUpdatePacket
  FormatDataPacket / GetFormatDataPacket
  FileDescriptorsPacket / GetFileDescriptorsPacket
  GetFolderFileDescriptorsPacket
  FileDataPacket / GetFileDataPacket
  ErrorPacket
  InitiateFlowPacket
```

### Account/SSO Protocol

```
logi.protocol.accounts:
  Config             — ServerConfigType enum
  PkceServerResponse — code, state (PKCE OAuth2)
  UserClaims         — email, first_name, last_name, picture_url, phone_number
  UserInfoUpdated    — AccountsEventType
  EmailSubscription  — EmailSubscriptionStateType
  EmailRegistrationStatus — EmailRegistrationStatusType

logi.protocol.cloud:
  Server.LipToken     — access_token, id_token, refresh_token
  Server.LipIdentity  — email, given_name, family_name, phone_number, picture, sub
  Server.Blob         — id, key, url, created_at, updated_at, uploaded_by
  Server.Response     — text
```

### HTTP Endpoints

| URL                                              | Purpose                   |
| ------------------------------------------------ | ------------------------- |
| `https://id.logi.com/`                           | SSO identity provider     |
| `https://accounts.logi.com`                      | Account management        |
| `/accounts/login_websso`                         | Web SSO login             |
| `/accounts/is_authenticated`                     | Auth check                |
| `https://flow.logitech.io`                       | Flow relay server         |
| `https://optionsbackup.logitech.com`             | Settings backup           |
| `https://pipeline.logitech.io`                   | Data pipeline/telemetry   |
| `https://datapipeline.logitech.io`               | Data pipeline (alt)       |
| `https://updates.logitech.com`                   | Software updates          |
| `https://updates-beta.logitech.com`              | Beta updates              |
| `https://device-compatibility.np.logitech.io`    | Device compatibility DB   |
| `https://kiros.logitech.io`                      | AI prompt builder backend |
| `https://offer-service.logitech.com`             | Offers/promotions         |
| `https://geo-location-finder.logitech.com`       | Geo lookup                |
| `https://svcs-aps.logitech.com`                  | APS services              |
| `https://cpgbackup.logitech.com`                 | CPG backup                |
| `https://sandbox.accounts.logi.com/`             | Sandbox SSO               |
| `https://sandbox.id.logi.com/`                   | Sandbox identity          |
| `https://logi-prestage-65.logitech.com/`         | Pre-stage                 |
| `https://stg.optionsbackup.logitech.com`         | Staging backup            |
| `https://stg-pipeline.np.logitech.io`            | Staging pipeline          |
| `https://raviga-dev.np.logitech.io`              | Dev pipeline              |
| `http://util.logitech.io/brand`                  | Brand utility             |
| `https://2pipeline.s3.amazonaws.com`             | S3 pipeline               |
| `https://datapipeline.services.logitechg.com.cn` | China data pipeline       |
| `https://geo-location-finder.logitechg.com.cn`   | China geo lookup          |

## App Permissions

```json
{
  "analytics": true,
  "flow": true,
  "sso": true,
  "update": true,
  "backlight": true,
  "logivoice": true,
  "dfu": true,
  "aipromptbuilder": true,
  "device_recommendation": true,
  "smartactions": true,
  "actions_ring": true
}
```

## C++ Library: thekogans

The agent uses the `thekogans` C++ library (namespace visible in RTTI) for:

- Object heap allocation (IntrusiveList/Page-based heaps for all flow packets)
- Thread synchronization (rw_lock)
- Singleton management
- Event publisher/subscriber pattern

This is the open-source thekogans/crypto library (https://github.com/thekogans/crypto).

## Electron UI (app.asar)

Key files:

- `app_permissions.json` — feature flags
- `data/devices.json` — device index (points to CDN)
- `data/DeviceCompatibility.json` — pairing/DFU rules

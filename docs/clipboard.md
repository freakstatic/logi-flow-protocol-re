# Clipboard Protocol & Activation

Nine plaintext FARS packets carried inside session-encrypted **`GlobalDataPacket`** (`logioptionsplus_agent.exe` 2.9.994631 & 3.0.1033036; no extra master-key encryption layer).

## Serialization shorthand

```text
V(n)       = thekogans SizeT prefix-varint (not LEB128)
S(s)       = V(utf8ByteLen) + bytes (no NUL terminator)
F(name, p) = "FARS" + S(name) + u16be(1) + V(len(p)) + p
C          = S(hostName) + S(clipboardId) + S(requestId)
```

`hostName`, `clipboardId`, and `requestId` are opaque strings. Responses echo the request's IDs; format, descriptor, and file-range requests each use their own `requestId`.

## Packet schemas

All nine FARS class names are **unqualified** and version **1** (`bool` = 1 byte):

| FARS class | Payload |
| --- | --- |
| `ClipboardUpdatePacket` | `S(hostName) S(clipboardId) V(count) S(format)[count]` |
| `GetFormatDataPacket` | `C S(format)` |
| `FormatDataPacket` | `C S(format) Buffer(zlib-deflated bytes)` |
| `GetFileDescriptorsPacket` | `C bool topLevelOnly` |
| `GetFolderFileDescriptorsPacket` | `C S(folderPath) bool topLevelOnly` |
| `FileDescriptorsPacket` | `C V(count) {S(path) F("Directory::Entry", entry)}[count] u8 senderOS` |
| `GetFileDataPacket` | `C S(path) F("Directory::Entry", entry) u64be offset u32be requestedCount` |
| `FileDataPacket` | Same metadata/range as `GetFileData`, then `Buffer(zlib-deflated bytes)` |
| `ErrorPacket` | `C Exception` |

### Format dispatch

1. Sender advertises available format names in `ClipboardUpdatePacket` (no content bytes yet).
2. For non-file formats (`text/plain`, `text/rtf`, `text/html`, `text/xml`, `image`), the receiver requests `GetFormatDataPacket` → sender replies with `FormatDataPacket`.
3. For `"file"`, the receiver requests `GetFileDescriptorsPacket` (or `GetFolderFileDescriptorsPacket` for a folder; `topLevelOnly = false` expands recursively) → sender replies with `FileDescriptorsPacket` → receiver fetches bytes in chunks via `GetFileDataPacket` → `FileDataPacket`.
4. `FormatData` and `FileData` `Buffer`s are **zlib-deflated for every format** (text, image, and files).

## `GlobalDataPacket` & `Buffer`

```text
GlobalDataPacket payload:
  S(senderHost) V(fragmentNumber) V(fragmentCount) Buffer

Buffer:
  u8    endianness          # unknown=0, little=1, big/network=2
  V(allocatedLength) V(readOffset) V(writeOffset)
  S(allocatorType)          # ordinarily "DefaultAllocator"
  byte  backing[allocatedLength]
```

- Only `backing[readOffset:writeOffset]` is valid data. `03 03 02` is `fragmentNumber=1`, `fragmentCount=1`, `endianness=2`.
- `Tunnel::SendGlobalPacket` splits payloads exceeding **`0x200000` (2 MiB)** minus header overhead into `1..fragmentCount` fragments. On receive, `fragmentNumber == 1` allocates a fresh reassembly buffer (`0x200000 * fragmentCount`, replacing any incomplete prior transfer), subsequent fragments append `[readOffset:writeOffset]`, and the inner FARS object decodes at `fragmentNumber == fragmentCount`.

## `Directory::Entry`, `senderOS`, and `Exception`

```text
Directory::Entry (version 1):
  u8   fileSystem           # Windows=0, POSIX=1
  u8   entryType            # Invalid=0, File=1, Folder=2, Link=3
  S(name)
  if Windows: u32be attributes, i64be creationDate
  if POSIX:   i32be mode,       i64be lastStatusDate
  i64be lastAccessedDate
  i64be lastModifiedDate
  V(fileSize)
```

- Dates are signed Unix seconds, ordered **creation/status, access, modification**.
- `FileDescriptorsPacket.senderOS` uses a separate enum: `Unknown=0, Windows=1, Linux=2, macOS=3` (used for cross-OS separator/name conversion).
- Keep the source's full descriptor `path` verbatim when requesting `GetFileData`, separate from any sanitized local destination path.

```text
Exception (inline in ErrorPacket):
  u32be errorCode
  S(message)
  V(tracebackCount)
  repeat: S(sourceFile) S(function) u32be line S(buildTime)
```

## Formats and file ranges

- **Keys:** `text/plain`, `text/rtf`, `text/html`, `text/xml`, `image`, `file`.
  - `text/plain`: Windows converts between `CF_UNICODETEXT` and UTF-8, normalizing `\r\n` line endings.
  - `text/html`: wire payload carries raw HTML; Windows strips/rebuilds the `CF_HTML` header (`Version:0.9`, `StartHTML`/`EndHTML`/`StartFragment`/`EndFragment`, `<!--StartFragment-->`/`<!--EndFragment-->`).
  - `text/rtf`: maps to Windows `"Rich Text Format"`.
  - **Normalized `image`:** inside the zlib-deflated `Buffer`, `u32 width + u32 height + width*height*4 RGBA` bytes (integers use Buffer endianness) — not an encoded PNG/JPEG. A copied `.png` file uses `file` transfer, not `image`.
- **File ranges:** `requestedCount` is a range length, not total file size. Windows requests `min(fileSize - offset, 0x800000)` (up to 8 MiB per range). The server seeks, clamps at EOF, and echoes `offset`/`requestedCount`.

## Ownership, lazy fetch, and Windows OLE activation

See [host-switching.md](host-switching.md#wire-exchange) for `SetOwnerPacket` format and timing.

- **Windows receive flow:** advertise → cache/retain remote provider → install remote OLE `DataObject` via `OleSetClipboard` (virtual file formats: `FileGroupDescriptorW`, `FileContents`, `UIDisplayed`, `AsyncFlag`, `Preferred DropEffect`) → `DataObject::GetData` dispatches through `ClientFormatProvider` (`GetFormatData`, `GetFileDescriptors`, `GetFolderFileDescriptors`, `GetFileData`; 300 s request timeout via `Tunnel::SyncOp`).
- **Repeated fetches on Windows:** installing the remote OLE `DataObject` commonly triggers multiple immediate `GetFormatDataPacket` requests from Windows/clipboard listeners before interactive paste (observed on 3.0.1033036: 3 requests right after advertisement + 1 on paste, verified up to 8 MiB UTF-8). Providers must serve repeated requests for the same `clipboardId` without invalidating it after the first reply.
- **Activation gating in `logioptionsplus_agent.exe`:**
  1. The local clipboard producer only advertises when `copyPaste` is enabled and the local host owns either the Flow device or global Flow focus.
  2. Incoming `ClipboardUpdatePacket`s install immediately if the local host is currently the Flow owner; otherwise the remote provider is cached until the device arrives.
  3. When the Flow mouse reconnects locally (`DeviceConnected` event) and `copyPaste` is enabled, the cached remote provider is submitted to `OleSetClipboard` and the deferred cache is cleared.

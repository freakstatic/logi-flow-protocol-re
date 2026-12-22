# Marconi Cryptography

LAN encryption and key exchange for Flow (`logioptionsplus_agent.exe` 2.9.994631 & 3.0.1033036).

## Cipher suite

| Component | Value |
| --- | --- |
| Cipher | AES-256-GCM (32-byte key, 12-byte IV, 16-byte tag, no AAD) |
| Key exchange | X25519 (32-byte private/public keys and shared secret; all-zero secret rejected) |
| KDF | `thekogans::crypto::SymmetricKey::FromSecretAndSalt` (PBKDF1-style digest loop) |
| Key identifier | 32-byte metadata in `DHEParams` and Marconi frame headers |
| Suite name | `ECDHE_ECDSA_AES-256-GCM_SHA2-512` (32 bytes; `SizeT(32)` = `0x41`, ASCII `'A'`) |

## Key scopes

| Traffic | Key |
| --- | --- |
| UDP discovery (`59870`/`59871`) | Per-device master key (bootstrap) |
| `ClientHello`, `ServerHello`, `PromoteConnection` | Per-device master key (bootstrap) |
| Post-`PromoteConnection` outer TCP frames (`DeviceData`, `GlobalData`, `Heartbeat`) | Negotiated session key |
| Inner Marconi frame inside `DeviceDataPacket` | Per-device master key (bootstrap) |
| Inner FARS object inside `GlobalDataPacket` | Plaintext (protected by outer session AES-GCM) |

## Per-device master key (bootstrap key)

The bootstrap key is **not** a global hardcoded constant; `marconi::Device` derives it deterministically per physical Flow mouse from its identity and hardware secret:

1. **Key identifier (`keyId`, 32 bytes):**
   ```text
   keyId = SHA-256("Master device key for: <deviceId>:<serialNumber>.")
   ```
   where `<deviceId>` and `<serialNumber>` are unsigned decimal integers.

2. **Secret inputs (read over HID++ 2.0):**
   - **HID++ `0x0003` (`DEVICE_FW_INFO`, function `0` `getDeviceInfo`):**
     - `serialNumber` (`u32be`): 4-byte `unitId` at response payload bytes `1..4` (report bytes `5..8`).
     - `deviceId` (`u32be`): `(transportBitmask << 16) | modelId[0..1]` at response payload bytes `5..8` (report bytes `9..12`).
   - **HID++ `0x0021` (`Feature0021CryptoIdentifier::GetIdentifier`):**
     - `random`: 32-byte hardware unique ID read in two 16-byte calls (function `0` → bytes `0..15`, function `1` → bytes `16..31`), encoded as a 64-character lowercase ASCII hex string (`0123456789abcdef`), or `""` if the device does not expose `0x0021`. Cached as the `random` attribute in `<deviceId>_<serialNumber>.xml`.
   - `password`: optional password string, cleared to `""` by default (`password` attribute in `<deviceId>_<serialNumber>.xml`).

3. **Serialized secret buffer (big-endian / network byte order):**
   ```text
   secret = u32be(deviceId)
            || u32be(serialNumber)
            || serialize(Buffer(random,   endianness=LittleEndian(1), allocator="DefaultAllocator"))
            || serialize(Buffer(password, endianness=LittleEndian(1), allocator="DefaultAllocator"))
   ```
   where each `Buffer` serializes as:
   ```text
   u8(endianness) || SizeT(length) || SizeT(readOffset=0) || SizeT(writeOffset=length)
   || S("DefaultAllocator") || data[length]
   ```

4. **AES-256 key derivation (`SHA-256`, `count=1`, `salt=empty`, `keyLength=32`):**
   ```text
   masterKey = SymmetricKey::FromSecretAndSalt(secret, salt="", keyLength=32, SHA-256, count=1)
             = SHA-256(secret)
   ```

### Verified test vector (MX Master 3: `deviceId = 438307`, `serialNumber = 1279751315`)

```text
keyId = SHA-256("Master device key for: 438307:1279751315.")
      = 10512c128c6053cea372259d74b8438e60e88d25e5ab463fed92bacde551f394
key   = 1316ee2215da62321e1e7257104dc24fd6a865e90eca357aa663c66f93da7182
```

## `DHEParams` and `X25519AsymmetricKey`

`ClientHelloPacket` and `ServerHelloPacket` embed a `thekogans::crypto::DHEKeyExchange::DHEParams` FARS object containing inherited `KeyExchange::Params` fields followed by DHE fields:

```text
KeyExchange::Params:
  ID[32]        id
  vector<byte>  signature                   # always empty (0x01) in Options+ Flow
  ID[32]        signatureKeyId              # always all-0xff in Options+ Flow
  S(str)        signatureMessageDigestName  # always empty (0x01) in Options+ Flow

DHEParams:
  FARS          params                      # X25519Params (v1)
  vector<byte>  salt                        # SizeT(0) = 0x01 when empty
  SizeT         keyLength                   # 32 (0x41)
  S(str)        messageDigestName           # "SHA2-512"
  SizeT         count                       # 1 (0x03)
  ID[32]        keyId                       # negotiated sessionKeyId
  S(str)        keyName                     # empty (0x01)
  S(str)        keyDescription              # empty (0x01)
  FARS          publicKey                   # X25519AsymmetricKey (v1)
```

Options+ Flow never populates or verifies `KeyExchange::Params` signatures: `Tunnel` passes `privateKey = nullptr` and empty signature strings when constructing both `ClientHello` and `ServerHello`.

Each serialized `X25519AsymmetricKey` (v1) object is:

```text
"FARS" + SizeT(19) [0x27, ASCII "'"] + "X25519AsymmetricKey"
+ u16be(1) + SizeT(objectSize)
+ objectId[32] + S(name) + S(description) + bool isPrivate (0x00) + publicKey[32]
```

When `keyName` and `keyDescription` in `DHEParams` are both empty (`0x01`, `0x01`), the 32-byte `sessionKeyId` precedes the `"FARS" + 0x27 + "X25519AsymmetricKey"` header by `32 + 1 + 1 = 34` bytes.

## Session key derivation

Both endpoints derive the X25519 shared secret:

```text
sharedSecret = X25519(clientPrivate, serverPublic)
             = X25519(serverPrivate, clientPublic)
```

Salt is always serialized in **initiator-then-responder** order:

```text
serializedSalt = serialize(DHEParams.salt vector)
                 || serialize(complete client X25519AsymmetricKey object)
                 || serialize(complete server X25519AsymmetricKey object)
```

When `DHEParams.salt`, `name`, and `description` are empty, `serialize(salt)` is `0x01` and each key object is 94 bytes, giving a 189-byte combined salt.

For the session KDF (`SHA2-512`, `count=1`, `keyLength=32`), `SymmetricKey::FromSecretAndSalt` reduces to:

```text
sessionKey = SHA512(sharedSecret || serializedSalt)[0:32]
```

General `thekogans::crypto::SymmetricKey::FromSecretAndSalt` (PBKDF1-style digest loop, not HKDF/PBKDF2):

```text
for each output block:
  D = H(previousBlock || secret || salt)   # omit previousBlock on first block
  repeat (count - 1) times: D = H(D)
  append needed bytes from D
```

## Key IDs and offline decryption

`sessionKeyId` is negotiated metadata in `DHEParams`, **not** a hash of `sessionKey`. Initiators randomize `sessionKeyId` per connection and verify `ServerHello` echoes the same non-zero, non-bootstrap `sessionKeyId` before promoting.

For offline decryption, one endpoint's X25519 private key plus both Hello packets is sufficient; see [tools/README.md](../tools/README.md).

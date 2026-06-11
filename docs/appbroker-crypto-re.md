# LogiOptions+ AppBroker Cryptographic Protocol — Reverse Engineering Report

> **This document describes the AppBroker (peripheral communication) crypto.** The Flow/Marconi LAN protocol uses different parameters: a fixed salt seed of `0x01 || clientObject || serverObject` and SHA-512-based derivation. See [crypto.md](crypto.md) for the host-to-host protocol.

**Binary**: `logioptionsplus_appbroker.exe` (PE32+ x86-64, 6,031,000 bytes)  
**ImageBase**: `0x140000000`  
**Build path**: `C:\builds\kiros\kiros\` (Logitech internal CI)  
**Date**: 2026-05-05

---

## 1. Executive Summary

The LogiOptions+ AppBroker binary uses the **thekogans::crypto** open-source library for all cryptographic operations. The protocol between the appbroker (Windows daemon) and Logitech peripherals uses:

1. **X25519 ECDH** for key exchange (NOT P-256 — confirmed via RTTI strings and source)
2. **AES-256-GCM** for symmetric encryption
3. **SHA-256 based PBKDF1-style** key derivation (FromSecretAndSalt) from the shared secret
4. **HMAC** for message authentication
5. **Ciphertext framing** with explicit IV + auth tag in each message

The thekogans/crypto library source on GitHub (`https://github.com/thekogans/crypto`) is an **exact match** for the binary's crypto implementation — the same source files, function names, and class hierarchies appear in both the binary's debug strings and the open-source repository.

---
## 2. X25519 ECDH Key Exchange
### 3.1 Key Types

The binary uses **X25519** (Curve25519 in Montgomery form), NOT P-256. Evidence:

- RTTI strings: `X25519AsymmetricKey`, `Ed25519AsymmetricKey` in `.rdata`
- The `X25519` curve name string at `0x14041C56C`

### 3.2 Key Sizes

| Parameter     | Size (bytes)                                                               |
| ------------- | -------------------------------------------------------------------------- |
| Private key   | 64 (Ed25519 seed + public key; only first 32 bytes used for X25519 scalar) |
| Public key    | 32                                                                         |
| Shared secret | 32                                                                         |

### 3.3 DHEKeyExchange::DeriveSharedSymmetricKey

**Source**: `thekogans/crypto/src/DHEKeyExchange.cpp`

```cpp
SymmetricKey::SharedPtr DHEKeyExchange::DeriveSharedSymmetricKey(
    Params::SharedPtr params) const {
    DHEParams::SharedPtr dheParams = params;
    if (dheParams != nullptr) {
        SecureVector<ui8> secret;
        string keyType = privateKey->GetKeyType();

        if (keyType == OPENSSL_PKEY_DH || keyType == OPENSSL_PKEY_EC) {
            // Standard OpenSSL EVP_PKEY_derive path (DH/EC)
            EVP_PKEY_CTXPtr ctx(EVP_PKEY_CTX_new(...));
            EVP_PKEY_derive_init(ctx.get());
            EVP_PKEY_derive_set_peer(ctx.get(), peerKey);
            EVP_PKEY_derive(ctx.get(), 0, &secretLength);
            secret.resize(secretLength);
            EVP_PKEY_derive(ctx.get(), secret.data(), &secretLength);
        }
        else if (keyType == X25519AsymmetricKey::KEY_TYPE) {
            // X25519 path — uses custom x25519_scalar_mult
            secret.resize(X25519::SHARED_SECRET_LENGTH);  // 32 bytes
            X25519::ComputeSharedSecret(
                privateKey->key,        // our private key (32-byte scalar)
                dheParams->publicKey->key,  // peer public key (32-byte point)
                secret.data());         // output: 32-byte shared secret
        }

        // Salt = serialize(salt_vector || our_public_key || peer_public_key)
        // Order depends on who is the initiator:
        Buffer::SharedPtr salt = initiator ?
            GetSalt(dheParams->salt, *publicKey, *dheParams->publicKey) :
            GetSalt(dheParams->salt, *dheParams->publicKey, *publicKey);

        // Derive symmetric key from shared secret + salt
        return SymmetricKey::FromSecretAndSalt(
            secret.data(), secret.size(),           // ECDH shared secret
            salt->GetReadPtr(), salt->GetDataAvailableForReading(),  // salt
            dheParams->keyLength,                   // desired key length (32 for AES-256)
            CipherSuite::GetOpenSSLMessageDigestByName(dheParams->messageDigestName),  // hash (SHA-256)
            dheParams->count,                       // iteration count
            dheParams->keyId,
            dheParams->keyName,
            dheParams->keyDescription);
    }
}
```

### 3.4 Salt Construction

```cpp
// GetSalt concatenates: salt_vector || serialized_publicKey1 || serialized_publicKey2
Buffer::SharedPtr GetSalt(
    const vector<ui8> &salt,           // random salt from DHEParams
    const AsymmetricKey &publicKey1,   // initiator's public key (if initiator)
    const AsymmetricKey &publicKey2) { // responder's public key
    Buffer::SharedPtr buffer(new NetworkBuffer(
        Serializer::Size(salt) + publicKey1.GetSize() + publicKey2.GetSize()));
    *buffer << salt << publicKey1 << publicKey2;
    return buffer;
}
```

The `salt` vector in `DHEParams` is a random value generated during key exchange initiation. The serialized public keys are prefixed with their size (4-byte network-order length + key data).

### 3.5 X25519::ComputeSharedSecret

```cpp
std::size_t X25519::ComputeSharedSecret(
    const ui8 privateKey[32],        // 32-byte scalar
    const ui8 peerPublicKey[32],    // 32-byte u-coordinate
    ui8 sharedSecret[32]) {         // output: 32-byte shared secret

    static const ui8 zero[32] = {0};
    x25519_scalar_mult(sharedSecret, privateKey, peerPublicKey);
    // Reject all-zero output (small-order point attack)
    if (TimeInsensitiveCompare(zero, sharedSecret, 32)) {
        throw EINVAL;
    }
    return 32;
}
```

The `x25519_scalar_mult` is the standard Curve25519 Diffie-Hellman function (Bernstein's reference implementation with `fe_*` field arithmetic functions, compiled directly into the binary).

---
## 3. Key Derivation
### 4.1 Function Signature

```
SymmetricKey::SharedPtr FromSecretAndSalt(
    const void *secret,      // ECDH shared secret (32 bytes for X25519)
    size_t secretLength,     // 32
    const void *salt,        // salt buffer (random_salt || pubkey1 || pubkey2)
    size_t saltLength,       // total salt buffer length
    size_t keyLength,        // desired output key length (32 for AES-256-GCM)
    const EVP_MD *md,        // message digest (SHA-256)
    size_t count,            // iteration count
    const ID &id,            // key identifier
    const string &name,      // key name
    const string &description);
```

### 4.2 Algorithm (Verified by Disassembly + Source)

The implementation is a **PBKDF1 variant** (NOT PBKDF2, NOT HKDF):

```
1. Allocate output buffer of size `keyLength`
2. Allocate 64-byte (0x40) hash buffer
3. Initialize MessageDigest with the given hash (SHA-256)
4. LOOP (repeat `count` times, or until output buffer is full):
   a. MessageDigest.Init()
   b. If NOT first iteration:
      - MessageDigest.Update(hashBuffer, 0x40)  // feed previous hash
   c. MessageDigest.Update(secret, secretLength)  // ECDH shared secret
   d. If salt != null AND saltLength > 0:
      - MessageDigest.Update(salt, saltLength)    // salt data
   e. hashLen = MessageDigest.Final(hashBuffer)  // store hash
   f. Copy min(hashLen, remaining_key_bytes) from hashBuffer to output key
   g. Advance output offset
5. Create SymmetricKey from output buffer
6. Return SymmetricKey
```

**Key observations from disassembly** (at `0x14013BDB0`):

- `0x14013BEB8`: `lea edx, [rsi + 0x40]` → allocates 64-byte (0x40) buffer for hash state
- `0x14013BEEF`: calls `0x14013E2A0` → initializes MessageDigest with the EVP_MD
- `0x14013BF05`: calls `MessageDigest::Init` (at `0x14013E590`)
- `0x14013BF1A`: calls `MessageDigest::Update` (at `0x14013E620`) — only on 2nd+ iteration
- `0x14013BF2C`: calls `MessageDigest::Update` — feeds the shared secret
- `0x14013BF4D`: calls `MessageDigest::Update` — feeds the salt (if present)
- `0x14013BF5A`: calls `MessageDigest::Final` (at `0x14013E490`)
- Loop condition at `0x14013BFC6`: `cmp r15, r12` / `jb 0x14013BF00` → repeats until key is fully derived

This is **NOT standard PBKDF2** — it's a PBKDF1-style construction where each iteration feeds the previous hash output back into the digest, along with the original secret and salt. This matches the `SymmetricKey::FromPBKDF1` implementation in the thekogans source code.
## 4. AES-256-GCM Encryption/Decryption
### 5.1 Cipher Suite Selection

From `GetCipherMode` (at `0x14013A290`):

```asm
call 0x140183d00      ; EVP_CIPHER_mode (OpenSSL)
and eax, 0xf0007      ; extract mode bits
```

From `IsCipherAEAD` (at `0x14013A3D0`):

```asm
call 0x140183d00      ; EVP_CIPHER_mode (OpenSSL)
shr eax, 0x15        ; bit 21 = AEAD flag
and al, 1            ; return true/false
```

The cipher is selected via `CipherSuite::GetCipher` which calls OpenSSL's `EVP_get_cipherbyname()` with the cipher name (e.g., `"aes-256-gcm"`).

### 5.2 Key and IV Lengths

| Parameter  | Value                               |
| ---------- | ----------------------------------- |
| Cipher     | AES-256-GCM                         |
| Key length | 32 bytes (256 bits)                 |
| IV length  | 12 bytes (96 bits, standard GCM IV) |
| Tag length | 16 bytes (128 bits)                 |
| Mode value | 0x06 (EVP_CIPH_GCM_MODE)            |

From the binary's `Cipher::Cipher` at `0x14013D570`:

```asm
cmp eax, 6           ; check if mode == GCM (EVP_CIPH_GCM_MODE = 6)
je 0x14013D74A       ; jump to GCM-specific initialization
```

### 5.3 Encryptor::Init (0x14013F3C0)

```cpp
void Encryptor::Init(const SymmetricKey &key) {
    // key = SymmetricKey from FromSecretAndSalt

    // Get the EVP_CIPHER from the key's cipher suite
    const EVP_CIPHER *cipher = key.GetCipher();  // call at 0x14013F3F3
    int cipherNid = EVP_CIPHER_type(cipher);     // call at 0x1402CF960

    // Lazy initialization of OpenSSL EVP_CIPHER_CTX
    // Calls EVP_EncryptInit_ex with the cipher and key data
    EVP_EncryptInit_ex(ctx, cipher, engine, key.data, iv);  // call at 0x1402D1200

    // For GCM mode, IV is set separately
    // key.data = 32-byte AES key
    // iv = 12-byte random IV (generated per-encryption)
}
```

Key call sequence from disassembly:

1. `0x14013F3F3`: `call 0x1402CF960` — get cipher NID
2. `0x14013F3FB-0x14013F456`: Lazy-load OpenSSL EVP_CIPHER_CTX (singleton pattern)
3. `0x14013F47E`: `call 0x1402D1200` — `EVP_EncryptInit_ex` (OpenSSL)

### 5.4 Encryption Flow

```
Encryptor::Init(key)
  → EVP_EncryptInit_ex(ctx, cipher, engine, key_data, iv)
  → For GCM: EVP_EncryptInit_ex sets IV length to 12 bytes

Encryptor::SetAssociatedData(aad, aadLength)
  → EVP_EncryptUpdate with NULL output (feeds AAD)

Encryptor::Update(plaintext, plaintextLength)
  → EVP_EncryptUpdate(ctx, out, &outLen, plaintext, plaintextLength)
  → Can be called multiple times for streaming

Encryptor::Final()
  → EVP_EncryptFinal_ex(ctx, out, &outLen)
  → For GCM: this is a no-op (all data encrypted in Update)

Encryptor::GetTag(tag, tagLength)
  → EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, tagLength, tag)
  → Returns 16-byte authentication tag
```

### 5.5 Decryption Flow

```
Decryptor::Decryptor(key)
  → EVP_DecryptInit_ex(ctx, cipher, engine, key_data, iv)

Decryptor::SetAssociatedData(aad, aadLength)
  → Same as encryptor

Decryptor::Update(ciphertext, ciphertextLength)
  → EVP_DecryptUpdate(ctx, out, &outLen, ciphertext, ciphertextLength)

Decryptor::Final()
  → Sets expected tag via EVP_CIPHER_CTX_ctrl(EVP_CTRL_GCM_SET_TAG)
  → EVP_DecryptFinal_ex verifies the tag
  → Returns 1 on success, 0 on authentication failure
```

### 5.6 Cipher Framing (Wire Format)

The `Cipher::EncryptAndFrame` function produces framed ciphertext:

```
CiphertextHeader (8 bytes, network byte order):
  [2 bytes] ivLength          — IV length (12 for AES-GCM)
  [4 bytes] ciphertextLength — encrypted data length
  [2 bytes] macLength         — auth tag length (16 for AES-GCM)

Followed by:
  [ivLength bytes]    IV (12 bytes, random per-message)
  [ciphertextLength]  Ciphertext
  [macLength bytes]   Authentication tag (16 bytes)
```

The `CiphertextHeader` structure (from thekogans/crypto):

```cpp
struct CiphertextHeader {
    ui16 ivLength;          // +0x00 (2 bytes)
    ui32 ciphertextLength;  // +0x04 (4 bytes)
    ui16 macLength;         // +0x08 (2 bytes)
    // Total: 8 bytes (with 2 bytes padding before ciphertextLength)
};
```

**Note**: The serialization uses thekogans `util::Serializer` which writes in **network byte order** (big-endian).

---
## 5. DHEParams and Key Exchange Protocol
### 6.1 DHEParams Structure

```cpp
struct DHEKeyExchange::DHEParams : public DHEKeyExchange::Params {
    // Inherited from Params:
    std::string id;                    // key exchange ID
    std::string name;                  // human-readable name

    // DHEParams-specific:
    AsymmetricKey::SharedPtr publicKey; // peer's public key
    std::vector<ui8> salt;              // random salt
    std::size_t keyLength;              // desired key length (32)
    std::string messageDigestName;     // "SHA256" (or similar)
    std::size_t count;                  // PBKDF1 iteration count
    ID keyId;                          // SymmetricKey ID
    std::string keyName;               // SymmetricKey name
    std::string keyDescription;         // SymmetricKey description
};
```

### 6.2 Protocol Flow (Marconi Tunnel)

```
┌──────────────┐                          ┌───────────────┐
│   Initiator  │                          │   Responder   │
│  (AppBroker) │                          │  (Device/Hub) │
└──────┬───────┘                          └──────┬────────┘
       │                                         │
       │ Generate X25519 keypair                 │ Generate X25519 keypair
       │ Create random salt                      │
       │                                         │
       │─── ClientKeyExchangePacket ────────────>│
       │    { CipherSuite, Params (pubkey1, salt,│
       │      keyLength, messageDigest, count) } │
       │                                         │
       │<── ServerKeyExchangePacket ─────────────│
       │    { Params (pubkey2, salt, signature) }│
       │                                         │
       │ X25519 shared secret =                   │ X25519 shared secret =
       │   scalar_mult(privkey1, pubkey2)         │   scalar_mult(privkey2, pubkey1)
       │                                         │
       │ salt_buffer = salt || pubkey1 || pubkey2 │ salt_buffer = salt || pubkey2 || pubkey1
       │  (initiator order)                       │  (responder order — note different!)
       │                                         │
       │ SymmetricKey = FromSecretAndSalt(         │ SymmetricKey = FromSecretAndSalt(
       │   shared_secret,                           │   shared_secret,
       │   salt_buffer,                             │   salt_buffer,
       │   32,                        // keyLength   │   32,
       │   EVP_sha256,               // hash         │   EVP_sha256,
       │   count)                                   │   count)
       │                                         │
       │══ AES-256-GCM encrypted tunnel ═════════│
       │                                         │
       │─── HeartbeatPacket ────────────────────>│
       │<── HeartbeatPacket ────────────────────│
       │    (keepalive, periodic)                │
```

**Critical**: The salt construction order differs between initiator and responder! The initiator puts its own public key first, while the responder puts the peer's (initiator's) public key first. Both end up with the same salt because it's the same two keys in the same order — but the code explicitly differentiates.

---
## 6. Hardcoded Keys and Constants
### 8.1 No Hardcoded Symmetric Keys Found

After exhaustive search of `.data` and `.rdata` sections, **no hardcoded symmetric keys or master secrets were found** in the AppBroker binary. All encryption keys are derived at runtime via the ECDH + FromSecretAndSalt flow.

> **Note:** In AppBroker. The Marconi LAN agent (`logioptionsplus_agent.exe`) contains a hardcoded bootstrap key.

### 8.2 Constants Found

| Constant                                | Location               | Description                                                        |
| --------------------------------------- | ---------------------- | ------------------------------------------------------------------ |
| `6666666666666666` + `\\\\\\\\\\\\\\\\` | `0x14041C7D0` (.rdata) | HMAC pad display constants (inner=0x36, outer=0x5c)                |
| `X25519`                                | `0x14041C56C` (.rdata) | Curve name for X25519 key type                                     |
| `Ed25519`                               | `0x14041B5F0` (.rdata) | Curve name for Ed25519 key type                                    |
| Build timestamp `Mar 20 2026 22:13:51`  | `0x140417700` (.rdata) | Build date string                                                  |
| Security cookie                         | `0x14053A0C0` (.data)  | Stack canary value                                                 |
| AES cipher names                        | `.rdata`               | `"aes-256-gcm"`, `"aes-128-gcm"`, `"AES-256-GCM"`, `"AES-128-GCM"` |

### 8.3 OpenSSL Integration

The binary links against OpenSSL statically. The OpenSSL function pointer table at `0x140557368` provides:

- `EVP_EncryptInit_ex`, `EVP_EncryptUpdate`, `EVP_EncryptFinal_ex`
- `EVP_DecryptInit_ex`, `EVP_DecryptUpdate`, `EVP_DecryptFinal_ex`
- `EVP_CIPHER_CTX_ctrl` (for GCM tag operations)
- `EVP_PKEY_derive_init`, `EVP_PKEY_derive_set_peer`, `EVP_PKEY_derive`
- `HMAC_Init_ex`, `HMAC_Update`, `HMAC_Final`

---
## 7. Complete Crypto Protocol Summary
```
╔═════════════════════════════════════════════════════════════════════╗
║              AppBroker Cryptographic Protocol                       ║
╠═════════════════════════════════════════════════════════════════════╣
║                                                                     ║
║  Key Exchange:  X25519 ECDH (Curve25519 Montgomery)                 ║
║  Private key:   32 bytes (scalar)                                   ║
║  Public key:    32 bytes (u-coordinate)                             ║
║  Shared secret: 32 bytes                                            ║
║                                                                     ║
║  Salt:          random_salt || pubkey_initiator || pubkey_responder ║
║  Key Derivation: PBKDF1-style (SHA-256, configurable count)         ║
║  Symmetric Key: 32 bytes (AES-256)                                  ║
║                                                                     ║
║  Encryption:    AES-256-GCM                                         ║
║  Key:           32 bytes                                            ║
║  IV:            12 bytes (random, per-message)                      ║
║  Auth Tag:      16 bytes (128-bit)                                  ║
║  AAD:           Supported (SetAssociatedData)                       ║
║                                                                     ║
║  Wire Format:  CiphertextHeader(8) + IV(12) + Ciphertext + Tag(16)  ║
║  Byte order:   Network (big-endian)                                 ║
║                                                                     ║
║  HMAC:          OpenSSL HMAC (SHA-256 default)                      ║
║  Keepalive:     HeartbeatPacket (periodic)                          ║
║                                                                     ║
║  No hardcoded keys found — all keys derived at runtime              ║
╚═════════════════════════════════════════════════════════════════════╝
```

---
## 8. Implications for Reimplementation
To create a compatible compatible implementation that can communicate with Logitech peripherals via the same protocol:

1. **Use X25519** for key exchange (libnacl/libsodium or OpenSSL 1.1+ EVP_PKEY)
2. **Implement PBKDF1-style key derivation** matching FromSecretAndSalt:
   - Hash = SHA-256
   - Iterations: configurable (match what the device sends in DHEParams)
   - Input: ECDH shared secret + salt (random + both public keys)
3. **AES-256-GCM** with 12-byte IV, 16-byte tag (standard OpenSSL EVP)
4. **Frame format**: 8-byte CiphertextHeader (big-endian: ui16 ivLen + ui32 cipherLen + ui16 macLen) followed by IV + ciphertext + tag
5. **Salt order matters**: initiator sends `salt || myPubKey || theirPubKey`, responder sends `salt || theirPubKey || myPubKey` (both produce the same buffer since the keys are the same set). **Note:** This salt-order rule applies to AppBroker. Flow/Marconi LAN instead uses a fixed serialized salt seed `0x01 || clientObject || serverObject` with deterministic ordering.
6. **Heartbeat**: periodic HeartbeatPacket to keep the tunnel alive
7. **Ed25519 signatures**: the ServerKeyExchangePacket may include a signature (Ed25519) on the DHEParams for authentication

---

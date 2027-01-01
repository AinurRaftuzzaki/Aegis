# Aegis Cryptography Design

> **Prinsip Utama:** Dilarang membuat primitif kriptografi sendiri. Seluruh operasi kripto menggunakan **Web Crypto API** (`crypto.subtle`, `crypto.getRandomValues`) dan **Argon2id WebAssembly** (`hash-wasm`) di browser, serta hashing standar di server.

---

## 1. Primitif Kriptografi yang Digunakan

| Kebutuhan                       | Primitif                                | Implementasi                                   | Lokasi Eksekusi       |
| :------------------------------ | :-------------------------------------- | :--------------------------------------------- | :-------------------- |
| **Password-Based KDF**          | **Argon2id**                            | `hash-wasm` (`argon2id`)                       | Browser (WebAssembly) |
| **Key Derivation / Separation** | **HKDF-SHA-256**                        | Web Crypto API (`crypto.subtle`)               | Browser               |
| **Authenticated Encryption**    | **AES-256-GCM**                         | Web Crypto API (`crypto.subtle`)               | Browser               |
| **Randomness (CSPRNG)**         | `crypto.getRandomValues`                | Web Crypto API                                 | Browser               |
| **Server Auth-Key Hashing**     | **Argon2id** / **scrypt**               | Node.js native `crypto.scrypt` (atau `argon2`) | Server API            |
| **Breach Check Hash**           | **SHA-1** (hanya prefix 5-char dikirim) | Web Crypto API (`crypto.subtle`)               | Browser               |

---

## 2. Hierarki Kunci & Parameter

```text
Master Password (UTF-8) + Salt (16 bytes, random per user)
        |
        v  Argon2id (m=65536 KiB, t=3, p=1, hashLength=32)
   IKM (32 bytes / 256-bit)
        |
        +---> HKDF-SHA-256(IKM, salt=userSalt, info="aegis:vault-enc:v1")
        |        └──> K_enc (256-bit AES-GCM CryptoKey, non-extractable)
        |             [Hanya di memori browser; TIDAK pernah dikirim]
        |
        +---> HKDF-SHA-256(IKM, salt=userSalt, info="aegis:auth:v1")
                 └──> K_auth (32 bytes, base64url)
                      [Dikirim ke server via TLS]
                            |
                            v  Server-side KDF/Hash (per-user random salt)
                      K_auth_hash (disimpan di database)
```

### Rincian Parameter

1. **User Salt (`salt`)**:
   - Panjang: `16 bytes` (128 bit) acak dari `crypto.getRandomValues`.
   - Disimpan di database sebagai bagian dari parameter KDF publik pengguna (dibutuhkan klien sebelum login untuk menghitung Argon2id).
2. **Argon2id (`v1` default profile)**:
   - `parallelism (p)`: `1`
   - `iterations (t)`: `3`
   - `memorySize (m)`: `65536` KiB (64 MiB)
   - `hashLength`: `32` bytes (256 bit)
   - `outputType`: `binary` (`Uint8Array`)
   - Parameter disimpan terstruktur bersama akun pengguna (`kdfAlg`, `kdfParams`) agar dapat ditingkatkan di masa depan tanpa memutus akun lama.
3. **HKDF-SHA-256**:
   - `IKM` diimpor ke Web Crypto sebagai kunci `HKDF` sementara.
   - `K_enc`: diturunkan dengan `info = TextEncoder().encode("aegis:vault-enc:v1")` menjadi `CryptoKey` AES-GCM 256-bit dengan `extractable = false` dan usages `['encrypt', 'decrypt']`.
   - `K_auth`: diturunkan dengan `info = TextEncoder().encode("aegis:auth:v1")` menjadi 256-bit raw bytes (`base64url`).
   - Segera setelah derivasi selesai, buffer `IKM` dibersihkan dengan `ikm.fill(0)`.

---

## 3. Format Data Vault Berversi (`v1`)

Vault dienkripsi sebagai satu JSON _plaintext_ yang diserialisasi ke UTF-8, lalu dibungkus dalam _envelope_ berversi agar mendukung migrasi skema di masa depan.

### 3.1. Envelope Terenkripsi (`EncryptedVaultEnvelopeV1`)

```json
{
  "version": 1,
  "alg": "AES-256-GCM",
  "iv": "<base64url 12 bytes (96-bit)>",
  "aad": "<base64url UTF-8 context string>",
  "ciphertext": "<base64url ciphertext + 16-byte GCM auth tag>"
}
```

- **IV**: Wajib **12 bytes (96-bit)** acak unik setiap kali enkripsi dilakukan (`crypto.getRandomValues(new Uint8Array(12))`).
- **AAD (Additional Authenticated Data)**: String kanonik seperti `aegis:vault:v1:<userId>:<vaultVersion>` (atau `aegis:vault:v1` untuk konteks tanpa ID sebelum binding) yang diautentikasi oleh GCM namun tidak dienkripsi. Jika penyerang menukar _blob_ antar akun atau memodifikasi metadata versi, verifikasi tag GCM akan gagal.

### 3.2. Plaintext Vault Payload (`VaultPayloadV1`)

```json
{
  "version": 1,
  "updatedAt": "2027-01-01T00:00:00.000Z",
  "entries": [
    {
      "id": "uuid-v4",
      "title": "GitHub",
      "username": "user@example.com",
      "password": "generated-password",
      "url": "https://github.com",
      "notes": "2FA backup codes stored separately",
      "tags": ["dev", "work"],
      "createdAt": "2027-01-01T00:00:00.000Z",
      "updatedAt": "2027-01-01T00:00:00.000Z"
    }
  ]
}
```

---

## 4. Alur Utama

### 4.1. Registrasi

1. Pengguna memasukkan `email` dan `masterPassword`.
2. Browser menghasilkan `salt` acak 16 bytes.
3. Browser menjalankan Argon2id(`masterPassword`, `salt`, `kdfParams`) → `IKM`.
4. Browser menjalankan HKDF → `K_enc` (tetap di memori) dan `K_auth`.
5. Browser mengenkripsi vault awal kosong (`entries: []`, `version: 1`) dengan `K_enc` dan IV baru → `encryptedVault`.
6. Browser mengirim `{ email, kdfParams, salt, kAuth, encryptedVault }` ke `POST /auth/register`.
7. Server memvalidasi input, melakukan _hash_ pada `kAuth` dengan salt acak server, menyimpan pengguna + `encryptedVault`, lalu mengeluarkan cookie sesi `HttpOnly`.

### 4.2. Login

1. Pengguna memasukkan `email` dan `masterPassword`.
2. Browser meminta parameter KDF publik (`salt`, `kdfParams`) dari server (`POST /auth/kdf-params`).
   _(Catatan: untuk mencegah enumerasi email yang mudah, endpoint dapat mengembalikan parameter deterministik palsu atau respons seragam jika email tidak ditemukan, atau tetap membatasi rate limit ketat.)_
3. Browser menjalankan Argon2id + HKDF → `K_enc` dan `K_auth`.
4. Browser mengirim `{ email, kAuth }` ke `POST /auth/login`.
5. Server memverifikasi `kAuth` terhadap `kAuthHash` secara _constant-time_, membuat sesi baru, dan menyetel cookie `HttpOnly; SameSite=Strict`.
6. Browser mengambil _blob_ vault terenkripsi dari `GET /vault` dan mendekripsinya secara lokal dengan `K_enc`.

### 4.3. Ganti Master Password (Re-encryption)

1. Saat vault terbuka, pengguna memasukkan _master password_ lama (diverifikasi dengan mencoba menurunkan kunci lama atau re-auth) dan _master password_ baru.
2. Browser menghasilkan `newSalt` 16 bytes baru.
3. Browser menurunkan `newK_enc` dan `newK_auth` dari _master password_ baru.
4. Browser mengenkripsi ulang seluruh _plaintext_ vault dengan `newK_enc` dan IV baru.
5. Browser mengirim `{ currentKAuth, newSalt, newKdfParams, newKAuth, encryptedVault, expectedVaultVersion }` ke server untuk pembaruan atomik, lalu memperbarui kunci di memori dan mencabut sesi perangkat lain jika diminta.

### 4.4. Ekspor / Impor Cadangan Terenkripsi (`aegis-backup-v1`)

- Ekspor membungkus payload vault dengan `salt` acak baru + Argon2id + AES-256-GCM menggunakan _password_ cadangan (atau _master password_ saat ini) ke file `.aegis.json`.
- Impor memvalidasi struktur JSON, menjalankan Argon2id + AES-256-GCM di browser, dan menggabungkan atau memulihkan entri setelah dekripsi berhasil.

---

## 5. Manajemen Memori Kunci & Clipboard

- **Hanya di Memori:** `K_enc` (`CryptoKey`) dan _plaintext_ daftar entri hanya disimpan dalam state React / modul memori runtime. Tidak ada penulisan ke `localStorage`, `sessionStorage`, atau `IndexedDB`.
- **Auto-Lock & Manual Lock:** Saat timer _idle_ habis, pengguna menekan tombol **Kunci**, atau event `beforeunload` / `pagehide` terjadi, state _plaintext_ dan referensi `K_enc` dibersihkan (`null`).
- **Clipboard Auto-Clear:** Saat pengguna menyalin password, timer menjadwalkan penimpaan clipboard (`navigator.clipboard.writeText('')`) setelah jeda tertentu (mis. 15–30 detik) jika halaman masih aktif.

---

## 6. Kebijakan Pengujian Kripto (Fase 3)

1. **Known-Answer / Deterministic Test Vectors:**
   - Memverifikasi output Argon2id terhadap vektor yang diketahui (parameter terkontrol).
   - Memverifikasi output HKDF-SHA-256 terhadap vektor standar / deterministik.
2. **Round-Trip Tests:**
   - Enkripsi lalu dekripsi payload vault menghasilkan struktur data identik.
   - Uji beberapa ukuran payload (kosong, 1 entri, ratusan entri, karakter Unicode).
3. **Tamper / Integrity Rejection Tests:**
   - Memodifikasi 1 bit pada `ciphertext`, `iv`, `aad`, atau menggunakan `K_enc` yang salah **harus** melempar error dekripsi (GCM tag mismatch).
   - Versi envelope yang tidak didukung harus ditolak secara eksplisit.

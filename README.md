# Aegis — Zero-Knowledge Password Manager

> **⚠️ DISCLAIMER EDUKATIF:** Aegis adalah proyek edukatif dan portofolio untuk mendemonstrasikan arsitektur _zero-knowledge_ pada aplikasi web. Proyek ini **belum diaudit keamanannya secara profesional** dan **tidak boleh digunakan untuk menyimpan kredensial penting atau sensitif**.

Aegis adalah _password manager_ berbasis web di mana **enkripsi dan dekripsi hanya terjadi di browser pengguna**. Server API dan database hanya menyimpan _blob_ terenkripsi (`AES-256-GCM`), parameter KDF publik (`salt`, parameter Argon2id), serta _hash_ dari kunci autentikasi (`scrypt` atas `K_auth`) — sehingga server tidak pernah mengetahui _master password_ maupun isi vault.

---

## Arsitektur Monorepo

```text
Aegis/
├── apps/
│   ├── web/              # Next.js 15 (App Router) + TypeScript strict + Tailwind CSS + Web Crypto + hash-wasm
│   │   └── e2e/          # Playwright E2E test alur utama
│   └── api/              # Fastify + TypeScript strict + Zod + sql.js (SQLite WASM)
├── packages/
│   └── shared/           # Tipe envelope terenkripsi, KDF params, dan konstanta versi
└── docs/
    ├── threat-model.md   # Analisis aset, aktor ancaman, mitigasi, dan batasan jujur
    └── crypto-design.md  # Spesifikasi hierarki kunci, format v1, dan alur kripto
```

---

## Alur Kriptografi (Zero-Knowledge)

Seluruh primitif kripto menggunakan standar industri (**Web Crypto API** dan **Argon2id WebAssembly** via `hash-wasm`). Tidak ada primitif kripto buatan sendiri.

```mermaid
flowchart TD
    MP["Master Password (hanya di memori browser)"] --> A2["Argon2id (hash-wasm, salt 16B acak)"]
    A2 --> IKM["IKM (256-bit, di-zeroize setelah HKDF)"]
    IKM -->|"HKDF-SHA-256 ('aegis:vault-enc:v1')"| KENC["K_enc (AES-256-GCM CryptoKey, non-extractable)"]
    IKM -->|"HKDF-SHA-256 ('aegis:auth:v1')"| KAUTH["K_auth (256-bit, base64url)"]

    KENC -->|"Enkripsi/Dekripsi di Browser (IV 96-bit acak unik + AAD)"| BLOB["EncryptedVaultEnvelopeV1"]
    BLOB -->|"PUT /vault (HTTPS)"| API["Server API"]
    KAUTH -->|"POST /auth/login (HTTPS)"| API
    API -->|"Re-hash dengan scrypt + salt server"| DB[("SQLite Database")]
```

1. **Derivasi Kunci**: Browser menurunkan `IKM` menggunakan **Argon2id** (`m=65536 KiB, t=3, p=1`), lalu menurunkannya melalui **HKDF-SHA-256** menjadi dua kunci independen:
   - `K_enc`: `CryptoKey` AES-GCM 256-bit (`extractable: false`) yang **tetap di memori browser**.
   - `K_auth`: dikirim ke server melalui HTTPS/TLS dan di-hash ulang dengan `scrypt` sebelum disimpan.
2. **Enkripsi Vault**: Seluruh entri vault dienkripsi menjadi satu _envelope_ berversi (`version: 1`) menggunakan **AES-256-GCM** dengan IV acak 96-bit baru setiap kali penyimpanan dan AAD untuk integritas konteks.
3. **Manajemen Memori**: Kunci enkripsi **tidak pernah** disimpan di `localStorage`, `sessionStorage`, atau `IndexedDB`. Kunci dibuang saat kunci manual, _idle auto-lock_, atau tutup tab (`pagehide`).

---

## Ringkasan Threat Model

Dokumen lengkap tersedia di [docs/threat-model.md](docs/threat-model.md) dan [docs/crypto-design.md](docs/crypto-design.md).

- **Dilindungi dari:** Kebocoran database server, upaya admin/server membaca isi vault, serangan _brute-force_ offline (Argon2id), _cipher tampering_ (AES-GCM tag + AAD), _brute-force_ login online (_rate limiting_ + _temporary lockout_ 5x gagal), pencurian cookie sesi (`HttpOnly` + `SameSite=Strict`), dan kebocoran password saat cek _breach_ (_k-anonymity_ hanya mengirim 5 karakter hex awal SHA-1).
- **TIDAK Dilindungi (Batasan Jujur):**
  - Perangkat atau browser yang sudah terinfeksi _malware_ / _keylogger_ / ekstensi berbahaya.
  - Server aplikasi yang disusupi dan mengirimkan kode JavaScript berbahaya ke browser.
  - **Lupa Master Password** → data tidak dapat dipulihkan secara permanen karena tidak ada _backdoor_ atau _recovery key_ di server.
  - Kebocoran metadata operasional di server (email, waktu login, perkiraan jumlah entri dari ukuran _blob_).

---

## Fitur Utama

1. Registrasi dan login _zero-knowledge_ (Argon2id + HKDF di browser).
2. Vault terenkripsi: tambah, ubah, hapus, pencarian real-time sisi klien, dan filter tag.
3. Generator password & passphrase CSPRNG (`crypto.getRandomValues` + _rejection sampling_) dan indikator kekuatan lokal.
4. Peringatan password ganda (dihitung lokal) dan cek kebocoran _k-anonymity_ (HIBP Range API, hanya 5 karakter awal SHA-1).
5. Salin ke clipboard dengan pengosongan otomatis (20 detik), _idle auto-lock_, dan tombol kunci manual.
6. Ganti _master password_ (enkripsi ulang vault), ekspor/impor cadangan terenkripsi (`aegis-backup-v1`), log sesi aktif, dan logout semua perangkat.
7. Header keamanan (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`), dark/light mode, responsif, dan aksesibel.

---

## Menjalankan Secara Lokal

### 1. Konfigurasi Environment

Salin `.env.example` menjadi `.env`:

```bash
cp .env.example .env
```

### 2. Instalasi & Seed Data Demo

```bash
npm install
npm run db:seed -w @aegis/api
```

### 3. Menjalankan Aplikasi (Dev)

```bash
npm run dev
```

- Web App: `http://localhost:3000`
- API Server: `http://127.0.0.1:4000`

### 4. Pengujian & Kualitas Kode

```bash
npm run lint
npm run typecheck
npm run format:check
npm test          # Unit & integration tests (Vitest: crypto test vectors, DB, API, security audit)
npm run build     # Build seluruh workspace
npm run test:e2e  # Playwright E2E (membutuhkan build terlebih dahulu)
```

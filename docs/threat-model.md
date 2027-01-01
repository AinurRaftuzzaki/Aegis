# Aegis Threat Model

> **Disclaimer Edukatif:** Aegis adalah proyek portofolio dan pembelajaran untuk mendemonstrasikan arsitektur _zero-knowledge_ pada aplikasi web. Proyek ini **belum diaudit keamanannya secara profesional** dan **tidak boleh digunakan untuk menyimpan kredensial penting atau sensitif**.

## 1. Ringkasan Sistem & Tujuan Keamanan

Aegis adalah _password manager_ berbasis web dengan model **zero-knowledge**: seluruh operasi enkripsi dan dekripsi data sensitif (_vault_ kredensial) dilakukan secara eksklusif di browser pengguna. Server hanya bertindak sebagai penyimpan _blob_ terenkripsi, parameter KDF publik, dan _hash_ dari kunci autentikasi.

Tujuan keamanan utama:

1. **Kerahasiaan (Confidentiality):** Server, administrator database, maupun pihak ketiga yang membaca penyimpanan server tidak dapat membaca isi vault atau mengetahui _master password_ pengguna.
2. **Integritas & Autentisitas (Integrity & Authenticity):** Modifikasi tidak sah terhadap _ciphertext_ vault di server atau saat transit harus terdeteksi dan ditolak oleh klien sebelum dekripsi digunakan.
3. **Pemisahan Kunci (Key Separation):** Kunci yang digunakan untuk autentikasi ke server tidak boleh bisa digunakan untuk mendekripsi vault, dan sebaliknya.
4. **Minimasi Jejak Memori (Minimal Key Exposure):** Kunci enkripsi hanya hidup di memori browser saat vault terbuka dan tidak pernah ditulis ke `localStorage`, `sessionStorage`, `IndexedDB`, atau cookie.

---

## 2. Aset yang Dilindungi

| Aset                               | Lokasi                                      | Sensitivitas | Perlindungan                                                                           |
| :--------------------------------- | :------------------------------------------ | :----------- | :------------------------------------------------------------------------------------- |
| **Master Password**                | Input pengguna (memori sementara)           | Kritis       | Tidak pernah dikirim ke server, tidak disimpan, tidak di-log.                          |
| **IKM (Hasil Argon2id)**           | Memori browser (sementara)                  | Kritis       | Langsung diturunkan menjadi `K_enc` & `K_auth` via HKDF, lalu di-zeroize (`fill(0)`).  |
| **Kunci Enkripsi Vault (`K_enc`)** | Memori browser (saat terbuka)               | Kritis       | `CryptoKey` AES-GCM non-extractable; dibuang saat lock, idle timeout, atau tutup tab.  |
| **Kunci Autentikasi (`K_auth`)**   | Memori saat auth → dikirim via TLS → server | Tinggi       | Di-hash ulang di server sebelum disimpan; tidak bisa menurunkan `K_enc`.               |
| **Plaintext Vault Entries**        | Memori browser (saat terbuka)               | Kritis       | Dienkripsi dengan AES-256-GCM (IV unik) sebelum dikirim ke server.                     |
| **Session Token**                  | Cookie `HttpOnly`                           | Tinggi       | `HttpOnly`, `SameSite=Strict`, `Secure` (production), dapat direvokasi per/semua sesi. |

---

## 3. Batas Kepercayaan (Trust Boundaries)

```text
+-------------------------------------------------------------------+
|  TRUSTED ZONE (Selama Perangkat & Browser Tidak Terkompromi)      |
|  - Input Master Password                                          |
|  - WebAssembly Argon2id + Web Crypto API (HKDF, AES-GCM)          |
|  - Memori aplikasi saat vault terbuka                             |
+---------------------------------+---------------------------------+
                                  |
                     TLS / HTTPS (K_auth, Ciphertext, KDF Params)
                                  v
+-------------------------------------------------------------------+
|  UNTRUSTED STORAGE ZONE (Server API & Database)                   |
|  - Tidak dipercaya untuk kerahasiaan plaintext vault              |
|  - Dipercaya untuk autentikasi sesi, rate limiting, & ketersediaan |
+-------------------------------------------------------------------+
                                  |
                     HTTPS (Hanya 5-char SHA-1 prefix)
                                  v
+-------------------------------------------------------------------+
|  EXTERNAL SERVICE (HIBP Pwned Passwords API - k-anonymity)        |
|  - Hanya menerima 5 karakter hex awal hash SHA-1 password         |
+-------------------------------------------------------------------+
```

---

## 4. Aktor Ancaman (Threat Actors)

1. **Penyerang Jaringan (Network Attacker):** Mencoba menyadap atau memodifikasi trafik antara browser dan server.
2. **Server / Admin Database Berbahaya atau Terkompromi (Untrusted Server / DB Leak):** Memiliki akses baca/tulis penuh ke database (tabel pengguna, parameter KDF, `K_auth` hash, dan _blob_ vault terenkripsi).
3. **Penyerang Brute-Force / Credential Stuffing:** Mencoba menebak login atau memecahkan vault secara offline dari kebocoran database.
4. **Penyerang Web (XSS / CSRF / Clickjacking):** Mencoba mencuri cookie sesi, menyisipkan skrip berbahaya, atau memicu aksi tanpa izin pengguna.
5. **Pengguna Fisik / Perangkat Bersama (Local / Shoulder-Surfing):** Mengakses browser yang ditinggalkan terbuka atau membaca clipboard setelah pengguna menyalin password.

---

## 5. Apa yang DILINDUNGI dan Mitigasinya

| Ancaman                                                             | Mitigasi di Aegis                                                                                                                                                                       |
| :------------------------------------------------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Kebocoran database server**                                       | Server hanya menyimpan `K_auth` yang sudah di-hash ulang + ciphertext AES-256-GCM. Penyerang tidak mendapat _plaintext_ vault maupun _master password_.                                 |
| **Serangan brute-force offline pada ciphertext**                    | Kunci diturunkan dengan **Argon2id** (memori-hard, parameter tercatat, salt acak 128-bit per pengguna) sehingga mahal untuk GPU/ASIC.                                                   |
| **Server mencoba menggunakan kredensial login untuk membuka vault** | Pemisahan kunci via **HKDF-SHA-256** dengan `info` berbeda (`aegis:vault-enc:v1` vs `aegis:auth:v1`). `K_auth` tidak dapat membalikkan `IKM` atau menurunkan `K_enc`.                   |
| **Manipulasi atau pemalsuan ciphertext di server**                  | **AES-256-GCM** menyediakan enkripsi terautentikasi (_authentication tag_ 128-bit) dengan **AAD** yang mengikat versi format dan konteks vault.                                         |
| **Reuse IV pada AES-GCM**                                           | Setiap enkripsi vault atau backup menghasilkan **IV acak 96-bit baru** melalui `crypto.getRandomValues`.                                                                                |
| **Brute-force login online**                                        | Rate limiting ketat pada endpoint auth, penguncian sementara (_temporary lockout_), dan validasi skema input dengan Zod.                                                                |
| **Pencurian sesi via XSS / CSRF**                                   | Cookie `HttpOnly` + `SameSite=Strict`, header keamanan (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`), serta tanpa penyimpanan kunci di `localStorage`.       |
| **Perangkat ditinggal terbuka / clipboard tertinggal**              | Auto-lock saat _idle_, tombol kunci manual yang membuang referensi `K_enc` dan state plaintext dari memori, serta auto-clear clipboard setelah beberapa detik.                          |
| **Kebocoran password saat cek breach**                              | Menggunakan model **k-anonymity**: browser menghitung SHA-1 secara lokal dan hanya mengirim **5 karakter hex pertama** ke layanan eksternal; pencocokan sisa hash dilakukan di browser. |

---

## 6. Apa yang TIDAK DILINDUNGI (Out of Scope & Risiko Residual)

Kejujuran mengenai keterbatasan arsitektur adalah bagian penting dari threat model ini:

1. **Browser atau Sistem Operasi yang Sudah Terinfeksi (Compromised Endpoint):**
   Jika perangkat pengguna memiliki _keylogger_, _malware_, atau ekstensi browser berbahaya dengan izin membaca DOM/memori, penyerang dapat menangkap _master password_ atau _plaintext_ saat vault terbuka.
2. **Server yang Dimodifikasi untuk Mengirim JavaScript Berbahaya (Malicious Web Delivery):**
   Karena Aegis adalah aplikasi web, jika server aplikasi sepenuhnya dikuasai penyerang aktif, server dapat mengirimkan kode JavaScript palsu yang mencuri _master password_ saat pengguna mengetikkannya. (Mitigasi penuh membutuhkan klien desktop/ekstensi bertanda tangan atau Subresource Integrity statis, di luar cakupan proyek edukatif ini.)
3. **Lupa Master Password:**
   Karena menganut _zero-knowledge_, server tidak memiliki salinan kunci maupun mekanisme _reset_ master password. **Jika pengguna lupa master password, seluruh data vault tidak dapat dipulihkan secara permanen.**
4. **Kebocoran Metadata di Server:**
   Server tetap mengetahui metadata operasional seperti email akun, waktu registrasi/login, alamat IP/User-Agent pada log sesi, ukuran _blob_ terenkripsi (yang secara kasar mencerminkan jumlah entri), serta waktu pembaruan terakhir.
5. **Master Password yang Lemah:**
   Argon2id memperlambat serangan, tetapi jika pengguna memilih _master password_ yang sangat pendek atau umum (mis. `"123456"`), serangan kamus tetap berisiko berhasil.
6. **Aplikasi Lain yang Membaca Clipboard Sebelum Timer Habis:**
   Pada sistem operasi desktop, aplikasi lain atau _clipboard history_ OS dapat membaca password yang disalin sebelum timer pengosongan otomatis berjalan.

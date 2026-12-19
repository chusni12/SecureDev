# ScrDev Senior Auditor Decision Playbook

Panduan pengambilan keputusan audit keamanan universal ini dirancang agar **AI model mana pun** (termasuk model ringan/lama) maupun engineer manusia dapat menjalankan audit mendalam (*deep audit*) dengan standar auditor keamanan senior—tidak berhenti di permukaan dan tidak asal menyimpulkan *"sudah aman"*.

Playbook ini disuntikkan otomatis oleh **ScrDev v2.3.0+** ke dalam prompt Deep-Audit (`scrdev scan <path> --prompt` / menu `[3]`) dan dapat digunakan langsung sebagai instruksi tambahan untuk AI coding agent.

---

## 6 Langkah Pengambilan Keputusan Auditor Senior

### 1. Cross-Layer Trace (Jangan Pernah Berhenti di Frontend)
- **Aturan:** Jangan pernah menyatakan sebuah fitur aman hanya karena tombol UI menyembunyikannya atau validasi ada di frontend.
- **Tindakan wajib:** Setiap panggilan mutasi/baca sensitif di client:
  - Supabase/PostgREST: `.from('table')`, `.rpc('fn')`, `functions.invoke('edge')`
  - REST/GraphQL/RPC: `fetch('/api/...')`, `axios.*`, `trpc.*`
  - Firebase/Mongo/ORM: `db.collection(...)`, `prisma.*`, `drizzle.*`, `mongoose.*`
  **WAJIB ditelusuri sampai ke definisi backend, migrasi SQL, RLS/Firestore rules, atau handler API aktualnya.**

### 2. Mental Fuzzing Batas Kepercayaan Client (Trust Boundary)
- **Aturan:** Anggap penyerang **tidak menggunakan UI Anda**, melainkan mengirim request langsung via `curl` / PostgREST / WebSocket dengan JWT sah milik akun biasa.
- **Uji mental setiap parameter dari client:**
  - Harga/biaya/kuota: `price`, `amount`, `kuas_amount`, `fee`, `admin_fee`, `discount`, `saved_fiat`, `quantity`, `duration` → *Apa yang terjadi jika diisi `0`, `-9999999`, `NaN`, atau `99999999`?*
  - Identitas/otorisasi: `user_id`, `buyer_id`, `seller_id`, `owner_id`, `role`, `is_admin`, `status`, `is_verified` → *Apa yang terjadi jika diisi UUID user lain atau langsung di-set `'completed'`/`'approved'`/`'purchased'`?*
  - Metadata akun & sesi anonim: `raw_user_meta_data` (dapat diubah bebas oleh user via `auth.signUp`/`updateUser`), `guestId` (bisa dirotasi tiap request untuk bypass rate limit/kuota).
- **Keputusan:** Jika server tidak menghitung ulang nilai finansial dari DB atau mempercayai flag otorisasi dari client, klasifikasikan sebagai **CRITICAL**.

### 3. Policy OR-Trap & Imutabilitas Kolom (Audit Kronologis Penuh)
- **Policy OR-Trap (PostgreSQL RLS & Firestore/Storage Rules):**
  - Di PostgreSQL, seluruh policy `PERMISSIVE` digabung dengan operator **OR**.
  - **Satu saja policy lama yang permisif dan lupa di-`DROP`** (misalnya `"Public can view active..."` atau `"Users can submit..."`) akan langsung melumpuhkan policy baru yang sudah ketat!
  - **Tindakan:** Selalu telusuri **semua file migrasi dari awal sampai akhir secara kronologis** untuk memastikan tidak ada policy warisan atau *function overload* lama (beda jumlah parameter) yang masih aktif.
- **Imutabilitas Kolom pada `FOR INSERT` / `FOR UPDATE`:**
  - Policy `USING (auth.uid() = user_id)` pada tabel finansial/order/escrow/submission/subscription/status **TIDAK** membatasi kolom apa saja yang boleh diubah user!
  - Tanpa `WITH CHECK` ketat atau trigger `BEFORE INSERT/UPDATE` (yang memeriksa `current_user IN ('authenticated', 'anon')`), user pemilik baris bisa mengubah `status = 'paid'`, `price = 0`, `is_approved = true`, `is_pinned = true`, atau `admin_fee = 0` langsung via API.

### 4. Concurrency & Atomicity (Anti Race Condition / Double-Spend)
- **Aturan:** Pola *read-then-write* (baca saldo/kuota → cek di JS/SQL → update di query terpisah) selalu rentan **TOCTOU / Double-Spend** saat 5–10 request dikirim paralel dalam 10ms.
- **Tindakan wajib:**
  - Operasi saldo/wallet/poin/kuota/stok/gacha/withdrawal: wajib gunakan **`SELECT ... FOR UPDATE`** (row lock) atau **atomic conditional update**:
    ```sql
    UPDATE profiles
       SET balance = balance - p_amount
     WHERE id = v_user_id
       AND balance >= p_amount
    RETURNING balance;
    ```
  - Tambahkan constraint DB permanen (`CHECK (balance >= 0)`, `CHECK (admin_fee >= 0)`).
  - Untuk OTP attempt counter, voucher claim, webhook idempotency, atau pengiriman alert: lakukan **atomic claim / increment di DB sebelum** mengeksekusi aksi sampingan (HTTP/email/payout).

### 5. Keselarasan Path Upload vs Download & Larangan Fallback Publik
- **Aturan:** Banyak kebocoran file privat terjadi bukan karena tidak ada otorisasi, melainkan karena **pola path saat upload tidak cocok dengan regex otorisasi saat download/signed-URL** (misalnya upload menulis `_content_1_`, tetapi guard download hanya mencocokkan `exclusive-content/`).
- **Tindakan wajib:**
  1. Cocokkan persis seluruh prefix/pola key antara kode upload, endpoint signed-read, dan aturan bucket (R2/S3/Supabase Storage/Firebase Storage).
  2. Pastikan frontend/hook **tidak pernah fallback ke URL CDN/publik** ketika endpoint privat mengembalikan `401`/`403`.
  3. Pastikan endpoint upload memvalidasi ekstensi + MIME allowlist (blokir `.html`, `.svg`, `.js`, `.php`, executable), menolak path traversal (`../`), dan membatasi ukuran file.

### 6. Disiplin Perbaikan Zero-Regression & Verifikasi
- **Klasifikasi tegas:**
  - **CRITICAL:** Pencurian/manipulasi uang/saldo, bypass paywall/auth/OTP, akses/ubah data akun lain (IDOR), RCE/SQLi/NoSQLi/XSS tersimpan, kebocoran kredensial aktif.
  - **WARNING:** Race condition, missing rate limit, fallback lemah, weak PRNG (`Math.random()` untuk rahasia), header keamanan kurang, JSON-LD tidak di-escape.
  - **INFO / Tidak Dapat Diverifikasi:** Area runtime/cloud/Git history yang tidak dapat diakses AI — wajib dilaporkan jujur ke user agar dicek manual.
- **Zero-Regression:**
  - Pertahankan nama fungsi, signature parameter RPC, dan kontrak response UI eksisting sebisa mungkin; pasang validasi & penghitungan ulang di sisi server/trigger.
  - Migrasi SQL wajib idempoten: `DROP POLICY IF EXISTS`, `CREATE OR REPLACE FUNCTION`, `SET search_path = public, pg_temp`, `REVOKE ALL ON FUNCTION ... FROM PUBLIC, anon`.
  - Setelah perbaikan, **wajib verifikasi ulang**:
    ```powershell
    scrdev scan "<path-proyek>" --strict
    ```
    plus jalankan typecheck/test/build proyek target.

---

## Ringkasan Pola Celah Paling Sering Lolos di Audit AI Biasa

| # | Pola Celah | Dampak | Solusi Standar |
| :-: | :--- | :--- | :--- |
| 1 | `raw_user_meta_data->>'is_verified'` / `'role'` di trigger auth | Bypass OTP / eskalasi admin | Gunakan `raw_app_meta_data` atau kolom server-verified (`email_confirmed_at`) |
| 2 | Policy lama lupa di-`DROP` (PostgreSQL OR-Trap) | Bypass total RLS/paywall | Audit kronologis seluruh migrasi & `DROP POLICY IF EXISTS` policy warisan |
| 3 | `CREATE OR REPLACE FUNCTION` beda jumlah argumen | Overload lama tanpa auth tetap hidup | `DROP FUNCTION IF EXISTS` semua signature lama yang tidak dipakai |
| 4 | RPC menerima `p_amount=0` / `p_fee` / `p_saved_fiat` dari client | Belanja gratis / cetak saldo | Hitung harga/fee di server dari DB & tolak nilai `<= 0` |
| 5 | Pengurangan saldo tanpa `FOR UPDATE` / `WHERE balance >=` | Double-spend / saldo negatif | Tambah `FOR UPDATE` / atomic `WHERE` + `CHECK (balance >= 0)` |
| 6 | Trigger `SECURITY DEFINER` cek `auth.uid()` tanpa `current_user` | Memblokir RPC/webhook sah | Gunakan `SECURITY INVOKER` + cek `current_user IN ('authenticated', 'anon')` |
| 7 | JSON-LD `<script type="application/ld+json">{JSON.stringify(x)}</script>` | Stored XSS via `</script>` | Escape `<`, `>`, `&` menjadi `\u003c`, `\u003e`, `\u0026` |
| 8 | `Math.random()` untuk password / token / secret | Kredensial bisa ditebak | Gunakan `crypto.getRandomValues` / `crypto.randomBytes` |
| 9 | Prefix upload vs download signed-URL tidak sinkron | Bypass paywall konten privat | Samakan prefix/regex + hapus fallback ke URL CDN publik saat `403` |
| 10 | Raw SQL / ILIKE / NoSQL operator dari input user | SQLi / NoSQLi / wildcard DoS | Parameterized query, escape `%`/`_`, dan validasi skema ketat (Zod) |
| 11 | `fetch(\`.../orders/\${orderId}\`)` tanpa regex/`encodeURIComponent` | Replay infinite credit (`ID?r=1` / `0xhash&x=1`) | Validasi regex ketat + `encodeURIComponent` + kunci idempotensi pada ID kanonik dari respons provider |
| 12 | Webhook out-of-order tanpa `.eq('status', 'pending')` & `fraud_status` | Downgrade `completed->pending` (double credit) / lolos FDS `challenge` | Guard transisi hanya dari `pending` + wajib `fraud_status === 'accept'` saat `capture` |
| 13 | Secret/API key fail-open (`if (!key) return { ok: true }`) | Endpoint privat terbuka publik saat env kosong | Wajib fail-closed (`500`/`401`) ketika secret tidak terkonfigurasi |
| 14 | `createClient(url, serviceKey, { global: { headers: { Authorization } } })` | Menurunkan client admin menjadi role `authenticated` | Pisahkan `authClient` (ANON) dari `supabaseAdmin` (`service_role` murni) |
| 15 | SDK deprecated / runtime EOL (`@google/generative-ai`, `std@0.168`, `node:18`) | CVE tak ditambal & breaking API | Cek via `scrdev detect` / `scrdev scan` dan migrasi bertahap ke rilis aktif LTS |
| 16 | Cloudflare Worker R2 CDN proxy tanpa blocklist prefix privat / `nosniff` + CSP | Kebocoran file berbayar (`deliverables/`, `private/`) & Stored XSS via HTML/SVG | Blokir prefix privat + path traversal (`..`, `%2e`), setel `nosniff`, CSP `sandbox`, dan `Content-Disposition: attachment` untuk konten aktif |
| 17 | Tabel `system_settings` / `webhook_secrets` punya policy `FOR SELECT USING (true)` | Anon/user mencuri secret webhook internal & API config | Drop policy publik; simpan secret di Vault/server-only table (`service_role` / `is_admin`) |
| 18 | Moderator/staff bisa `UPDATE` `pending_users` atau approve role tanpa allowlist | Escalation Moderator → Admin | Kunci `WITH CHECK (role IN (...))` di RLS dan allowlist role non-admin di Edge Function |
| 19 | `.from('user_roles').select(...).single()` tanpa `.eq('role', ...)` | Error `PGRST116` pada admin multi-role (lockout / auth bypass) | Ambil array role lalu cek `.some(...)`, atau filter spesifik `.in('role', [...])` |
| 20 | SSR API route `fetch(db.cover_url)` langsung tanpa allowlist host / timeout | SSRF ke metadata cloud (`169.254.169.254`) / leak konten privat | Parse dengan `new URL()`, wajibkan `https:` + host allowlist + `AbortSignal.timeout()` + cek `is_published`/`active` |
| 21 | Trigger SQL menanam `'Bearer eyJ...'` atau mengubah rumus payout tanpa cek double-tax | Bocoran/error JWT permanen di SQL; salah potong komisi 2x | Muat kunci dari `vault.decrypted_secrets`, bungkus `EXCEPTION WHEN OTHERS`, dan audit ulang matematika escrow/fee di setiap perubahan migrasi |
| 22 | `storage.objects` policy memakai `OR owner_id = auth.uid()::text` atau bucket privat `public = true` | Isolasi folder upload batal (hijack/overwrite folder korban); `/object/public/` bypass total SELECT RLS | Hapus `OR owner_id = ...`, wajibkan segmen path `foldername[1] = auth.uid()`, dan set `storage.buckets.public = false` untuk bucket privat |
| 23 | `auth.getClaims()` tanpa cek `claims.sub` / `role === 'authenticated'`, atau auth dibungkus `if (url && key)` tanpa `else` | Bypass total autentikasi pakai `SUPABASE_ANON_KEY` atau saat env kosong | Gunakan `auth.getUser(token)` dan guard fail-closed di awal handler (`if (!url || !key) return 500`) |
| 24 | SSRF `fetch()` memakai `redirect: 'follow'` (default) & `decodeURIComponent` ke S3/R2 key | Redirect 302 lolos ke `169.254.169.254`/internal; `..%2F` menimpa objek R2 user lain | Set `redirect: 'manual'`/`'error'` + re-validasi setiap hop; jangan pernah masukkan `decodeURIComponent()` ke key objek |
| 25 | Migrasi state guest → akun OAuth/login melewati jalur bypass validator/anti-cheat | Pemain/user bisa menyelundupkan payload curang (saldo/save/skor palsu) ke akun cloud saat login | Jalankan validator integritas & anti-cheat server (`validateSaveIntegrity` / cek katalog) yang SAMA persis pada jalur migrasi guest → akun |
| 26 | Cloudflare D1 / SQLite klaim order/reward dalam 2 query terpisah tanpa transaksi (`db.batch`) | Gagal di tengah jalan membakar order `claimed` tanpa memberi reward atau merusak konsistensi | Bungkus klaim & kredit reward dalam 1 transaksi atomik (`env.DB.batch([...])` atau PostgreSQL RPC `FOR UPDATE`) |
| 27 | Endpoint status/polling hanya membaca `session.sub` tanpa cek sesi aktif & halaman HTML tanpa CSP/`X-Frame-Options` | Sesi tercabut masih bisa mengakses endpoint; risiko clickjacking/XSS di SPA hosting | Validasi sesi aktif terhadap store/revocation list dan pasang header `Content-Security-Policy`, `X-Frame-Options`, `Strict-Transport-Security` di `_headers`/`vercel.json` |

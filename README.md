# ScrDev

**ScrDev** ([github.com/chusni12/SecureDev](https://github.com/chusni12/SecureDev)) adalah alat audit keamanan statis, *live verification*, dan *pre-flight scanner* universal lintas database, cloud, dan web stack. Core scanner berjalan ringan hanya dengan **Node.js built-ins** (tanpa dependensi eksternal di runtime inti; opsional memanfaatkan `typescript` Compiler API untuk *AST Dataflow Taint Engine*).

Dilengkapi **Auto-Stack Detection**, ScrDev otomatis mengenali database, ORM, platform cloud, dan framework yang dipakai proyek Anda sehingga hanya menjalankan aturan yang relevan dengan *false positive* minimal.

<!-- Tips: Tambahkan screenshot CLI atau Web Dashboard di sini setelah rilis agar pengunjung langsung melihat tampilannya.
![ScrDev CLI Preview](./docs/preview-cli.png)
-->

## Fitur Utama (v3.0.1)

* **Multi-Stack Static Audit:** Cakupan 9 ekosistem (Supabase/PostgreSQL, MongoDB, Cloudflare, Firebase, SQL/ORM, Redis, AWS/Docker/Terraform, Web SAST, hingga CVE & *Stack Freshness*).
* **AST Dataflow Taint Engine:** Melacak aliran input request berbahaya ke *sink* kritis (`exec`, `eval`, `fetch` SSRF, *filesystem traversal*) menggunakan `typescript` Compiler API.
* **Live Read-Only DAST & Cloud Drift Verifier:** Verifikasi *security headers*, CORS, eksposur `/.env`/`.git`, serta konfigurasi cloud lewat `scrdev verify`.
* **Compliance, SBOM & Audit Trail:** Ekspor **CycloneDX v1.5 SBOM** (`scrdev sbom`), **Endpoint Security Matrix (`CWE-778`)**, Git History Secret Scanner, CI/CD GitHub Actions Audit, serta output `--sarif` yang dipetakan ke **OWASP ASVS, OWASP API Top 10, NIST SSDF, ISO 27001, dan BSSN**.
* **AI-Ready Workflow:** Mendukung **MCP Server** (`scrdev mcp`) dan generator **AI Auto-Fix + Deep-Audit Prompt** multi-part (`--prompt`) untuk meminimalkan halusinasi AI pada repo besar.

## Cakupan Keamanan Multi-Database & Stack

| Lapisan / Ekosistem | Sorotan Pemeriksaan Otomatis |
| :--- | :--- |
| **Supabase & PostgreSQL** | RLS aktif/nonaktif, policy `USING (true)`/`WITH CHECK (true)`, `storage.buckets` privat berstatus publik, `SECURITY DEFINER`, *race condition* saldo (`FOR UPDATE`), BOLA/IDOR, Edge Function `verify_jwt` |
| **MongoDB & Mongoose** | NoSQL Injection (`$where`/`$function`), input request langsung ke query, `$regex` ReDoS, TLS nonaktif, kebocoran URI `mongodb+srv://` |
| **Cloudflare (Workers, D1, KV, R2)** | Secret plaintext di `wrangler.toml`/`.dev.vars`, **D1 SQL Injection** tanpa `.bind()`, R2 path traversal, proxy R2 tanpa blocklist prefix privat |
| **Firebase (Firestore, RTDB, Storage)** | Rule terbuka (`if true` / `.read`/`.write: true`), potensi IDOR tanpa cek `request.auth.uid`, kebocoran file Admin Service Account JSON |
| **SQL & ORM** *(Prisma, Drizzle, TypeORM, Sequelize, Knex, MySQL, SQLite, Turso, Neon, PlanetScale)* | `$queryRawUnsafe`, `sql.raw()` interpolasi, template literal SQLi, hardcoded URL di `schema.prisma`, `synchronize: true`, `sslmode=disable` |
| **Redis & Upstash** | Koneksi remote plaintext `redis://` (tanpa TLS `rediss://`), URI tanpa password, perintah destruktif (`flushall`/`flushdb`), Lua injection di `redis.eval()` |
| **AWS, Docker & Terraform** | S3 ACL publik, IAM wildcard (`Allow * on *`), DynamoDB expression injection, port DB `0.0.0.0`, `POSTGRES_HOST_AUTH_METHOD=trust`, container `root` |
| **Universal Secrets, Auth & Web SAST** | 17+ pola kredensial (AWS, OpenAI, Stripe, Midtrans, Xendit, dll.), bocoran env publik (`VITE_`/`NEXT_PUBLIC_`), JWT & auth bypass, SSRF, open redirect, CORS `*` + credentials, XSS & inspeksi bundle |
| **Dependencies, Stack Freshness & Git** | Audit CVE (`npm`, `pnpm`, `yarn`, `bun`), deteksi SDK/runtime/Docker base image EOL & deprecated, `.gitignore` hygiene, build check & status Git |

<details>
<summary><strong>Lihat daftar lengkap seluruh aturan & pemetaan CWE</strong></summary>

* **Supabase & PostgreSQL:** RLS aktif/nonaktif, policy `USING (true)` / `WITH CHECK (true)` berbahaya (termasuk `system_settings`/`webhook_secrets`/`pending_users` public read), deteksi `storage.buckets` privat berstatus `public = true` (`CWE-200`), policy `storage.objects` dengan `OR owner_id = auth.uid()` yang melumpuhkan isolasi folder & policy anon terbalik (`CWE-284`), eskalasi role moderator ke admin tanpa `WITH CHECK` (`CWE-269`), hardcoded `Bearer <jwt>` di fungsi/trigger SQL (`CWE-798`), `SECURITY DEFINER` tanpa `SET search_path`, unrevoked privileged RPC, `raw_user_meta_data` auth/role bypass, *race condition* saldo tanpa `FOR UPDATE`, manipulasi saldo lewat harga/nominal negatif (`CWE-20`), BOLA/IDOR `p_user_id` tanpa `auth.uid()` (`CWE-639`), deteksi *function overload* ganda aktif, trigger trap, regresi kolom terhapus (`42703`), Edge Function webhook & `INTERNAL_API_KEY` `verify_jwt` mismatch, validasi JWT Anon/Service Role.
* **MongoDB & Mongoose:** NoSQL Injection (`$where`, `$function`, `$accumulator`), input `req.body`/`req.query`/`req.params` langsung ke query, `$regex` ReDoS, TLS dimatikan (`tls=false`), `strictQuery: false` / `strict: false`, kebocoran URI `mongodb+srv://`.
* **Cloudflare (Workers, D1, KV, R2):** Secret plaintext di `[vars]` pada `wrangler.toml`/`wrangler.jsonc`, `.dev.vars` terlacak Git, D1 SQL Injection (`.prepare(\`...\${x}\`)` tanpa `.bind()`), R2 key path traversal, Worker proxy R2 publik tanpa blocklist prefix privat (`CWE-284`), CDN proxy tanpa `nosniff` + CSP `sandbox` (`CWE-79`).
* **Firebase (Firestore, RTDB, Storage):** `firestore.rules` & `storage.rules` (`allow ...: if true`, rule test-mode kedaluwarsa/terbuka, potensi IDOR tanpa cek `request.auth.uid`), `database.rules.json` (`.read`/`.write: true`), kebocoran file Admin Service Account JSON.
* **SQL & ORM:** `$queryRawUnsafe` / `$executeRawUnsafe`, `sql.raw()` interpolasi, template literal SQLi di `.query()`/`.execute()`, `prisma/schema.prisma` hardcoded URL, TypeORM `synchronize: true`, `sslmode=disable` / `rejectUnauthorized: false`.
* **Redis & Upstash:** Koneksi remote plaintext `redis://` (tanpa TLS `rediss://`), URI tanpa password, perintah destruktif (`flushall`/`flushdb`), Lua script injection di `redis.eval()`.
* **AWS (S3, DynamoDB, IAM) & Docker / Terraform:** S3 ACL publik (`public-read-write`), IAM wildcard (`Allow * on *`), DynamoDB expression injection, port DB terbuka `0.0.0.0` di `docker-compose.yml`, password default / `POSTGRES_HOST_AUTH_METHOD=trust`, secret di `Dockerfile`, container berjalan sebagai `root`.
* **Universal Secrets, Auth & Web SAST:** 17+ pola kredensial (DB URI, AWS `AKIA`, GitHub PAT, OpenAI/Anthropic/Groq, Stripe/Midtrans/Xendit, SendGrid, Slack, Private Key), `.env*` terlacak Git, bocoran via prefix publik (`VITE_`, `NEXT_PUBLIC_`, `NUXT_PUBLIC_`, `PUBLIC_`, `EXPO_PUBLIC_`, `REACT_APP_`), `NODE_TLS_REJECT_UNAUTHORIZED=0`, hardcoded JWT secret, `jwt.decode()` tanpa `verify()`, kode/password admin backdoor & default fallback (`CWE-798`), bypass auth anon pada `auth.getClaims()` tanpa cek `claims.sub` (`CWE-287`), auth fail-open saat env secret kosong / `if (url && key)` tanpa `else`, override `service_role` dengan JWT user, query tabel multi-role `.single()` tanpa filter role (`PGRST116`), handler approval moderator ke admin tanpa allowlist role (`CWE-269`), SSRF server-side `fetch(dbUrl)` & redirect 3xx bypass (`CWE-918`), URL parameter pollution/replay di `fetch()` pembayaran, open redirect `/\evil.com`, CORS `*` + `credentials: true`, `eval()`, XSS tanpa DOMPurify, JSON-LD `<script>` XSS breakout, `Math.random()` untuk password/token rahasia, inspeksi bundle produksi.
* **Dependencies, Stack Freshness & Build / Git:** Audit CVE multi package manager (`npm`, `pnpm`, `yarn`, `bun`), Stack Freshness Audit (deteksi SDK deprecated seperti `@google/generative-ai`/`aws-sdk` v2, runtime/framework EOL, Docker base image EOL, pin Deno `std@0.1xx`/`supabase-js@2.3x` lawas, paket `-beta` pra-rilis, dan ketertinggalan versi major live), `.gitignore` hygiene (`.env`, `.dev.vars`), framework-aware build check, dan sinkronisasi Git remote real-time.

</details>

## Mode Penggunaan

* **Global CLI:** `scrdev`
* **Web Dashboard & REST API:** `scrdev serve`
* **MCP Stdio Server:** `scrdev mcp`
* **Programmatic Node SDK:** `runSecurityAudit`, `detectProjectStack`, `formatAutoFixPrompt`

## Instalasi & Link Global

```bash
git clone [https://github.com/chusni12/SecureDev.git](https://github.com/chusni12/SecureDev.git)
cd SecureDev
npm install
npm run build
npm link
```

## Pembaruan & Perubahan Perilaku Penting (v3.0.1)

* **Eliminasi OS Command Injection pada Scanner Git (`CWE-78`):** Seluruh eksekusi `git` sekarang memakai `execFile` dengan argumen array + validasi SHA/ref ketat tanpa interpolasi shell.
* **AST Dataflow Engine Diperkuat (Anti-Evasion & Lintas File):**
  * Komentar, literal string, dan fungsi guard kosong/pass-through atau tidak pernah dipanggil tidak lagi mematikan deteksi SSRF & Path Traversal.
  * ID temuan AST kini menyertakan path lengkap, baris, dan kolom (`<rule>-<relPath>-<line>-<col>`) agar berkas bernama sama (mis. `supabase/functions/*/index.ts`) dan multi-sink pada baris sama tidak bertabrakan. *(Perhatian: entri `.scrdevignore` yang memakai `id` AST lama perlu disesuaikan ke ID baru atau `ruleId`.)*
  * Mendukung taint lintas file pada relative import, destrukturisasi bersarang, `req.cookies`, `headers.get()`, `formData()`, serta `process.env` ke `eval`/`exec`.
* **Pengetatan `.scrdevignore` & Mode CI Ketat:**
  * Wildcard `ruleId: "*"` dan pola terlalu pendek **ditolak secara default** dengan peringatan `suppression-invalid` (hanya diizinkan bila menjalankan `--allow-wildcard-ignore`).
  * Field `reason` kini **wajib**, suppression temuan `critical` wajib menyertakan `expires: YYYY-MM-DD`, dan nilai `expires` yang tidak berformat `YYYY-MM-DD` dianggap **sudah kedaluwarsa** (`suppression-expired`).
  * Tersedia flag `--no-ignore` (abaikan seluruh `.scrdevignore`) dan `--strict-ci` (baca `.scrdevignore` hanya dari ref tepercaya `origin/main` agar PR tidak mem-bypass aturan sendiri).
* **Deteksi Ancaman Era AI & Supply Chain:** Karakter Unicode tersembunyi (Bidi/zero-width/tag), konfigurasi agent/MCP (`CLAUDE.md`, `.cursorrules`, `.mcp.json`, hook `curl | sh`, `Bash(*)`), payload terobfuskasi (`atob`/`fromCharCode`/`Buffer.from`), prompt injection pada komentar/dokumen, guard keamanan palsu/kosong, dependensi typosquat/floating/non-lockfile, serta batas `<untrusted_repo_evidence>` pada generator prompt AI (`deep-audit.ts`).
* **Pengerasan Playbook AI & Anti-Halusinasi (`2.6`):** Mendukung profil `--ai-profile full|limited|minimal`, `ATURAN INTI` di awal dan akhir tiap batch mandiri, format keluaran JSON wajib + protokol berhenti (`--resume <laporan.json>`), serta validator deterministik **`scrdev check-ai-report <laporan.json> --path <dir>`** yang memverifikasi eksistensi file/baris, kecocokan kutipan kode (`bukti`), kelengkapan cakupan hotspot, dan konsistensi kesimpulan.
* **Keamanan Dashboard Lokal (`scrdev serve`) & Prioritisasi Risiko:** Server HTTP lokal kini memvalidasi header `Host`/`Origin` (anti DNS-rebinding), mewajibkan token sesi per proses, membatasi `projectPath` dengan `--allow-path`, menyertakan `riskScore` deterministik per temuan, dan opsi `scrdev verify --rls-sandbox` (Postgres lokal via Docker).

## Batasan Scanner

ScrDev adalah scanner keamanan statis berbasis **aturan deterministik, AST intra/lintas-file, dan heuristik**. Kode yang sengaja disamarkan berat atau alur runtime kompleks lintas layanan dapat menghindari analisis statis, dan **status `PASSED` / skor `100/100` bukan jaminan bebas celah 100%**. Kelulusan akhir CI/CD harus dikombinasikan dengan *code review* serta eksekusi tes/sandbox deterministik.

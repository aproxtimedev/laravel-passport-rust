# laravel-passport

Full rewrite dari [`laravel/passport`](https://github.com/laravel/passport)
(PHP) untuk [Laravel Rust](https://laravel.com/rust/docs) 0.1.4:
OAuth2 authorization server — token endpoint, authorization code +
PKCE, device flow, scopes, clients, personal access token, bearer
guard, management API, dan console command.

Token di crate ini **opaque** (string acak) dan disimpan sebagai
**SHA-256** di database — bukan JWT, jadi tidak ada kunci enkripsi.
Grant `social` adalah tambahan di luar upstream (custom grant dari
`coderello/laravel-passport-social-grant`, dipakai aplikasi mobile
Budi: token Google/Apple diverifikasi dulu, baru Passport menerbitkan
token).

## Instalasi

```toml
[dependencies]
laravel-passport = { path = "../laravel-passport-rs" }
```

Daftarkan provider di `src/app.rs` (config, migrasi, console command):

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_passport::PassportServiceProvider);
    })
```

Daftarkan rute di group `web` (halaman authorize/device memakai
login session, jadi provider tidak bisa mendaftarkannya sendiri —
provider tidak mengenal model User aplikasi):

```rust
use laravel_passport::routes;

Application::configure()
    .with_routing(|routing, _| {
        routing.web(|route| {
            routes::oauth::<User>(route);
        });
    })
```

Daftarkan guard + penyimpanan user di `src/app.rs`:

```rust
use std::sync::Arc;
use laravel_passport::user_store::{ApiTokens, UserLoader, UserStore};

pub struct Users; // service aplikasi yang memuat model User

#[async_trait]
impl UserStore for Users { /* find_by_email / find_by_id / find_or_create_social */ }

#[async_trait]
impl UserLoader for Users {
    type User = User;
    async fn load(&self, id: i64) -> laravel::Result<Option<User>> {
        User::find(id).await
    }
}

Application::configure()
    .with_services(|services| {
        services.singleton_as(async |_| {
            Ok(Arc::new(Users) as Arc<dyn UserStore>)
        });
        services.singleton(async |_| Ok(ApiTokens::new(Arc::new(Users))));
    })
```

Lalu lindungi route dengan guard itu (pengganti `auth:passport`):

```rust
use laravel::auth::Authenticate;
use laravel_passport::user_store::ApiTokens;

route.middleware(Authenticate::via::<ApiTokens<Users>>()).group(|route| {
    route.get("/me", me);
});
```

Jalankan migrasi (`laravel migrate`) — tabel `oauth_clients`,
`oauth_auth_codes`, `oauth_access_tokens`, `oauth_refresh_tokens`,
`oauth_device_codes` dibuat oleh provider.

## Grant & endpoint

| Grant | Endpoint |
| --- | --- |
| `password` | `POST /oauth/token` (username + password, `hash::check`) |
| `client_credentials` | `POST /oauth/token` (tanpa refresh token, seperti upstream) |
| `authorization_code` + PKCE S256/plain | `POST /oauth/token` (code sekali pakai, 10 menit) |
| `refresh_token` | `POST /oauth/token` (rotasi, pasangan lama dicabut) |
| `urn:ietf:params:oauth:grant-type:device_code` | `POST /oauth/token` (polling: `authorization_pending` / `slow_down` / `expired_token`) |
| `social` (tambahan, Google/Apple) | `POST /oauth/token` (`provider` + `access_token`) |

Halaman authorize & device:

| Endpoint | Keterangan |
| --- | --- |
| `GET /oauth/authorize` | Validasi client/redirect_uri/scope/PKCE; tamu diarahkan ke `PASSPORT_LOGIN_ROUTE`; tampilkan halaman consent |
| `POST /oauth/authorize` | Approve (terbitkan auth code) / deny (`error=access_denied`); token sekali pakai di session |
| `POST /oauth/device/code` | Minta `device_code` + `user_code` (10 menit, RFC 8628) |
| `GET /oauth/device` | Halaman aktivasi (masukkan user code) |
| `POST /oauth/device` | Setujui perangkat |

Management API (bearer token milik user yang login):

- `GET /oauth/clients`, `POST /oauth/clients`, `PUT /oauth/clients/{id}`, `DELETE /oauth/clients/{id}`
- `GET /oauth/tokens`, `DELETE /oauth/tokens/{id}`
- `GET /oauth/scopes`
- `GET /oauth/personal-access-tokens`, `POST /oauth/personal-access-tokens`, `DELETE /oauth/personal-access-tokens/{id}`

Error mengikuti bentuk OAuth: `{"error": "invalid_client"}`,
`invalid_grant`, `unsupported_grant_type`, `invalid_scope`,
`authorization_pending`, `slow_down`, `expired_token`, `access_denied`.

## Scopes

```rust
use laravel_passport::Passport;

Passport::tokens_can(&[
    ("read", "Membaca data"),
    ("write", "Mengubah data"),
]);

// Scope turunan (token `user` boleh memakai `user:read`):
Passport::with_inherited_scopes(true);
```

Scope `*` adalah superuser (semua scope). `AccessToken::can(scope)`
memeriksa scope token; client juga bisa dibatasi scope-nya
(kolom `scopes` di `oauth_clients`, `NULL` = semua scope diizinkan).

Untuk membatasi route berdasarkan scope token (padanan middleware
`CheckToken` / `CheckTokenForAnyScope` upstream), pakai middleware
`check_token` / `check_token_for_any_scope` — 401 bila bearer token
tidak ada/tidak valid/dicabut/kedaluwarsa atau tidak punya user
(token client credentials ditolak), 403 bila scope kurang:

```rust
use laravel_passport::middleware::{check_token, check_token_for_any_scope};

route.get("/data", handler)
    .middleware(check_token(vec!["read".to_owned(), "write".to_owned()]));
route.get("/data-atau", handler)
    .middleware(check_token_for_any_scope(vec!["read".to_owned(), "write".to_owned()]));
```

## Personal access token

```rust
use laravel_passport::personal::create_token;

// Padanan `HasApiTokens::createToken()`:
let result = create_token(user.id, "Token CLI", &["read".to_owned()]).await?;
let token = result.access_token; // hanya terlihat sekali
```

Client personal access harus dibuat dulu: `laravel passport:client --personal`.

## Console command

```shell
laravel passport:client [--personal] [--password] [--client-credentials]
    [--authorization-code] [--device] [--public] [--redirect-uri ...] [name]
laravel passport:keys    # menjelaskan kenapa kunci tidak diperlukan
laravel passport:purge [--revoked] [--expired] [--hours 168]
```

## Konfigurasi (`.env`)

| Variabel | Default | Keterangan |
| --- | --- | --- |
| `PASSPORT_CLIENT_ID` / `PASSPORT_CLIENT_SECRET` | — | Client first-party env (flow lama mobile: `POST /api/login` → `/oauth/token`) |
| `PASSPORT_PERSONAL_ACCESS_CLIENT_ID` | — | Client personal access |
| `PASSPORT_PASSWORD_CLIENT_ID` | — | Client password grant (database) |
| `PASSPORT_TOKEN_TTL` | `31536000` (1 tahun) | Masa berlaku access token (detik) |
| `PASSPORT_REFRESH_TOKEN_TTL` | `31536000` | Masa berlaku refresh token |
| `PASSPORT_PERSONAL_ACCESS_TOKEN_TTL` | `31536000` | Masa berlaku personal access token |
| `PASSPORT_CLIENT_CREDENTIALS_TOKEN_TTL` | `31536000` | Masa berlaku token client credentials |
| `PASSPORT_AUTH_CODE_TTL` | `600` | Masa berlaku auth code |
| `PASSPORT_DEVICE_CODE_TTL` | `600` | Masa berlaku device code |
| `PASSPORT_DEVICE_CODE_INTERVAL` | `5` | Jeda minimum polling device (detik) |
| `PASSPORT_LOGIN_ROUTE` | `/login` | Route login aplikasi |
| `PASSPORT_DEVICE_VERIFICATION_URI` | `/oauth/device` | URL verifikasi device |
| `APPLE_CLIENT_ID` | — | Client ID Apple (`aud` ID token, grant social) |
| `APPLE_AUDIENCES` | — | Audience tambahan Apple (dipisah koma), mis. Services ID |
| `GOOGLE_CLIENT_ID` | — | Client ID Google (`aud` ID token/tokeninfo, grant social) — wajib bila grant social Google dipakai |
| `GOOGLE_AUDIENCES` | — | Audience tambahan Google (dipisah koma), mis. client ID Android + iOS |

## Perbedaan dari upstream

- **Tanpa JWT / tanpa kunci.** Upstream memakai JWT yang
  ditandatangani kunci RSA (`passport:keys`). Crate ini memakai token
  opaque acak yang disimpan sebagai SHA-256 — tidak ada yang perlu
  ditandatangani, jadi `passport:keys` hanya menjelaskan hal ini.
- **Secret client disimpan SHA-256**, bukan bcrypt (upstream memakai
  bcrypt untuk secret; SHA-256 cukup karena secret acak 40 karakter
  dan perbandingan waktu-konstan).
- **Tanpa frontend Vue.** Halaman consent/device adalah HTML sederhana
  dari crate (tanpa template engine); aplikasi boleh menggantinya
  dengan menulis handler sendiri memakai `tokens`/`clients`.
- **Grant `social` tambahan** (Google/Apple) — bukan bagian upstream.
  ID token (JWT) diverifikasi signature-nya terhadap JWKS
  (`iss`/`aud`/`exp` dicek, `exp` wajib, selisih jam ditoleransi 5
  detik); access token Google dicek audience-nya lewat tokeninfo
  sebelum userinfo dipanggil — token yang diterbitkan untuk aplikasi
  lain ditolak (tanpa ini, userinfo menerima token aplikasi mana pun).
  JWKS di-cache 5 menit (diambil ulang sekali bila `kid` token tidak
  ditemukan, untuk rotasi kunci — tapi paling sering sekali per 30
  detik per URL, supaya banjir token palsu tidak memicu request keluar
  terus-menerus); `aud` menerima client ID utama plus
  `APPLE_AUDIENCES`/`GOOGLE_AUDIENCES`. `POST /oauth/token` dibatasi
  30 request/menit per IP (bucket `oauth-token`).
- **Tanpa client stateless (UUID5)** dan tanpa implicit grant
  (upstream menonaktifkannya secara default).
- **Tanpa transient-token cookie endpoint** (`TransientTokenController`
  / `ApiTokenCookieFactory` — fitur cookie frontend SPA, tidak relevan
  untuk API mobile).
- **Owner client bukan polimorfik**: `user_id` i64 biasa, bukan
  `clientable_type`/`clientable_id`.
- **Token client credentials tidak punya user** — guard `ApiTokens`
  menolaknya (pakai `tokens::current_token` bila route menerima token
  client credentials).
- **Auth code / device code disimpan hashed** (SHA-256), seperti token.

## Menjalankan test

Test memakai Postgres lokal (database `passport_test`, dibuat sekali
di luar crate):

```sql
CREATE ROLE passport_test LOGIN PASSWORD 'passport_test' CREATEDB;
CREATE DATABASE passport_test OWNER passport_test;
```

Lalu:

```shell
cargo test
```

`.env.testing` di crate sudah mengarah ke database itu
(`DATABASE_URL=postgres://passport_test:passport_test@127.0.0.1:5432/passport_test`).
`refresh_database` membuat salinan bernomor per test, jadi test
berjalan paralel dan saling terisolasi.

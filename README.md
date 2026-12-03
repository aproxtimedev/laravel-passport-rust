# laravel-passport

A full rewrite of [`laravel/passport`](https://github.com/laravel/passport)
(PHP) for [Laravel Rust](https://laravel.com/rust/docs) 0.1.4:
an OAuth2 authorization server — token endpoint, authorization code +
PKCE, device flow, scopes, clients, personal access tokens, bearer
guard, management API, and console commands.

Tokens in this crate are **opaque** (random strings) and stored as
**SHA-256** hashes in the database — not JWTs, so there are no
encryption keys. The `social` grant is an addition beyond upstream (a
custom grant from `coderello/laravel-passport-social-grant`, used by a
first-party mobile app: Google/Apple tokens are verified first, then
Passport issues a token).

## Installation

```toml
[dependencies]
laravel-passport = { path = "../laravel-passport-rs" }
```

Register the provider in `src/app.rs` (config, migrations, console
commands):

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_passport::PassportServiceProvider);
    })
```

Register the routes in the `web` group (the authorize/device pages
use the login session, so the provider cannot register them itself —
the provider does not know the application's User model):

```rust
use laravel_passport::routes;

Application::configure()
    .with_routing(|routing, _| {
        routing.web(|route| {
            routes::oauth::<User>(route);
        });
    })
```

Register the guard + user store in `src/app.rs`:

```rust
use std::sync::Arc;
use laravel_passport::user_store::{ApiTokens, UserLoader, UserStore};

pub struct Users; // application service that loads the User model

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

Then protect routes with that guard (replaces `auth:passport`):

```rust
use laravel::auth::Authenticate;
use laravel_passport::user_store::ApiTokens;

route.middleware(Authenticate::via::<ApiTokens<Users>>()).group(|route| {
    route.get("/me", me);
});
```

Run migrations (`laravel migrate`) — the `oauth_clients`,
`oauth_auth_codes`, `oauth_access_tokens`, `oauth_refresh_tokens`,
and `oauth_device_codes` tables are created by the provider.

## Grants & endpoints

| Grant | Endpoint |
| --- | --- |
| `password` | `POST /oauth/token` (username + password, `hash::check`) |
| `client_credentials` | `POST /oauth/token` (no refresh token, like upstream) |
| `authorization_code` + PKCE S256/plain | `POST /oauth/token` (single-use code, 10 minutes) |
| `refresh_token` | `POST /oauth/token` (rotation, old pair revoked) |
| `urn:ietf:params:oauth:grant-type:device_code` | `POST /oauth/token` (polling: `authorization_pending` / `slow_down` / `expired_token`) |
| `social` (extra, Google/Apple) | `POST /oauth/token` (`provider` + `access_token`) |

Authorize & device pages:

| Endpoint | Description |
| --- | --- |
| `GET /oauth/authorize` | Validates client/redirect_uri/scope/PKCE; guests are redirected to `PASSPORT_LOGIN_ROUTE`; shows the consent page |
| `POST /oauth/authorize` | Approve (issues an auth code) / deny (`error=access_denied`); single-use token in the session |
| `POST /oauth/device/code` | Requests a `device_code` + `user_code` (10 minutes, RFC 8628) |
| `GET /oauth/device` | Activation page (enter the user code) |
| `POST /oauth/device` | Approves the device |

Management API (with the logged-in user's bearer token):

- `GET /oauth/clients`, `POST /oauth/clients`, `PUT /oauth/clients/{id}`, `DELETE /oauth/clients/{id}`
- `GET /oauth/tokens`, `DELETE /oauth/tokens/{id}`
- `GET /oauth/scopes`
- `GET /oauth/personal-access-tokens`, `POST /oauth/personal-access-tokens`, `DELETE /oauth/personal-access-tokens/{id}`

Errors follow the OAuth shape: `{"error": "invalid_client"}`,
`invalid_grant`, `unsupported_grant_type`, `invalid_scope`,
`authorization_pending`, `slow_down`, `expired_token`, `access_denied`.

## Scopes

```rust
use laravel_passport::Passport;

Passport::tokens_can(&[
    ("read", "Read data"),
    ("write", "Modify data"),
]);

// Inherited scopes (a `user` token may use `user:read`):
Passport::with_inherited_scopes(true);
```

Scope `*` is a superuser (all scopes). `AccessToken::can(scope)`
checks the token's scopes; clients can also be restricted to scopes
(the `scopes` column in `oauth_clients`, `NULL` = all scopes allowed).

To restrict routes by token scope (the upstream `CheckToken` /
`CheckTokenForAnyScope` middleware equivalent), use the `check_token` /
`check_token_for_any_scope` middleware — 401 when the bearer token is
missing/invalid/revoked/expired or has no user (client credentials
tokens are rejected), 403 when scopes are missing:

```rust
use laravel_passport::middleware::{check_token, check_token_for_any_scope};

route.get("/data", handler)
    .middleware(check_token(vec!["read".to_owned(), "write".to_owned()]));
route.get("/data-any", handler)
    .middleware(check_token_for_any_scope(vec!["read".to_owned(), "write".to_owned()]));
```

## Personal access tokens

```rust
use laravel_passport::personal::create_token;

// Equivalent of `HasApiTokens::createToken()`:
let result = create_token(user.id, "CLI Token", &["read".to_owned()]).await?;
let token = result.access_token; // visible only once
```

The personal access client must be created first:
`laravel passport:client --personal`.

## Console commands

```shell
laravel passport:client [--personal] [--password] [--client-credentials]
    [--authorization-code] [--device] [--public] [--redirect-uri ...] [name]
laravel passport:keys    # explains why no keys are needed
laravel passport:purge [--revoked] [--expired] [--hours 168]
```

## Configuration (`.env`)

| Variable | Default | Description |
| --- | --- | --- |
| `PASSPORT_CLIENT_ID` / `PASSPORT_CLIENT_SECRET` | — | First-party env client (legacy mobile flow: `POST /api/login` → `/oauth/token`) |
| `PASSPORT_PERSONAL_ACCESS_CLIENT_ID` | — | Personal access client |
| `PASSPORT_PASSWORD_CLIENT_ID` | — | Password grant client (database) |
| `PASSPORT_TOKEN_TTL` | `31536000` (1 year) | Access token lifetime (seconds) |
| `PASSPORT_REFRESH_TOKEN_TTL` | `31536000` | Refresh token lifetime |
| `PASSPORT_PERSONAL_ACCESS_TOKEN_TTL` | `31536000` | Personal access token lifetime |
| `PASSPORT_CLIENT_CREDENTIALS_TOKEN_TTL` | `31536000` | Client credentials token lifetime |
| `PASSPORT_AUTH_CODE_TTL` | `600` | Auth code lifetime |
| `PASSPORT_DEVICE_CODE_TTL` | `600` | Device code lifetime |
| `PASSPORT_DEVICE_CODE_INTERVAL` | `5` | Minimum device polling interval (seconds) |
| `PASSPORT_LOGIN_ROUTE` | `/login` | Application login route |
| `PASSPORT_DEVICE_VERIFICATION_URI` | `/oauth/device` | Device verification URL |
| `APPLE_CLIENT_ID` | — | Apple client ID (ID token `aud`, social grant) |
| `APPLE_AUDIENCES` | — | Extra Apple audiences (comma-separated), e.g. a Services ID |
| `GOOGLE_CLIENT_ID` | — | Google client ID (ID token/tokeninfo `aud`, social grant) — required when the Google social grant is used |
| `GOOGLE_AUDIENCES` | — | Extra Google audiences (comma-separated), e.g. Android + iOS client IDs |

## Differences from upstream

- **No JWT / no keys.** Upstream uses RSA-signed JWTs
  (`passport:keys`). This crate uses random opaque tokens stored as
  SHA-256 — nothing needs signing, so `passport:keys` only explains
  this.
- **Client secrets are stored as SHA-256**, not bcrypt (upstream uses
  bcrypt for secrets; SHA-256 is enough because secrets are random
  40-character strings compared in constant time).
- **No Vue frontend.** The consent/device pages are simple HTML from
  the crate (no template engine); applications may replace them by
  writing their own handlers using `tokens`/`clients`.
- **Extra `social` grant** (Google/Apple) — not part of upstream. ID
  tokens (JWTs) have their signature verified against JWKS
  (`iss`/`aud`/`exp` are checked, `exp` is required, clock skew is
  tolerated by 5 seconds); Google access tokens have their audience
  checked via tokeninfo before userinfo is called — tokens issued to
  another application are rejected (without this, userinfo would
  accept any application's token). JWKS is cached for 5 minutes
  (refetched once when a token's `kid` is not found, for key rotation
  — but at most once per 30 seconds per URL, so a flood of fake tokens
  cannot trigger endless outbound requests); `aud` accepts the primary
  client ID plus `APPLE_AUDIENCES`/`GOOGLE_AUDIENCES`.
  `POST /oauth/token` is limited to 30 requests/minute per IP (bucket
  `oauth-token`).
- **No stateless clients (UUID5)** and no implicit grant (upstream
  disables it by default).
- **No transient-token cookie endpoint** (`TransientTokenController` /
  `ApiTokenCookieFactory` — an SPA frontend cookie feature, not
  relevant for a mobile API).
- **Client owner is not polymorphic**: a plain `user_id` i64, not
  `clientable_type`/`clientable_id`.
- **Client credentials tokens have no user** — the `ApiTokens` guard
  rejects them (use `tokens::current_token` when a route accepts
  client credentials tokens).
- **Auth codes / device codes are stored hashed** (SHA-256), like
  tokens.

## Running tests

Tests use a local Postgres (database `passport_test`, created once
outside the crate):

```sql
CREATE ROLE passport_test LOGIN PASSWORD 'passport_test' CREATEDB;
CREATE DATABASE passport_test OWNER passport_test;
```

Then:

```shell
cargo test
```

The crate's `.env.testing` already points at that database
(`DATABASE_URL=postgres://passport_test:passport_test@127.0.0.1:5432/passport_test`).
`refresh_database` creates a numbered copy per test, so tests run in
parallel and stay isolated.

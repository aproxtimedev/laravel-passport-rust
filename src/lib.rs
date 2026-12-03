//! Full rewrite of `laravel/passport` for Laravel Rust.
//!
//! OAuth2 authorization server: token endpoint with all upstream grants
//! (password, client credentials, authorization code + PKCE, refresh
//! token, personal access tokens, device code), scopes, clients,
//! bearer-token guard, token management API, and console commands —
//! mirroring the upstream PHP package (`~/workspace/upstream/passport`).
//!
//! Token di crate ini opaque (string acak) dan disimpan sebagai SHA-256
//! di database — bukan JWT, jadi tidak ada kunci enkripsi. Grant
//! `social` adalah tambahan di luar upstream (custom grant dari
//! coderello, dipakai aplikasi mobile Budi).
//!
//! Cara pakai (lihat `README.md`):
//! - Daftarkan [`PassportServiceProvider`] di `src/app.rs`
//!   (config, migrasi, console command).
//! - Daftarkan rute lewat [`routes::oauth::<User>`] di group `web`.
//! - Daftarkan guard [`user_store::ApiTokens`] lewat `with_auth` dan
//!   sediakan [`user_store::UserStore`] + [`user_store::UserLoader`]
//!   untuk model User aplikasi.
//! - Daftarkan scope dengan [`scopes::Passport::tokens_can`].
//! - Lindungi route dengan scope lewat
//!   [`middleware::check_token`] / [`middleware::check_token_for_any_scope`].

pub mod clients;
pub mod commands;
pub mod config;
pub mod handlers;
pub mod middleware;
pub mod models;
pub mod personal;
pub mod provider;
pub mod routes;
pub mod scopes;
pub mod social;
pub mod tokens;
pub mod user_store;

pub use config::PassportConfig;
pub use models::{AccessToken, AuthCode, DeviceCode, OAuthClient, RefreshToken};
pub use provider::PassportServiceProvider;
pub use scopes::{Passport, Scope};

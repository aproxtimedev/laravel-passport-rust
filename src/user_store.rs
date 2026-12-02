use std::sync::Arc;

use async_trait::async_trait;
use laravel::auth::{Authenticatable, RequestGuard};
use laravel::hash::PasswordHash;
use laravel::prelude::*;

use crate::tokens;

/// Data user minimal yang dibutuhkan Passport: id, email, dan hash
/// password. Aplikasi mengisi ini dari model User-nya sendiri, jadi
/// crate ini tidak pernah bergantung pada satu model User tertentu.
#[derive(Debug, Clone)]
pub struct PassportUser {
    pub id: i64,
    pub email: String,
    pub password_hash: Option<PasswordHash>,
}

/// Kontrak penyimpanan user yang disediakan aplikasi, dipakai token
/// endpoint (grant `password` dan `social`).
///
/// Aplikasi mendaftarkannya sebagai service trait, misalnya:
///
/// ```ignore
/// app.singleton_as(async |_| {
///     Ok(Arc::new(Users) as Arc<dyn UserStore>)
/// });
/// ```
///
/// Bila tidak didaftarkan, grant `password`/`social` mengembalikan
/// `invalid_grant`; grant lain tetap jalan.
#[async_trait]
pub trait UserStore: Send + Sync {
    /// Cari user berdasarkan email (untuk grant `password`).
    async fn find_by_email(&self, email: &str) -> laravel::Result<Option<PassportUser>>;

    /// Cari user berdasarkan id.
    async fn find_by_id(&self, id: i64) -> laravel::Result<Option<PassportUser>>;

    /// Cari user berdasarkan provider social + provider id, atau buat
    /// bila belum ada. `email` hanya boleh dipakai bila provider sudah
    /// memverifikasinya (seperti `verified_email` Google / `email_verified`
    /// Apple); bila `None`, user baru tidak boleh dibuat dari email
    /// yang belum terverifikasi.
    async fn find_or_create_social(
        &self,
        provider: &str,
        provider_id: &str,
        email: Option<&str>,
        name: Option<&str>,
    ) -> laravel::Result<Option<PassportUser>>;
}

/// Kontrak pemuatan model User aplikasi, dipakai guard bearer token.
/// Aplikasi mengimplementasikannya untuk service yang memuat model
/// User-nya (misalnya lewat `User::first_where(User::id.eq(id))`).
#[async_trait]
pub trait UserLoader: Send + Sync {
    /// Model User aplikasi.
    type User: Authenticatable;

    /// Muat user berdasarkan id, atau `None` bila tidak ada.
    async fn load(&self, id: i64) -> laravel::Result<Option<Self::User>>;
}

/// Guard bearer token (pengganti `auth:passport`), generik atas
/// pemuat user aplikasi.
///
/// Aplikasi mendaftarkannya sebagai service, lalu memakainya di route:
///
/// ```ignore
/// app.singleton(async |app| {
///     let users = app.resolve::<Users>().await?;
///     Ok(ApiTokens::new(users))
/// });
///
/// route.middleware(Authenticate::via::<ApiTokens<Users>>()).group(|route| {
///     route.get("/me", me);
/// });
/// ```
///
/// Token client credentials tidak punya user, jadi guard menolaknya
/// (guard ini untuk route milik user; pakai `tokens::current_token`
/// bila route menerima token client credentials).
pub struct ApiTokens<L> {
    loader: Arc<L>,
}

impl<L> ApiTokens<L> {
    pub fn new(loader: Arc<L>) -> Self {
        Self { loader }
    }
}

impl<L: UserLoader + 'static> RequestGuard for ApiTokens<L> {
    type User = L::User;

    async fn user(&self, request: &Request) -> laravel::Result<Option<Self::User>> {
        let Some(token) = request.bearer_token() else {
            return Ok(None);
        };
        let Some(access) = tokens::authenticate_bearer_token(token).await? else {
            return Ok(None);
        };
        let Some(user_id) = access.user_id else {
            return Ok(None);
        };

        self.loader.load(user_id).await
    }
}

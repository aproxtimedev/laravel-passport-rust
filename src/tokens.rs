use laravel::db::{self, col, values};
use laravel::http::{HeaderMap, Request, header};
use laravel::prelude::*;
use laravel::time::Timestamp;
use sha2::{Digest, Sha256};

use crate::models::{AccessToken, AuthCode, DeviceCode, RefreshToken, scopes_json};

/// Masa berlaku token default, 1 tahun — sama seperti Passport.
pub const TOKEN_TTL_SECONDS: i64 = 31_536_000;

pub struct IssuedTokens {
    pub access_token: String,
    /// `None` untuk client credentials (upstream tidak menerbitkan
    /// refresh token untuk grant itu).
    pub refresh_token: Option<String>,
    pub expires_in: i64,
}

/// SHA-256 hex dari sebuah nilai rahasia (token, code, atau client
/// secret). Hanya hash yang disimpan di database; nilai aslinya hanya
/// terlihat sekali, saat diterbitkan.
pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Alias `hash_token` untuk client secret, supaya maksudnya jelas di
/// kode client.
pub fn hash_secret(secret: &str) -> String {
    hash_token(secret)
}

/// Bandingkan secret yang diberikan dengan hash yang tersimpan tanpa
/// membocorkan posisi karakter yang berbeda lewat timing.
pub fn verify_secret(secret: &str, stored_hash: &str) -> bool {
    let presented = Sha256::digest(secret.as_bytes());
    let Ok(stored) = hex::decode(stored_hash) else {
        return false;
    };
    if presented.len() != stored.len() {
        return false;
    }
    presented
        .iter()
        .zip(stored.iter())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

/// Apakah timestamp ini sudah lewat.
pub fn expired(expires_at: Option<Timestamp>) -> bool {
    expires_at.is_some_and(|expires| expires.as_second() <= laravel::now().timestamp().as_second())
}

/// Timestamp `ttl_seconds` detik dari sekarang.
pub fn expires_in(ttl_seconds: i64) -> Timestamp {
    laravel::now().plus(ttl_seconds.seconds()).timestamp()
}

/// Terbitkan pasangan access + refresh token baru. `user_id` boleh null
/// (token client credentials). Scope disimpan sebagai array JSON.
pub async fn issue_tokens(
    user_id: Option<i64>,
    client_id: &str,
    scopes: &[String],
    name: Option<&str>,
    token_ttl_seconds: i64,
    refresh_token_ttl_seconds: i64,
) -> laravel::Result<IssuedTokens> {
    let access_token = laravel::str::random(64);
    let refresh_token = laravel::str::random(64);
    let now = laravel::now().timestamp();

    db::table("oauth_access_tokens")
        .insert(values! {
            id: hash_token(&access_token),
            user_id: user_id,
            client_id: client_id,
            name: name,
            scopes: scopes_json(scopes),
            revoked: false,
            expires_at: expires_in(token_ttl_seconds),
            created_at: now,
            updated_at: now,
        })
        .await?;

    db::table("oauth_refresh_tokens")
        .insert(values! {
            id: hash_token(&refresh_token),
            access_token_id: hash_token(&access_token),
            revoked: false,
            expires_at: expires_in(refresh_token_ttl_seconds),
        })
        .await?;

    Ok(IssuedTokens {
        access_token,
        refresh_token: Some(refresh_token),
        expires_in: token_ttl_seconds,
    })
}

/// Terbitkan access token saja, tanpa refresh token (grant client
/// credentials di upstream tidak menerbitkan refresh token).
pub async fn issue_access_token(
    user_id: Option<i64>,
    client_id: &str,
    scopes: &[String],
    name: Option<&str>,
    token_ttl_seconds: i64,
) -> laravel::Result<IssuedTokens> {
    let access_token = laravel::str::random(64);
    let now = laravel::now().timestamp();

    db::table("oauth_access_tokens")
        .insert(values! {
            id: hash_token(&access_token),
            user_id: user_id,
            client_id: client_id,
            name: name,
            scopes: scopes_json(scopes),
            revoked: false,
            expires_at: expires_in(token_ttl_seconds),
            created_at: now,
            updated_at: now,
        })
        .await?;

    Ok(IssuedTokens {
        access_token,
        refresh_token: None,
        expires_in: token_ttl_seconds,
    })
}

pub async fn find_access_token(hash: &str) -> laravel::Result<Option<AccessToken>> {
    db::table("oauth_access_tokens")
        .filter(col("id").eq(hash))
        .first()
        .await
}

pub async fn find_refresh_token(hash: &str) -> laravel::Result<Option<RefreshToken>> {
    db::table("oauth_refresh_tokens")
        .filter(col("id").eq(hash))
        .first()
        .await
}

pub async fn find_auth_code(hash: &str) -> laravel::Result<Option<AuthCode>> {
    db::table("oauth_auth_codes")
        .filter(col("id").eq(hash))
        .first()
        .await
}

pub async fn find_device_code(hash: &str) -> laravel::Result<Option<DeviceCode>> {
    db::table("oauth_device_codes")
        .filter(col("id").eq(hash))
        .first()
        .await
}

/// Cari device code berdasarkan `user_code` yang diketik user. Kode
/// disimpan sebagai hash, jadi input di-hash dulu.
pub async fn find_device_code_by_user_code(user_code: &str) -> laravel::Result<Option<DeviceCode>> {
    db::table("oauth_device_codes")
        .filter(col("user_code").eq(hash_token(user_code)))
        .first()
        .await
}

/// Validasi bearer token dari request: token harus ada, belum dicabut,
/// dan belum kedaluwarsa. Dipakai guard dan handler management API.
pub async fn authenticate_bearer_token(token: &str) -> laravel::Result<Option<AccessToken>> {
    let hash = hash_token(token);
    let access: Option<AccessToken> = db::table("oauth_access_tokens")
        .filter(
            col("id").eq(&hash)
                & col("revoked").eq(false)
                & col("expires_at").gt(laravel::now().timestamp()),
        )
        .first()
        .await?;

    Ok(access)
}

/// Ambil token dari `Authorization: Bearer` di request, atau abort 401.
/// Dipakai handler management API yang tidak bisa memakai guard
/// aplikasi (guard itu generik atas model User aplikasi).
pub async fn current_token(request: &Request) -> laravel::Result<AccessToken> {
    let Some(token) = request.bearer_token() else {
        return Err(laravel::abort(401));
    };

    authenticate_bearer_token(token)
        .await?
        .ok_or_else(|| laravel::abort(401))
}

/// Sama seperti `current_token`, tapi dari `HeaderMap` (dipakai handler
/// yang juga membaca body — `Request` dan `Valid<T>` tidak boleh muncul
/// bersamaan dalam satu handler karena keduanya membaca body dan harus
/// jadi argumen terakhir).
pub async fn current_token_from_headers(headers: &HeaderMap) -> laravel::Result<AccessToken> {
    let Some(token) = bearer_token_from_headers(headers) else {
        return Err(laravel::abort(401));
    };

    authenticate_bearer_token(token)
        .await?
        .ok_or_else(|| laravel::abort(401))
}

/// Bearer token dari header `Authorization` (logika yang sama dengan
/// `Request::bearer_token`).
pub fn bearer_token_from_headers(headers: &HeaderMap) -> Option<&str> {
    let (scheme, token) = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once(' ')?;
    let token = token.trim_start();

    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// Mencabut satu access token beserta refresh token-nya (rotasi).
pub async fn revoke_access_token(access_hash: &str) -> laravel::Result<()> {
    db::table("oauth_access_tokens")
        .filter(col("id").eq(access_hash))
        .update(values! { revoked: true })
        .await?;

    db::table("oauth_refresh_tokens")
        .filter(col("access_token_id").eq(access_hash))
        .update(values! { revoked: true })
        .await?;

    Ok(())
}

/// Mencabut satu refresh token saja.
pub async fn revoke_refresh_token(refresh_hash: &str) -> laravel::Result<()> {
    db::table("oauth_refresh_tokens")
        .filter(col("id").eq(refresh_hash))
        .update(values! { revoked: true })
        .await?;

    Ok(())
}

/// Mencabut satu authorization code (sekali pakai).
pub async fn revoke_auth_code(code_hash: &str) -> laravel::Result<()> {
    db::table("oauth_auth_codes")
        .filter(col("id").eq(code_hash))
        .update(values! { revoked: true })
        .await?;

    Ok(())
}

/// Setujui device code: isi `user_id` pemakai yang login dan
/// `user_approved_at`. `user_approved_at` yang terisi berarti device
/// sudah di-approve.
pub async fn approve_device_code(hash: &str, user_id: i64) -> laravel::Result<()> {
    db::table("oauth_device_codes")
        .filter(col("id").eq(hash))
        .update(values! {
            user_id: user_id,
            user_approved_at: laravel::now().timestamp(),
        })
        .await?;

    Ok(())
}

/// Hapus device code setelah berhasil ditukar token (sekali pakai).
/// Berbeda dengan `revoke_device_code` (untuk penolakan eksplisit):
/// code yang dihapus membuat polling berikutnya mengembalikan
/// `invalid_grant`, bukan `access_denied`.
pub async fn delete_device_code(hash: &str) -> laravel::Result<()> {
    db::table("oauth_device_codes")
        .filter(col("id").eq(hash))
        .delete()
        .await?;

    Ok(())
}

/// Cabut device code (untuk penolakan eksplisit oleh user).
pub async fn revoke_device_code(hash: &str) -> laravel::Result<()> {
    db::table("oauth_device_codes")
        .filter(col("id").eq(hash))
        .update(values! { revoked: true })
        .await?;

    Ok(())
}

/// Mencabut semua token milik user — dipakai saat user menghapus akun
/// (padanan `DeleteAccountService` di project PHP).
pub async fn revoke_all_for_user(user_id: i64) -> laravel::Result<()> {
    let tokens: Vec<AccessToken> = db::table("oauth_access_tokens")
        .filter(col("user_id").eq(user_id))
        .get()
        .await?;

    for token in tokens {
        revoke_access_token(&token.id).await?;
    }

    Ok(())
}

/// Semua access token milik user yang masih aktif (belum dicabut dan
/// belum kedaluwarsa), terbaru dulu. Padanan `TokenRepository::forUser`.
pub async fn tokens_for_user(user_id: i64) -> laravel::Result<Vec<AccessToken>> {
    db::table("oauth_access_tokens")
        .filter(
            col("user_id").eq(user_id)
                & col("revoked").eq(false)
                & col("expires_at").gt(laravel::now().timestamp()),
        )
        .order_by(col("created_at").desc())
        .get()
        .await
}

/// Hapus baris yang dicabut dan/atau kedaluwarsa dari keempat tabel
/// token/code. Mengembalikan jumlah baris yang dihapus per tabel
/// (access, refresh, auth code, device code). Dipakai `passport:purge`.
pub async fn purge(
    purge_revoked: bool,
    expired_before: Option<Timestamp>,
) -> laravel::Result<(u64, u64, u64, u64)> {
    let access = purge_access_tokens(purge_revoked, expired_before).await?;
    let refresh = purge_table("oauth_refresh_tokens", purge_revoked, expired_before).await?;
    let codes = purge_table("oauth_auth_codes", purge_revoked, expired_before).await?;
    let device = purge_table("oauth_device_codes", purge_revoked, expired_before).await?;

    Ok((access, refresh, codes, device))
}

/// Hapus access token yang dicabut/kedaluwarsa — kecuali yang refresh
/// token-nya masih hidup (tidak dicabut dan belum kedaluwarsa), seperti
/// upstream: token itu masih bisa di-refresh, jadi tidak boleh dihapus
/// meski access token-nya sendiri sudah kedaluwarsa/dicabut.
async fn purge_access_tokens(
    purge_revoked: bool,
    expired_before: Option<Timestamp>,
) -> laravel::Result<u64> {
    let now = laravel::now().timestamp();
    let live_refresh = db::table("oauth_refresh_tokens")
        .filter(
            col("revoked").eq(false) & (col("expires_at").is_null() | col("expires_at").gt(now)),
        )
        .select(["access_token_id"]);
    let mut condition = col("id").eq("__tidak-pernah-cocok__");
    if purge_revoked {
        condition |= col("revoked").eq(true);
    }
    if let Some(cutoff) = expired_before {
        condition |= col("expires_at").lt(cutoff);
    }
    condition &= col("id").is_not_in(live_refresh);

    db::table("oauth_access_tokens")
        .filter(condition)
        .delete()
        .await
}

async fn purge_table(
    table: &str,
    purge_revoked: bool,
    expired_before: Option<Timestamp>,
) -> laravel::Result<u64> {
    // Upstream menghapus baris yang dicabut ATAU kedaluwarsa.
    let mut condition = col("id").eq("__tidak-pernah-cocok__");
    if purge_revoked {
        condition |= col("revoked").eq(true);
    }
    if let Some(cutoff) = expired_before {
        condition |= col("expires_at").lt(cutoff);
    }

    db::table(table).filter(condition).delete().await
}

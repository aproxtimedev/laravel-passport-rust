//! Middleware pengecekan scope token (padanan `CheckToken` dan
//! `CheckTokenForAnyScope` di upstream).
//!
//! Dipakai di route yang butuh scope tertentu, misalnya:
//!
//! ```ignore
//! use laravel_passport::middleware::check_token;
//!
//! route
//!     .get("/api/data", data::index)
//!     .middleware(check_token(vec!["read".to_owned()]));
//! ```

use laravel::http::{Next, Request, Response, middleware};

use crate::models::AccessToken;
use crate::tokens;

/// Middleware `CheckToken` (upstream: `CheckToken`): request harus
/// membawa bearer token milik user yang masih aktif, dan token itu
/// harus punya SEMUA scope yang diminta.
///
/// Token tidak ada / tidak valid / dicabut / kedaluwarsa -> 401.
/// Token tidak punya salah satu scope yang diminta -> 403.
#[middleware]
pub async fn check_token(
    request: Request,
    next: Next,
    scopes: Vec<String>,
) -> laravel::Result<Response> {
    let token = token_milik_user(&request).await?;
    for scope in &scopes {
        if token.cant(scope) {
            laravel::abort!(403);
        }
    }

    Ok(next.run(request).await)
}

/// Middleware `CheckTokenForAnyScope` (upstream:
/// `CheckTokenForAnyScope`): seperti [`check_token`], tapi cukup
/// SATU dari scope yang diminta yang dimiliki token.
#[middleware]
pub async fn check_token_for_any_scope(
    request: Request,
    next: Next,
    scopes: Vec<String>,
) -> laravel::Result<Response> {
    let token = token_milik_user(&request).await?;
    if !scopes.iter().any(|scope| token.can(scope)) {
        laravel::abort!(403);
    }

    Ok(next.run(request).await)
}

/// Bearer token dari request yang masih aktif DAN milik user.
/// Token client credentials tidak punya user — upstream `CheckToken`
/// menolaknya karena tidak ada user `api` (untuk token client
/// credentials, upstream memakai `EnsureClientIsResourceOwner`).
async fn token_milik_user(request: &Request) -> laravel::Result<AccessToken> {
    let token = tokens::current_token(request).await?;
    if token.user_id.is_none() {
        return Err(laravel::abort(401));
    }

    Ok(token)
}

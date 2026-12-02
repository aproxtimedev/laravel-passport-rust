use laravel::auth::Authenticatable;
use laravel::http::middleware::PreventRequestForgery;
use laravel::http::middleware::Throttle;
use laravel::prelude::*;

use crate::handlers::{authorize, device, management, token};

/// Daftarkan semua rute Passport di group `web` aplikasi:
///
/// ```ignore
/// Application::configure()
///     .with_routing(|routing| {
///         routing.web(|route| {
///             laravel_passport::routes::oauth::<User>(route);
///         });
///     })
/// ```
///
/// `U` adalah model User aplikasi — halaman authorize dan device
/// memakai login session (`Auth<U>`), jadi provider tidak bisa
/// mendaftarkan rute ini sendiri (provider tidak mengenal `U`).
/// Endpoint yang dipanggil mesin (token, device code) dikecualikan
/// dari CSRF, seperti di upstream (`routes/web.php` memakai
/// `withoutMiddleware(VerifyCsrfToken::class)` untuk endpoint itu).
pub fn oauth<U: Authenticatable<Id = i64>>(route: &mut Router) {
    // Token endpoint: semua grant. Dibatasi 30 request/menit per IP
    // (bucket sendiri, supaya tidak berbagi kuota dengan rute lain) —
    // tanpa ini, percobaan tebak password dan token palsu bisa
    // membanjiri server dan memicu rate limit Google/Apple.
    route
        .post("/oauth/token", token::token)
        .middleware(Throttle::per_minute(30).bucket("oauth-token"))
        .without_middleware::<PreventRequestForgery>();

    // Authorization code + PKCE.
    route.get("/oauth/authorize", authorize::authorize::<U>);
    route
        .post("/oauth/authorize", authorize::decide::<U>)
        .without_middleware::<PreventRequestForgery>();

    // Device authorization flow (RFC 8628).
    route
        .post("/oauth/device/code", device::device_code)
        .without_middleware::<PreventRequestForgery>();
    route.get("/oauth/device", device::device_form::<U>);
    route
        .post("/oauth/device", device::device_approve::<U>)
        .without_middleware::<PreventRequestForgery>();

    // Management API (bearer token milik user yang login). Rute tulis
    // dikecualikan dari CSRF seperti token endpoint: otentikasinya
    // bearer token (bukan cookie session), jadi serangan CSRF tidak
    // berlaku — browser tidak mengirim bearer token secara otomatis.
    route.get("/oauth/clients", management::list_clients);
    route
        .post("/oauth/clients", management::create_client)
        .without_middleware::<PreventRequestForgery>();
    route
        .put("/oauth/clients/{id}", management::update_client)
        .without_middleware::<PreventRequestForgery>();
    route
        .delete("/oauth/clients/{id}", management::delete_client)
        .without_middleware::<PreventRequestForgery>();
    route.get("/oauth/tokens", management::list_tokens);
    route
        .delete("/oauth/tokens/{id}", management::delete_token)
        .without_middleware::<PreventRequestForgery>();
    route.get("/oauth/scopes", management::list_scopes);
    route.get(
        "/oauth/personal-access-tokens",
        management::list_personal_tokens,
    );
    route
        .post(
            "/oauth/personal-access-tokens",
            management::create_personal_token,
        )
        .without_middleware::<PreventRequestForgery>();
    route
        .delete(
            "/oauth/personal-access-tokens/{id}",
            management::delete_personal_token,
        )
        .without_middleware::<PreventRequestForgery>();
}

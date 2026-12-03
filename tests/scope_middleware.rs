//! Test middleware CheckToken / CheckTokenForAnyScope — padanan
//! upstream `tests/Feature/CheckTokenTest.php` dan
//! `tests/Feature/CheckTokenForAnyScopeTest.php` (16 method).
//!
//! Route `/api/check-token` (butuh scope `read` + `write`),
//! `/api/check-any-scope` (butuh `read` ATAU `write`), dan
//! `/api/check-token-guarded` (guard + CheckToken `read`) didaftarkan
//! di `tests/common/mod.rs`, meniru route `/bearer` dan `/guarded`
//! di test upstream.

mod common;

use laravel::db::{self, col, values};
use laravel::testing::prelude::*;
use serde_json::json;

use common::{create, make_user, password_tokens, token_form};
use laravel_passport::clients::ClientRepository;
use laravel_passport::scopes::Passport;
use laravel_passport::tokens;

/// Daftarkan scope yang dipakai test ini. Registry scope bersifat
/// global per proses test, jadi dipasang di awal tiap test dengan
/// daftar yang sama supaya tidak saling mengganggu.
fn daftarkan_scope() {
    Passport::tokens_can(&[
        ("read", "Membaca data"),
        ("write", "Mengubah data"),
        ("delete", "Menghapus data"),
    ]);
}

/// Token password grant dengan scope yang diminta.
async fn token_dengan_scope(app: &Application, email: &str, scope: &str) -> String {
    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "password"),
            ("username", email),
            ("password", "secret123"),
            ("scope", scope),
        ]))
        .await;
    response.assert_status(200);
    response.json()["access_token"].as_str().unwrap().to_owned()
}

/// Buat token kedaluwarsa: terbitkan lalu geser `expires_at` ke masa
/// lalu lewat database.
async fn buat_token_kedaluwarsa(app: &Application, email: &str) -> laravel::Result<String> {
    let (access, _) = password_tokens(app, email).await;
    db::table("oauth_access_tokens")
        .filter(col("id").eq(tokens::hash_token(&access)))
        .update(values! { expires_at: laravel::now().minus(2.hours()).timestamp() })
        .await?;
    Ok(access)
}

#[laravel::test(app = create)]
async fn check_token_melewatkan_token_dengan_semua_scope_yang_diminta(
    app: Application,
) -> laravel::Result<()> {
    daftarkan_scope();
    let user = make_user().await?;
    let token = token_dengan_scope(&app, &user.email, "read write").await;

    app.get("/api/check-token")
        .token(&token)
        .await
        .assert_ok()
        .assert_json(json!({ "ok": true }));

    Ok(())
}

#[laravel::test(app = create)]
async fn check_token_melewatkan_token_dengan_scope_superuser(
    app: Application,
) -> laravel::Result<()> {
    daftarkan_scope();
    let user = make_user().await?;
    let token = token_dengan_scope(&app, &user.email, "*").await;

    app.get("/api/check-token").token(&token).await.assert_ok();

    Ok(())
}

#[laravel::test(app = create)]
async fn check_token_menolak_token_yang_kekurangan_satu_scope(
    app: Application,
) -> laravel::Result<()> {
    daftarkan_scope();
    let user = make_user().await?;
    let token = token_dengan_scope(&app, &user.email, "read").await;

    app.get("/api/check-token")
        .token(&token)
        .await
        .assert_status(403);

    Ok(())
}

#[laravel::test(app = create)]
async fn check_token_menolak_token_tidak_valid(app: Application) -> laravel::Result<()> {
    daftarkan_scope();
    let _user = make_user().await?;

    app.get("/api/check-token")
        .token("token-yang-tidak-ada")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn check_token_menolak_token_yang_dicabut(app: Application) -> laravel::Result<()> {
    daftarkan_scope();
    let user = make_user().await?;
    let token = token_dengan_scope(&app, &user.email, "read write").await;
    tokens::revoke_access_token(&tokens::hash_token(&token)).await?;

    app.get("/api/check-token")
        .token(&token)
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn check_token_menolak_token_kedaluwarsa(app: Application) -> laravel::Result<()> {
    daftarkan_scope();
    let user = make_user().await?;
    let token = buat_token_kedaluwarsa(&app, &user.email).await?;

    app.get("/api/check-token")
        .token(&token)
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn check_token_menolak_tanpa_bearer_token(app: Application) -> laravel::Result<()> {
    daftarkan_scope();
    let _user = make_user().await?;

    app.get("/api/check-token").await.assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn check_token_menolak_token_client_credentials(app: Application) -> laravel::Result<()> {
    daftarkan_scope();
    let (client, secret) =
        ClientRepository::create_client_credentials_grant_client("Test CC").await?;
    let secret = secret.expect("client credentials client punya secret");

    // Token client credentials tidak punya user — upstream CheckToken
    // menolaknya karena tidak ada user `api`.
    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "client_credentials"),
            ("client_id", client.id.as_str()),
            ("client_secret", secret.as_str()),
            ("scope", "read write"),
        ])
        .await;
    response.assert_status(200);
    let token = response.json()["access_token"].as_str().unwrap().to_owned();

    app.get("/api/check-token")
        .token(&token)
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn check_token_guarded_menerima_token_berscope_dengan_user_login(
    app: Application,
) -> laravel::Result<()> {
    daftarkan_scope();
    let user = make_user().await?;
    let token = token_dengan_scope(&app, &user.email, "read").await;

    // Padanan upstream: token user yang login dicek scope-nya.
    app.get("/api/check-token-guarded")
        .acting_as(&user)
        .token(&token)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = create)]
async fn check_token_guarded_menolak_token_tanpa_scope(app: Application) -> laravel::Result<()> {
    daftarkan_scope();
    let user = make_user().await?;
    let (token, _) = password_tokens(&app, &user.email).await;

    app.get("/api/check-token-guarded")
        .acting_as(&user)
        .token(&token)
        .await
        .assert_status(403);

    Ok(())
}

#[laravel::test(app = create)]
async fn check_token_guarded_menolak_session_tanpa_bearer_token(
    app: Application,
) -> laravel::Result<()> {
    daftarkan_scope();
    let user = make_user().await?;

    // User login lewat session saja tidak cukup: CheckToken butuh
    // bearer token, seperti upstream yang butuh user `api`.
    app.get("/api/check-token-guarded")
        .acting_as(&user)
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn check_any_scope_melewatkan_token_dengan_satu_scope_yang_diminta(
    app: Application,
) -> laravel::Result<()> {
    daftarkan_scope();
    let user = make_user().await?;
    let token = token_dengan_scope(&app, &user.email, "write").await;

    app.get("/api/check-any-scope")
        .token(&token)
        .await
        .assert_ok()
        .assert_json(json!({ "ok": true }));

    Ok(())
}

#[laravel::test(app = create)]
async fn check_any_scope_melewatkan_token_dengan_semua_scope(
    app: Application,
) -> laravel::Result<()> {
    daftarkan_scope();
    let user = make_user().await?;
    let token = token_dengan_scope(&app, &user.email, "read write").await;

    app.get("/api/check-any-scope")
        .token(&token)
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = create)]
async fn check_any_scope_menolak_token_tanpa_satu_pun_scope_yang_diminta(
    app: Application,
) -> laravel::Result<()> {
    daftarkan_scope();
    let user = make_user().await?;
    let token = token_dengan_scope(&app, &user.email, "delete").await;

    app.get("/api/check-any-scope")
        .token(&token)
        .await
        .assert_status(403);

    Ok(())
}

#[laravel::test(app = create)]
async fn check_any_scope_menolak_token_tidak_valid(app: Application) -> laravel::Result<()> {
    daftarkan_scope();
    let _user = make_user().await?;

    app.get("/api/check-any-scope")
        .token("token-yang-tidak-ada")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn check_any_scope_menolak_token_yang_dicabut(app: Application) -> laravel::Result<()> {
    daftarkan_scope();
    let user = make_user().await?;
    let token = token_dengan_scope(&app, &user.email, "read write").await;
    tokens::revoke_access_token(&tokens::hash_token(&token)).await?;

    app.get("/api/check-any-scope")
        .token(&token)
        .await
        .assert_status(401);

    Ok(())
}

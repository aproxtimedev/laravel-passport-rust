//! Test status pencabutan token/code — padanan upstream
//! `tests/Feature/RevokedTest.php` (12 method): access token, auth
//! code, refresh token, dan device code bisa dipastikan dicabut,
//! dianggap dicabut bila tidak ditemukan, dan dianggap aktif bila
//! belum dicabut.

mod common;

use laravel::db::{self, col, values};
use laravel::testing::prelude::*;
use serde_json::json;

use common::{create, make_user, password_tokens, token_form};
use laravel_passport::clients::ClientRepository;
use laravel_passport::tokens;

/// Sisipkan satu auth code langsung ke database (nilai code-nya
/// diketahui supaya bisa ditukar lewat endpoint).
async fn sisipkan_auth_code(user_id: i64, client_id: &str, code: &str) -> laravel::Result<()> {
    let now = laravel::now().timestamp();
    db::table("oauth_auth_codes")
        .insert(values! {
            id: tokens::hash_token(code),
            user_id: user_id,
            client_id: client_id,
            redirect_uri: "https://client.example/callback",
            code_challenge: Option::<String>::None,
            code_challenge_method: Option::<String>::None,
            scopes: "[]",
            revoked: false,
            expires_at: laravel::now().plus(10.minutes()).timestamp(),
            created_at: now,
            updated_at: now,
        })
        .await?;
    Ok(())
}

/// Sisipkan satu device code langsung ke database.
async fn sisipkan_device_code(client_id: &str, device_code: &str) -> laravel::Result<()> {
    let now = laravel::now().timestamp();
    db::table("oauth_device_codes")
        .insert(values! {
            id: tokens::hash_token(device_code),
            user_id: Option::<i64>::None,
            client_id: client_id,
            user_code: tokens::hash_token("ABCD1234"),
            scopes: "[]",
            revoked: false,
            expires_at: laravel::now().plus(10.minutes()).timestamp(),
            last_polled_at: Option::<laravel::time::Timestamp>::None,
            created_at: now,
            updated_at: now,
        })
        .await?;
    Ok(())
}

#[laravel::test(app = create)]
async fn access_token_dicabut_tidak_bisa_dipakai(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (access, _) = password_tokens(&app, &user.email).await;
    let hash = tokens::hash_token(&access);

    // Belum dicabut: token dikenali.
    assert!(tokens::authenticate_bearer_token(&access).await?.is_some());
    assert!(!tokens::find_access_token(&hash).await?.unwrap().revoked);

    tokens::revoke_access_token(&hash).await?;

    // Sudah dicabut: guard menolak, dan barisnya bertanda revoked.
    assert!(tokens::authenticate_bearer_token(&access).await?.is_none());
    assert!(tokens::find_access_token(&hash).await?.unwrap().revoked);
    app.get("/api/me").token(&access).await.assert_status(401);

    // Token yang tidak ditemukan juga dianggap dicabut.
    assert!(
        tokens::authenticate_bearer_token("token-yang-tidak-ada")
            .await?
            .is_none()
    );

    Ok(())
}

#[laravel::test(app = create)]
async fn refresh_token_dicabut_tidak_bisa_dipakai(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (_, refresh) = password_tokens(&app, &user.email).await;
    let hash = tokens::hash_token(&refresh);

    assert!(!tokens::find_refresh_token(&hash).await?.unwrap().revoked);

    tokens::revoke_refresh_token(&hash).await?;
    assert!(tokens::find_refresh_token(&hash).await?.unwrap().revoked);

    // Refresh token yang dicabut tidak bisa menukar token baru.
    app.post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
        ]))
        .await
        .assert_json(json!({ "error": "invalid_grant" }));

    // Refresh token yang tidak ditemukan juga tidak ada.
    assert!(
        tokens::find_refresh_token(&tokens::hash_token("tidak-ada"))
            .await?
            .is_none()
    );

    Ok(())
}

#[laravel::test(app = create)]
async fn auth_code_dicabut_tidak_bisa_ditukar(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (client, secret) = ClientRepository::create_authorization_code_grant_client(
        "Test Client",
        &["https://client.example/callback".to_owned()],
        true,
        None,
        false,
    )
    .await?;
    let secret = secret.expect("client confidential punya secret");

    sisipkan_auth_code(user.id, &client.id, "kode-rahasia").await?;
    let hash = tokens::hash_token("kode-rahasia");
    assert!(!tokens::find_auth_code(&hash).await?.unwrap().revoked);

    tokens::revoke_auth_code(&hash).await?;
    assert!(tokens::find_auth_code(&hash).await?.unwrap().revoked);

    // Code yang dicabut tidak bisa ditukar token.
    app.post("/oauth/token")
        .form([
            ("grant_type", "authorization_code"),
            ("code", "kode-rahasia"),
            ("redirect_uri", "https://client.example/callback"),
            ("client_id", client.id.as_str()),
            ("client_secret", secret.as_str()),
        ])
        .await
        .assert_json(json!({ "error": "invalid_grant" }));

    // Code yang tidak ditemukan juga tidak ada.
    assert!(
        tokens::find_auth_code(&tokens::hash_token("tidak-ada"))
            .await?
            .is_none()
    );

    Ok(())
}

#[laravel::test(app = create)]
async fn device_code_dicabut_ditolak_dengan_access_denied(app: Application) -> laravel::Result<()> {
    let (client, secret) =
        ClientRepository::create_device_authorization_grant_client("Test Device", true, None)
            .await?;
    let secret = secret.expect("client device punya secret");

    sisipkan_device_code(&client.id, "device-rahasia").await?;
    let hash = tokens::hash_token("device-rahasia");
    assert!(!tokens::find_device_code(&hash).await?.unwrap().revoked);

    tokens::revoke_device_code(&hash).await?;
    assert!(tokens::find_device_code(&hash).await?.unwrap().revoked);

    // Device code yang dicabut (user menolak) -> access_denied.
    app.post("/oauth/token")
        .form([
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", "device-rahasia"),
            ("client_id", client.id.as_str()),
            ("client_secret", secret.as_str()),
        ])
        .await
        .assert_json(json!({ "error": "access_denied" }));

    // Device code yang tidak ditemukan juga tidak ada.
    assert!(
        tokens::find_device_code(&tokens::hash_token("tidak-ada"))
            .await?
            .is_none()
    );

    Ok(())
}

#[laravel::test(app = create)]
async fn refresh_token_gagal_setelah_semua_token_user_dicabut(
    app: Application,
) -> laravel::Result<()> {
    // Padanan `test_refresh_token_cannot_be_used_after_user_tokens_are
    // _revoked_after_purge` upstream: purge dulu, lalu cabut semua
    // token user — refresh token sesudahnya tidak bisa dipakai.
    let user = make_user().await?;
    let (_, refresh) = password_tokens(&app, &user.email).await;

    // Kedaluwarsakan access token 8 hari lalu, lalu purge (default:
    // hapus yang dicabut + yang kedaluwarsa lebih dari 168 jam).
    let (access, _) = password_tokens(&app, &user.email).await;
    db::table("oauth_access_tokens")
        .filter(col("id").eq(tokens::hash_token(&access)))
        .update(values! { expires_at: laravel::now().minus(8.days()).timestamp() })
        .await?;
    tokens::purge(true, Some(laravel::now().minus(168.hours()).timestamp())).await?;

    // Refresh token belum dicabut dan belum kedaluwarsa: masih ada.
    let refresh_hash = tokens::hash_token(&refresh);
    let refresh_row = tokens::find_refresh_token(&refresh_hash).await?;
    assert!(refresh_row.is_some());
    assert!(!refresh_row.unwrap().revoked);

    // Setelah semua token user dicabut, refresh tidak bisa dipakai.
    tokens::revoke_all_for_user(user.id).await?;
    app.post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
        ]))
        .await
        .assert_json(json!({ "error": "invalid_grant" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn purge_melindungi_access_token_dengan_refresh_token_hidup(
    app: Application,
) -> laravel::Result<()> {
    // Seperti upstream (`PurgeCommand`): access token yang refresh
    // token-nya masih hidup tidak boleh dihapus purge, karena token
    // itu masih bisa di-refresh.
    let user = make_user().await?;
    let (access, refresh) = password_tokens(&app, &user.email).await;

    // Kedaluwarsakan access token 8 hari lalu; refresh token masih
    // hidup 1 tahun.
    db::table("oauth_access_tokens")
        .filter(col("id").eq(tokens::hash_token(&access)))
        .update(values! { expires_at: laravel::now().minus(8.days()).timestamp() })
        .await?;
    tokens::purge(true, Some(laravel::now().minus(168.hours()).timestamp())).await?;
    assert!(
        tokens::find_access_token(&tokens::hash_token(&access))
            .await?
            .is_some(),
        "access token dilindungi refresh token yang masih hidup"
    );

    // Setelah refresh token dicabut, purge berikutnya menghapus
    // access token-nya.
    tokens::revoke_refresh_token(&tokens::hash_token(&refresh)).await?;
    tokens::purge(true, Some(laravel::now().minus(168.hours()).timestamp())).await?;
    assert!(
        tokens::find_access_token(&tokens::hash_token(&access))
            .await?
            .is_none(),
        "access token terhapus setelah refresh token-nya dicabut"
    );

    Ok(())
}

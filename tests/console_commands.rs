//! Test console command Passport — padanan upstream
//! `tests/Feature/Console/PurgeCommandTest.php`,
//! `tests/Feature/Console/HashCommandTest.php`, dan
//! `tests/Feature/KeysCommandTest.php`.
//!
//! Command dijalankan lewat `app.command(...)` (lihat panduan
//! framework "Testing commands"): `console.success` masuk stderr,
//! `console.line` masuk stdout.

mod common;

use laravel::db::{self, col, values};
use laravel::testing::prelude::*;
use serde_json::json;

use common::{create, make_user, password_tokens};
use laravel_passport::tokens;

/// Geser `expires_at` satu access token ke masa lalu lewat database.
async fn buat_token_kedaluwarsa(access: &str, jam_lalu: i64) -> laravel::Result<()> {
    db::table("oauth_access_tokens")
        .filter(col("id").eq(tokens::hash_token(access)))
        .update(values! { expires_at: laravel::now().minus(jam_lalu.hours()).timestamp() })
        .await?;
    Ok(())
}

/// Geser `expires_at` refresh token milik satu access token ke masa
/// lalu. Dipakai bila access token memang harus terhapus purge: tanpa
/// ini, access token dilindungi refresh token yang masih hidup.
async fn buat_refresh_token_kedaluwarsa(access: &str, jam_lalu: i64) -> laravel::Result<()> {
    db::table("oauth_refresh_tokens")
        .filter(col("access_token_id").eq(tokens::hash_token(access)))
        .update(values! { expires_at: laravel::now().minus(jam_lalu.hours()).timestamp() })
        .await?;
    Ok(())
}

/// Sisipkan satu auth code kedaluwarsa langsung ke database.
async fn sisipkan_auth_code_kedaluwarsa(user_id: i64) -> laravel::Result<()> {
    let now = laravel::now().timestamp();
    db::table("oauth_auth_codes")
        .insert(values! {
            id: tokens::hash_token("kode-kedaluwarsa"),
            user_id: user_id,
            client_id: "test-client",
            redirect_uri: "https://client.example/callback",
            code_challenge: Option::<String>::None,
            code_challenge_method: Option::<String>::None,
            scopes: "[]",
            revoked: false,
            expires_at: laravel::now().minus(200.hours()).timestamp(),
            created_at: now,
            updated_at: now,
        })
        .await?;
    Ok(())
}

/// Sisipkan satu device code kedaluwarsa langsung ke database.
async fn sisipkan_device_code_kedaluwarsa() -> laravel::Result<()> {
    let now = laravel::now().timestamp();
    db::table("oauth_device_codes")
        .insert(values! {
            id: tokens::hash_token("device-kedaluwarsa"),
            user_id: Option::<i64>::None,
            client_id: "test-client",
            user_code: tokens::hash_token("ABCD1234"),
            scopes: "[]",
            revoked: false,
            expires_at: laravel::now().minus(200.hours()).timestamp(),
            last_polled_at: Option::<laravel::time::Timestamp>::None,
            created_at: now,
            updated_at: now,
        })
        .await?;
    Ok(())
}

#[laravel::test(app = create)]
async fn passport_keys_menjelaskan_tidak_ada_kunci(app: Application) -> laravel::Result<()> {
    // Padanan KeysCommandTest: upstream membuat pasangan kunci RSA,
    // crate ini menjelaskan kenapa tidak ada kunci yang dibuat.
    app.command("passport:keys")
        .await
        .assert_successful()
        .assert_output_contains("tidak memakai kunci enkripsi");

    Ok(())
}

#[laravel::test(app = create)]
async fn passport_client_command_membuat_client_personal(app: Application) -> laravel::Result<()> {
    app.command_args(["passport:client", "Klien CLI", "--personal"])
        .await
        .assert_successful()
        .assert_error_output_contains("dibuat");

    app.assert_database_has("oauth_clients", json!({ "name": "Klien CLI" }))
        .await;

    Ok(())
}

#[laravel::test(app = create)]
async fn passport_purge_menghapus_token_yang_dicabut(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (dicabut, _) = password_tokens(&app, &user.email).await;
    let (hidup, _) = password_tokens(&app, &user.email).await;
    tokens::revoke_access_token(&tokens::hash_token(&dicabut)).await?;

    app.command("passport:purge --revoked")
        .await
        .assert_successful()
        .assert_error_output_contains(
            "Dihapus: 1 access token, 1 refresh token, 0 auth code, 0 device code.",
        );

    // Token yang dicabut (dan refresh token-nya) terhapus; yang
    // hidup tetap ada.
    app.assert_database_missing(
        "oauth_access_tokens",
        json!({ "id": tokens::hash_token(&dicabut) }),
    )
    .await;
    app.assert_database_has(
        "oauth_access_tokens",
        json!({ "id": tokens::hash_token(&hidup) }),
    )
    .await;

    Ok(())
}

#[laravel::test(app = create)]
async fn passport_purge_menghapus_token_kedaluwarsa(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (kedaluwarsa, _) = password_tokens(&app, &user.email).await;
    let (hidup, _) = password_tokens(&app, &user.email).await;
    buat_token_kedaluwarsa(&kedaluwarsa, 200).await?;
    // Refresh token-nya juga dikedaluwarsakan, kalau tidak access
    // token dilindungi refresh token yang masih hidup.
    buat_refresh_token_kedaluwarsa(&kedaluwarsa, 200).await?;

    app.command("passport:purge --expired")
        .await
        .assert_successful()
        .assert_error_output_contains(
            "Dihapus: 1 access token, 1 refresh token, 0 auth code, 0 device code.",
        );

    app.assert_database_missing(
        "oauth_access_tokens",
        json!({ "id": tokens::hash_token(&kedaluwarsa) }),
    )
    .await;
    app.assert_database_has(
        "oauth_access_tokens",
        json!({ "id": tokens::hash_token(&hidup) }),
    )
    .await;

    Ok(())
}

#[laravel::test(app = create)]
async fn passport_purge_tanpa_flag_menghapus_dicabut_dan_kedaluwarsa(
    app: Application,
) -> laravel::Result<()> {
    let user = make_user().await?;
    let (dicabut, _) = password_tokens(&app, &user.email).await;
    let (kedaluwarsa, _) = password_tokens(&app, &user.email).await;
    let (hidup, _) = password_tokens(&app, &user.email).await;
    tokens::revoke_access_token(&tokens::hash_token(&dicabut)).await?;
    buat_token_kedaluwarsa(&kedaluwarsa, 200).await?;

    // Tanpa flag: hapus yang dicabut DAN yang kedaluwarsa (seperti
    // upstream). Refresh token milik token yang dicabut ikut
    // terhapus; token kedaluwarsa yang refresh token-nya masih hidup
    // dilindungi purge, jadi tetap ada.
    app.command("passport:purge")
        .await
        .assert_successful()
        .assert_error_output_contains(
            "Dihapus: 1 access token, 1 refresh token, 0 auth code, 0 device code.",
        );

    app.assert_database_has(
        "oauth_access_tokens",
        json!({ "id": tokens::hash_token(&kedaluwarsa) }),
    )
    .await;
    app.assert_database_has(
        "oauth_access_tokens",
        json!({ "id": tokens::hash_token(&hidup) }),
    )
    .await;

    Ok(())
}

#[laravel::test(app = create)]
async fn passport_purge_by_hours_menahan_token_baru_kedaluwarsa(
    app: Application,
) -> laravel::Result<()> {
    let user = make_user().await?;
    let (baru_kedaluwarsa, _) = password_tokens(&app, &user.email).await;
    buat_token_kedaluwarsa(&baru_kedaluwarsa, 2).await?;
    buat_refresh_token_kedaluwarsa(&baru_kedaluwarsa, 2).await?;

    // Kedaluwarsa 2 jam lalu: masih di dalam jendela 168 jam.
    app.command("passport:purge --expired --hours 168")
        .await
        .assert_successful()
        .assert_error_output_contains("Dihapus: 0 access token");
    app.assert_database_has(
        "oauth_access_tokens",
        json!({ "id": tokens::hash_token(&baru_kedaluwarsa) }),
    )
    .await;

    // Dengan --hours 1, token yang sama sudah lewat batas.
    app.command("passport:purge --expired --hours 1")
        .await
        .assert_successful()
        .assert_error_output_contains("Dihapus: 1 access token, 1 refresh token");
    app.assert_database_missing(
        "oauth_access_tokens",
        json!({ "id": tokens::hash_token(&baru_kedaluwarsa) }),
    )
    .await;

    Ok(())
}

#[laravel::test(app = create)]
async fn passport_purge_menghapus_code_kedaluwarsa(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    sisipkan_auth_code_kedaluwarsa(user.id).await?;
    sisipkan_device_code_kedaluwarsa().await?;

    app.command("passport:purge --expired")
        .await
        .assert_successful()
        .assert_error_output_contains(
            "Dihapus: 0 access token, 0 refresh token, 1 auth code, 1 device code.",
        );

    app.assert_database_missing(
        "oauth_auth_codes",
        json!({ "id": tokens::hash_token("kode-kedaluwarsa") }),
    )
    .await;
    app.assert_database_missing(
        "oauth_device_codes",
        json!({ "id": tokens::hash_token("device-kedaluwarsa") }),
    )
    .await;

    Ok(())
}

/// Padanan HashCommandTest upstream: crate ini tidak punya command
/// `passport:hash`, jadi yang diuji adalah fungsi hash/verify secret
/// yang dipakai command `passport:client` dan otentikasi client.
#[test]
fn hash_secret_deterministik_dan_verify_secret() {
    // Hash yang sama untuk input yang sama; input berbeda -> hash
    // berbeda.
    assert_eq!(
        tokens::hash_secret("rahasia"),
        tokens::hash_secret("rahasia")
    );
    assert_ne!(
        tokens::hash_secret("rahasia"),
        tokens::hash_secret("rahasia-lain")
    );

    let hash = tokens::hash_secret("rahasia");
    assert!(tokens::verify_secret("rahasia", &hash));
    assert!(!tokens::verify_secret("salah", &hash));
    assert!(!tokens::verify_secret("", &hash));

    // Hash yang diubah satu karakter ditolak, dan nilai yang bukan
    // hex ditolak (bukan panic).
    let mut diubah = hash.clone();
    diubah.replace_range(0..1, "0");
    assert!(!tokens::verify_secret("rahasia", &diubah));
    assert!(!tokens::verify_secret("rahasia", "bukan-hex"));
    assert!(!tokens::verify_secret("rahasia", ""));
}

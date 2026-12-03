mod common;

use laravel::testing::prelude::*;
use serde_json::json;

use common::{create, make_user, password_tokens};
use laravel_passport::clients::ClientRepository;
use laravel_passport::personal::create_token;
use laravel_passport::scopes::Passport;
use laravel_passport::tokens;

#[laravel::test(app = create)]
async fn management_requires_bearer_token(app: Application) -> laravel::Result<()> {
    app.get("/oauth/clients").await.assert_status(401);
    app.get("/oauth/tokens").await.assert_status(401);
    app.get("/oauth/personal-access-tokens")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn clients_crud(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (access_token, _) = password_tokens(&app, &user.email).await;

    // Daftar kosong dulu.
    app.get("/oauth/clients")
        .token(&access_token)
        .await
        .assert_json(json!([]));

    // Buat client.
    let response = app
        .post("/oauth/clients")
        .token(&access_token)
        .json(json!({
            "name": "Aplikasi Pihak Ketiga",
            "redirect_uris": ["https://third.example/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
        }))
        .await;
    response.assert_status(201);
    let client_id = response.json()["id"].as_str().unwrap().to_owned();
    response.assert_json_path("name", "Aplikasi Pihak Ketiga");

    // Daftar sekarang berisi satu client.
    let list = app.get("/oauth/clients").token(&access_token).await;
    list.assert_json_count(1);

    // Ubah nama.
    app.put(format!("/oauth/clients/{client_id}"))
        .token(&access_token)
        .json(json!({ "name": "Aplikasi Baru" }))
        .await
        .assert_json_path("name", "Aplikasi Baru");

    // Hapus client.
    app.delete(format!("/oauth/clients/{client_id}"))
        .token(&access_token)
        .await
        .assert_json(json!({ "revoked": true }));

    app.get("/oauth/clients")
        .token(&access_token)
        .await
        .assert_json(json!([]));

    Ok(())
}

#[laravel::test(app = create)]
async fn clients_are_scoped_to_their_owner(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (access_token, _) = password_tokens(&app, &user.email).await;

    // Client milik user lain (dibuat langsung di repository).
    let (other, _) = ClientRepository::create_authorization_code_grant_client(
        "Milik Orang Lain",
        &["https://other.example/callback".to_owned()],
        true,
        Some(9999),
        false,
    )
    .await?;

    // Tidak terlihat di daftar, dan tidak bisa diubah/dihapus.
    app.get("/oauth/clients")
        .token(&access_token)
        .await
        .assert_json(json!([]));
    app.delete(format!("/oauth/clients/{}", other.id))
        .token(&access_token)
        .await
        .assert_status(404);

    Ok(())
}

#[laravel::test(app = create)]
async fn tokens_list_and_revoke(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (access_token, _) = password_tokens(&app, &user.email).await;

    let list = app.get("/oauth/tokens").token(&access_token).await;
    list.assert_json_count(1);
    let token_id = list.json()[0]["id"].as_str().unwrap().to_owned();

    app.delete(format!("/oauth/tokens/{token_id}"))
        .token(&access_token)
        .await
        .assert_json(json!({ "revoked": true }));

    // Token yang dicabut tidak bisa lagi dipakai.
    app.get("/api/me")
        .token(&access_token)
        .await
        .assert_status(401);
    app.get("/oauth/tokens")
        .token(&access_token)
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn scopes_list_returns_registered_scopes(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (access_token, _) = password_tokens(&app, &user.email).await;

    Passport::tokens_can(&[("read", "Membaca data"), ("write", "Mengubah data")]);

    let response = app.get("/oauth/scopes").token(&access_token).await;
    response.assert_status(200);
    response.assert_json(json!([
        { "id": "read", "description": "Membaca data" },
        { "id": "write", "description": "Mengubah data" },
    ]));

    Ok(())
}

#[laravel::test(app = create)]
async fn personal_access_tokens_crud_and_create_token_helper(
    app: Application,
) -> laravel::Result<()> {
    let user = make_user().await?;
    let (access_token, _) = password_tokens(&app, &user.email).await;

    // Personal access client harus ada dulu.
    ClientRepository::create_personal_access_grant_client("Test Personal", None).await?;

    // Buat lewat API.
    let response = app
        .post("/oauth/personal-access-tokens")
        .token(&access_token)
        .json(json!({ "name": "Token CLI", "scopes": [] }))
        .await;
    response.assert_status(201);
    let personal_token = response.json()["accessToken"].as_str().unwrap().to_owned();
    let personal_id = response.json()["accessTokenId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!personal_token.is_empty());

    // Token personal bisa dipakai di guard.
    app.get("/api/me")
        .token(&personal_token)
        .await
        .assert_json(json!({ "email": "budi@example.com" }));

    // Terdaftar di daftar personal token (token grant password tidak
    // punya nama, jadi tidak masuk daftar ini).
    app.get("/oauth/personal-access-tokens")
        .token(&access_token)
        .await
        .assert_json_count(1);

    // Buat lewat helper `create_token()` (padanan `HasApiTokens`).
    let result = create_token(user.id, "Token Helper", &[]).await?;
    assert!(!result.access_token.is_empty());
    app.get("/api/me")
        .token(&result.access_token)
        .await
        .assert_ok();

    // Cabut token personal lewat API.
    app.delete(format!("/oauth/personal-access-tokens/{personal_id}"))
        .token(&access_token)
        .await
        .assert_json(json!({ "revoked": true }));
    app.get("/api/me")
        .token(&personal_token)
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn personal_access_token_with_unknown_scope_is_rejected(
    app: Application,
) -> laravel::Result<()> {
    let user = make_user().await?;
    let (access_token, _) = password_tokens(&app, &user.email).await;
    ClientRepository::create_personal_access_grant_client("Test Personal", None).await?;

    app.post("/oauth/personal-access-tokens")
        .token(&access_token)
        .json(json!({ "name": "Token Buruk", "scopes": ["tidak-ada"] }))
        .await
        .assert_status(400);

    Ok(())
}

/// --- Perdalam management API (padanan upstream ClientControllerTest,
/// PersonalAccessTokenControllerTest, AuthorizedAccessTokenControllerTest) ---

#[laravel::test(app = create)]
async fn client_create_requires_name(app: Application) -> laravel::Result<()> {
    // Padanan `ClientControllerTest::test_clients_require_valid_attributes`:
    // nama kosong ditolak 422.
    let user = make_user().await?;
    let (access_token, _) = password_tokens(&app, &user.email).await;

    app.post("/oauth/clients")
        .token(&access_token)
        .json(json!({ "name": "" }))
        .await
        .assert_status(422);

    Ok(())
}

#[laravel::test(app = create)]
async fn client_create_public_returns_null_secret(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (access_token, _) = password_tokens(&app, &user.email).await;

    let response = app
        .post("/oauth/clients")
        .token(&access_token)
        .json(json!({
            "name": "Client Public",
            "redirect_uris": ["https://client.example/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "public": true,
        }))
        .await;
    response.assert_status(201);
    response.assert_json_path("secret", serde_json::Value::Null);

    Ok(())
}

#[laravel::test(app = create)]
async fn client_update_other_user_returns_404(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (access_token, _) = password_tokens(&app, &user.email).await;

    let (other, _) = ClientRepository::create_authorization_code_grant_client(
        "Milik Orang Lain",
        &["https://other.example/callback".to_owned()],
        true,
        Some(9999),
        false,
    )
    .await?;

    app.put(format!("/oauth/clients/{}", other.id))
        .token(&access_token)
        .json(json!({ "name": "Diambil Alih" }))
        .await
        .assert_status(404);

    Ok(())
}

#[laravel::test(app = create)]
async fn token_list_hides_revoked_tokens(app: Application) -> laravel::Result<()> {
    // Padanan `AuthorizedAccessTokenControllerTest`: daftar token hanya
    // menampilkan token yang masih aktif.
    let user = make_user().await?;
    let (pertama, _) = password_tokens(&app, &user.email).await;
    let (kedua, _) = password_tokens(&app, &user.email).await;

    app.get("/oauth/tokens")
        .token(&pertama)
        .await
        .assert_json_count(2);

    tokens::revoke_access_token(&tokens::hash_token(&pertama)).await?;

    app.get("/oauth/tokens")
        .token(&kedua)
        .await
        .assert_json_count(1);

    Ok(())
}

#[laravel::test(app = create)]
async fn token_delete_unknown_returns_404(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (access_token, _) = password_tokens(&app, &user.email).await;

    app.delete("/oauth/tokens/token-yang-tidak-ada")
        .token(&access_token)
        .await
        .assert_status(404);

    Ok(())
}

#[laravel::test(app = create)]
async fn personal_token_create_requires_name(app: Application) -> laravel::Result<()> {
    // Padanan `PersonalAccessTokenControllerTest::
    // test_tokens_require_valid_attributes`: nama kosong ditolak 422.
    let user = make_user().await?;
    let (access_token, _) = password_tokens(&app, &user.email).await;
    ClientRepository::create_personal_access_grant_client("Test Personal", None).await?;

    app.post("/oauth/personal-access-tokens")
        .token(&access_token)
        .json(json!({ "name": "", "scopes": [] }))
        .await
        .assert_status(422);

    Ok(())
}

#[laravel::test(app = create)]
async fn personal_token_delete_unknown_returns_404(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (access_token, _) = password_tokens(&app, &user.email).await;
    ClientRepository::create_personal_access_grant_client("Test Personal", None).await?;

    app.delete("/oauth/personal-access-tokens/token-yang-tidak-ada")
        .token(&access_token)
        .await
        .assert_status(404);

    Ok(())
}

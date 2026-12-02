mod common;

use laravel::testing::prelude::*;
use serde_json::json;

use common::{create, make_user};
use laravel_passport::clients::ClientRepository;

async fn make_device_client() -> laravel::Result<(String, String)> {
    let (client, secret) =
        ClientRepository::create_device_authorization_grant_client("Test Device", true, None)
            .await?;
    Ok((client.id, secret.expect("client device punya secret")))
}

fn device_code_form<'a>(client_id: &'a str, client_secret: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![("client_id", client_id), ("client_secret", client_secret)]
}

#[laravel::test(app = create)]
async fn device_flow_issues_tokens_after_user_approval(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (client_id, client_secret) = make_device_client().await?;

    // 1. Perangkat meminta device code + user code.
    let response = app
        .post("/oauth/device/code")
        .form(device_code_form(&client_id, &client_secret))
        .await;
    response.assert_status(200);
    let body = response.json();
    let device_code = body["device_code"].as_str().unwrap().to_owned();
    let user_code = body["user_code"].as_str().unwrap().to_owned();
    assert_eq!(user_code.len(), 8);
    assert_eq!(body["expires_in"], json!(600));
    assert_eq!(body["interval"], json!(5));
    assert!(
        body["verification_uri_complete"]
            .as_str()
            .unwrap()
            .contains(&user_code)
    );

    // 2. Polling sebelum approve: masih menunggu.
    let poll = |app: &Application| {
        app.post("/oauth/token").form([
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code.as_str()),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
        ])
    };
    poll(&app)
        .await
        .assert_json(json!({ "error": "authorization_pending" }));

    // 3. User memasukkan user code di halaman device.
    let form = app.get("/oauth/device").acting_as(&user).await;
    form.assert_ok().assert_see("Aktivasi perangkat");

    app.post("/oauth/device")
        .acting_as(&user)
        .with_cookies_from(&form)
        .form([("user_code", user_code.as_str())])
        .await
        .assert_see("Perangkat terhubung");

    // 4. Polling setelah approve: token diterbitkan.
    let response = poll(&app).await;
    response.assert_status(200);
    response.assert_json(json!({ "token_type": "Bearer" }));
    let access_token = response.json()["access_token"].as_str().unwrap().to_owned();

    app.get("/api/me")
        .token(&access_token)
        .await
        .assert_json(json!({ "email": "budi@example.com" }));

    // 5. Device code sekali pakai.
    poll(&app)
        .await
        .assert_json(json!({ "error": "invalid_grant" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn device_polling_too_fast_returns_slow_down(app: Application) -> laravel::Result<()> {
    let (client_id, client_secret) = make_device_client().await?;

    let response = app
        .post("/oauth/device/code")
        .form(device_code_form(&client_id, &client_secret))
        .await;
    let device_code = response.json()["device_code"].as_str().unwrap().to_owned();

    let poll = |app: &Application| {
        app.post("/oauth/token").form([
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code.as_str()),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
        ])
    };

    // Poll pertama: pending. Poll kedua langsung setelahnya (di bawah
    // interval 5 detik): slow_down.
    poll(&app)
        .await
        .assert_json(json!({ "error": "authorization_pending" }));
    poll(&app)
        .await
        .assert_json(json!({ "error": "slow_down" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn device_approve_with_wrong_code_shows_error(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;

    let form = app.get("/oauth/device").acting_as(&user).await;
    form.assert_ok();

    // Kode salah: redirect kembali ke halaman device dengan pesan error
    // yang disimpan di session.
    let denied = app
        .post("/oauth/device")
        .acting_as(&user)
        .with_cookies_from(&form)
        .form([("user_code", "ZZZZZZZZ")])
        .await;
    denied.assert_redirect_to("/oauth/device");

    app.get("/oauth/device")
        .acting_as(&user)
        .with_cookies_from(&denied)
        .await
        .assert_see("Kode tidak ditemukan");

    Ok(())
}

#[laravel::test(app = create)]
async fn device_code_requires_device_grant_client(app: Application) -> laravel::Result<()> {
    // Client password grant (bukan device) tidak boleh minta device code.
    let (client, secret) =
        ClientRepository::create_password_grant_client("Password Client", None, true).await?;
    let secret = secret.expect("client password punya secret");

    app.post("/oauth/device/code")
        .form(device_code_form(&client.id, &secret))
        .await
        .assert_json(json!({ "error": "unauthorized_client" }));

    Ok(())
}

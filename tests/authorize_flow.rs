mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::testing::prelude::*;
use serde_json::json;
use sha2::{Digest, Sha256};

use common::{create, make_user};
use laravel_passport::clients::ClientRepository;

const REDIRECT_URI: &str = "https://client.example/callback";
/// Contoh dari RFC 7636 (verifier + challenge yang sudah diketahui).
const CODE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CODE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

async fn make_client() -> laravel::Result<(String, String)> {
    let (client, secret) = ClientRepository::create_authorization_code_grant_client(
        "Test Client",
        &[REDIRECT_URI.to_owned()],
        true,
        None,
        false,
    )
    .await?;
    Ok((client.id, secret.expect("client confidential punya secret")))
}

fn authorize_url(client_id: &str) -> String {
    format!(
        "/oauth/authorize?client_id={client_id}&redirect_uri={REDIRECT_URI}\
         &response_type=code&state=xyz&code_challenge={CODE_CHALLENGE}&code_challenge_method=S256"
    )
}

/// Ambil `auth_token` dari hidden input halaman consent.
fn extract_auth_token(html: &str) -> String {
    let marker = "name=\"auth_token\" value=\"";
    let start = html
        .find(marker)
        .expect("halaman consent berisi auth_token")
        + marker.len();
    let end = html[start..].find('"').expect("auth_token tertutup kutip") + start;
    html[start..end].to_owned()
}

/// Ambil `code` dari URL redirect `...?code=...&state=...`.
fn extract_code(location: &str) -> String {
    let url = url::Url::parse(location).expect("redirect URL valid");
    url.query_pairs()
        .find(|(key, _)| key == "code")
        .expect("redirect berisi code")
        .1
        .into_owned()
}

#[laravel::test(app = create)]
async fn guest_is_redirected_to_login(app: Application) -> laravel::Result<()> {
    let (client_id, _) = make_client().await?;

    app.get(authorize_url(&client_id))
        .await
        .assert_redirect_contains("/login");

    Ok(())
}

#[laravel::test(app = create)]
async fn authorize_rejects_unknown_client_and_redirect_uri(
    app: Application,
) -> laravel::Result<()> {
    let user = make_user().await?;

    // Client tidak dikenal.
    app.get("/oauth/authorize?client_id=tidak-ada&response_type=code")
        .acting_as(&user)
        .await
        .assert_status(400);

    // Redirect URI tidak terdaftar.
    let (client_id, _) = make_client().await?;
    app.get(format!(
        "/oauth/authorize?client_id={client_id}&redirect_uri=https://evil.example/cb&response_type=code"
    ))
    .acting_as(&user)
    .await
    .assert_status(400);

    Ok(())
}

#[laravel::test(app = create)]
async fn pkce_flow_issues_code_and_exchanges_it_for_tokens(
    app: Application,
) -> laravel::Result<()> {
    // Sanity check: challenge RFC 7636 cocok dengan verifier.
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(CODE_VERIFIER.as_bytes())),
        CODE_CHALLENGE
    );

    let user = make_user().await?;
    let (client_id, client_secret) = make_client().await?;

    // 1. Halaman consent.
    let consent = app.get(authorize_url(&client_id)).acting_as(&user).await;
    consent.assert_ok().assert_see("Test Client");
    let auth_token = extract_auth_token(&consent.text());

    // 2. Approve -> redirect membawa auth code.
    let approved = app
        .post("/oauth/authorize")
        .acting_as(&user)
        .with_cookies_from(&consent)
        .form([("auth_token", auth_token.as_str()), ("approved", "1")])
        .await;
    approved.assert_redirect_contains(REDIRECT_URI);
    let location = approved
        .header("location")
        .expect("header location")
        .to_owned();
    assert!(location.contains("state=xyz"));
    let code = extract_code(&location);

    // 3. Tukar code dengan token (PKCE verifier harus cocok).
    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
        ])
        .await;
    response.assert_status(200);
    response.assert_json(json!({ "token_type": "Bearer" }));
    let access_token = response.json()["access_token"].as_str().unwrap().to_owned();

    app.get("/api/me")
        .token(&access_token)
        .await
        .assert_json(json!({ "email": "budi@example.com" }));

    // Code sekali pakai: tukar kedua kali gagal.
    app.post("/oauth/token")
        .form([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
        ])
        .await
        .assert_json(json!({ "error": "invalid_grant" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn pkce_flow_rejects_wrong_verifier(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (client_id, client_secret) = make_client().await?;

    let consent = app.get(authorize_url(&client_id)).acting_as(&user).await;
    let auth_token = extract_auth_token(&consent.text());
    let approved = app
        .post("/oauth/authorize")
        .acting_as(&user)
        .with_cookies_from(&consent)
        .form([("auth_token", auth_token.as_str()), ("approved", "1")])
        .await;
    let code = extract_code(approved.header("location").unwrap());

    app.post("/oauth/token")
        .form([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", "verifier-yang-salah"),
            ("client_id", client_id.as_str()),
            ("client_secret", client_secret.as_str()),
        ])
        .await
        .assert_json(json!({ "error": "invalid_grant" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn authorize_deny_redirects_with_access_denied(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (client_id, _) = make_client().await?;

    let consent = app.get(authorize_url(&client_id)).acting_as(&user).await;
    let auth_token = extract_auth_token(&consent.text());

    app.post("/oauth/authorize")
        .acting_as(&user)
        .with_cookies_from(&consent)
        .form([("auth_token", auth_token.as_str()), ("approved", "0")])
        .await
        .assert_redirect_contains("error=access_denied");

    Ok(())
}

#[laravel::test(app = create)]
async fn auth_token_is_single_use(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (client_id, _) = make_client().await?;

    let consent = app.get(authorize_url(&client_id)).acting_as(&user).await;
    let auth_token = extract_auth_token(&consent.text());

    // Approve pertama berhasil.
    app.post("/oauth/authorize")
        .acting_as(&user)
        .with_cookies_from(&consent)
        .form([("auth_token", auth_token.as_str()), ("approved", "1")])
        .await
        .assert_redirect();

    // Approve kedua dengan token yang sama ditolak (403).
    app.post("/oauth/authorize")
        .acting_as(&user)
        .with_cookies_from(&consent)
        .form([("auth_token", auth_token.as_str()), ("approved", "1")])
        .await
        .assert_status(403);

    Ok(())
}

//! Test grant token Passport, termasuk grant `social`.
//!
//! Test grant `social` Apple sengaja menahan `JWKS_TEST_LOCK` (std
//! Mutex) melewati `await` supaya cache JWKS global tidak dipakai silang
//! antar test — clippy `await_holding_lock` dimatikan untuk file ini
//! karena itu disengaja dan lock-nya hanya dipegang selama satu test.

#![allow(clippy::await_holding_lock)]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::db::{self, col, values};
use laravel::http::client;
use laravel::testing::prelude::*;
use rsa::pkcs1v15::SigningKey;
use rsa::sha2::Sha256;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::json;

use common::{configure, create, make_user, password_tokens, token_form};
use laravel_passport::clients::ClientRepository;
use laravel_passport::scopes::Passport;
use laravel_passport::tokens;

/// Test grant `social` Apple memakai JWKS palsu di URL yang sama dengan
/// kunci yang dibuat per test, sementara cache JWKS bersifat global
/// (satu proses test). Supaya test tidak saling memakai cache, keduanya
/// mengunci [`JWKS_TEST_LOCK`] dan memanggil `clear_jwks_cache()` dulu.
static JWKS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[laravel::test(app = create)]
async fn password_grant_issues_tokens_and_guard_allows_me(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;

    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "password"),
            ("username", user.email.as_str()),
            ("password", "secret123"),
        ]))
        .await;

    response.assert_status(200);
    response.assert_json(json!({
        "token_type": "Bearer",
        "expires_in": 31_536_000,
    }));
    let access_token = response.json()["access_token"]
        .as_str()
        .expect("access token in response")
        .to_owned();

    app.get("/api/me")
        .token(&access_token)
        .await
        .assert_json(json!({ "email": "budi@example.com" }));

    // Tanpa bearer token, route yang dilindungi menolak.
    app.get("/api/me").await.assert_status(401);

    // Token acak juga ditolak.
    app.get("/api/me")
        .token("not-a-real-token")
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn password_grant_rejects_wrong_password_and_wrong_client(
    app: Application,
) -> laravel::Result<()> {
    let user = make_user().await?;

    app.post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "password"),
            ("username", user.email.as_str()),
            ("password", "wrong-password"),
        ]))
        .await
        .assert_json(json!({ "error": "invalid_grant" }));

    app.post("/oauth/token")
        .form([
            ("grant_type", "password"),
            ("username", user.email.as_str()),
            ("password", "secret123"),
            ("client_id", "test-client"),
            ("client_secret", "wrong-secret"),
        ])
        .await
        .assert_json(json!({ "error": "invalid_client" }));

    app.post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "password"),
            ("username", "nobody@example.com"),
            ("password", "secret123"),
        ]))
        .await
        .assert_json(json!({ "error": "invalid_grant" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn refresh_token_rotates_and_old_token_is_rejected(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;
    let (old_access, old_refresh) = password_tokens(&app, &user.email).await;

    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", old_refresh.as_str()),
        ]))
        .await;
    response.assert_status(200);
    let new_body = response.json();
    let new_access = new_body["access_token"].as_str().unwrap().to_owned();
    assert_ne!(old_access, new_access);

    // Refresh token lama tidak bisa dipakai dua kali.
    app.post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", old_refresh.as_str()),
        ]))
        .await
        .assert_json(json!({ "error": "invalid_grant" }));

    // Access token lama ikut tercabut saat rotasi.
    app.get("/api/me")
        .token(&old_access)
        .await
        .assert_status(401);
    app.get("/api/me").token(&new_access).await.assert_ok();

    Ok(())
}

#[laravel::test(app = create)]
async fn client_credentials_grant_issues_access_token_without_refresh_token(
    app: Application,
) -> laravel::Result<()> {
    let (client, secret) =
        ClientRepository::create_client_credentials_grant_client("Test CC").await?;
    let secret = secret.expect("client credentials client punya secret");

    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "client_credentials"),
            ("client_id", client.id.as_str()),
            ("client_secret", secret.as_str()),
        ])
        .await;

    response.assert_status(200);
    response.assert_json(json!({ "token_type": "Bearer" }));
    response.assert_json_missing_path("refresh_token");

    // Token client credentials tidak punya user, jadi guard menolaknya.
    let access_token = response.json()["access_token"].as_str().unwrap().to_owned();
    app.get("/api/me")
        .token(&access_token)
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn unknown_scope_is_rejected(app: Application) -> laravel::Result<()> {
    let user = make_user().await?;

    app.post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "password"),
            ("username", user.email.as_str()),
            ("password", "secret123"),
            ("scope", "admin:delete"),
        ]))
        .await
        .assert_json(json!({ "error": "invalid_scope" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn social_grant_with_google_issues_tokens(app: Application) -> laravel::Result<()> {
    let _http = client::fake()
        .with(
            "oauth2.googleapis.com/tokeninfo*",
            json!({
                "aud": "google-client-id",
                "expires_in": "3600",
                "email": "taylor@laravel.com",
                "email_verified": "true",
            }),
        )
        .with(
            "googleapis.com/oauth2/v2/userinfo",
            json!({
                "id": "google-123",
                "email": "taylor@laravel.com",
                "verified_email": true,
                "name": "Taylor Otwell",
            }),
        );

    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "social"),
            ("provider", "google"),
            ("access_token", "google-access-token"),
        ]))
        .await;

    response.assert_status(200);
    response.assert_json(json!({ "token_type": "Bearer" }));

    app.assert_database_has(
        "test_users",
        json!({ "email": "taylor@laravel.com", "provider_id": "google-123" }),
    )
    .await;

    Ok(())
}

#[laravel::test(app = create)]
async fn social_grant_with_google_rejects_an_invalid_provider_token(
    app: Application,
) -> laravel::Result<()> {
    let _http = client::fake().with(
        "oauth2.googleapis.com/tokeninfo*",
        client::response().status(401).json(json!({})),
    );

    app.post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "social"),
            ("provider", "google"),
            ("access_token", "bad-token"),
        ]))
        .await
        .assert_json(json!({ "error": "invalid_grant" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn social_grant_with_apple_verifies_the_jwks_signature(
    app: Application,
) -> laravel::Result<()> {
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_passport::social::clear_jwks_cache();
    let (private_key, public_key) = test_keypair();
    let _http = client::fake().with("appleid.apple.com/auth/keys", apple_jwks(&public_key));

    let id_token = signed_apple_id_token(&private_key);

    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "social"),
            ("provider", "apple"),
            ("access_token", id_token.as_str()),
        ]))
        .await;

    response.assert_status(200);
    response.assert_json(json!({ "token_type": "Bearer" }));

    app.assert_database_has(
        "test_users",
        json!({
            "email": "taylor@privaterelay.appleid.com",
            "provider_id": "apple-123",
        }),
    )
    .await;

    Ok(())
}

#[laravel::test(app = create)]
async fn social_grant_with_apple_rejects_a_tampered_id_token(
    app: Application,
) -> laravel::Result<()> {
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_passport::social::clear_jwks_cache();
    let (private_key, public_key) = test_keypair();
    let _http = client::fake().with("appleid.apple.com/auth/keys", apple_jwks(&public_key));

    // Payload diubah setelah ditandatangani: signature tidak lagi cocok.
    let id_token = signed_apple_id_token(&private_key);
    let mut parts: Vec<&str> = id_token.split('.').collect();
    let tampered_payload = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": "https://appleid.apple.com",
            "aud": "com.example.web",
            "sub": "apple-999",
            "email": "attacker@example.com",
            "email_verified": true,
            "exp": 2_000_000_000,
        })
        .to_string(),
    );
    parts[1] = tampered_payload.as_str();
    let tampered = parts.join(".");

    app.post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "social"),
            ("provider", "apple"),
            ("access_token", tampered.as_str()),
        ]))
        .await
        .assert_json(json!({ "error": "invalid_grant" }));

    Ok(())
}

/// Pasangan kunci RSA 1024-bit khusus test (cepat dibuat, tidak dipakai
/// di tempat lain). Kunci publiknya dipalsukan sebagai JWKS Apple.
fn test_keypair() -> (RsaPrivateKey, RsaPublicKey) {
    let private_key =
        RsaPrivateKey::new(&mut rand::rngs::OsRng, 1024).expect("test RSA keypair generates");
    let public_key = private_key.to_public_key();
    (private_key, public_key)
}

fn apple_jwks(public_key: &RsaPublicKey) -> serde_json::Value {
    apple_jwks_with_kid(public_key, "test-key")
}

fn apple_jwks_with_kid(public_key: &RsaPublicKey, kid: &str) -> serde_json::Value {
    json!({
        "keys": [{
            "kty": "RSA",
            "kid": kid,
            "use": "sig",
            "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be()),
        }],
    })
}

/// ID token Apple yang benar-benar ditandatangani kunci test di atas.
fn signed_apple_id_token(private_key: &RsaPrivateKey) -> String {
    signed_apple_id_token_with_kid(private_key, "test-key")
}

fn signed_apple_id_token_with_kid(private_key: &RsaPrivateKey, kid: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(json!({ "alg": "RS256", "kid": kid }).to_string());
    let payload = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": "https://appleid.apple.com",
            "aud": "com.example.web",
            "sub": "apple-123",
            "email": "taylor@privaterelay.appleid.com",
            "email_verified": true,
            "exp": 2_000_000_000,
        })
        .to_string(),
    );
    let signing_input = format!("{header}.{payload}");
    let signing_key = SigningKey::<Sha256>::new(private_key.clone());
    let signature = signing_key.sign(signing_input.as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    format!("{signing_input}.{signature}")
}

/// --- Putaran kedua review (2026-12-02): refetch saat rotasi kunci
/// dan entri JWKS tanpa `kid` ---

#[laravel::test(app = create)]
async fn social_grant_with_apple_refetches_jwks_when_kid_is_unknown(
    app: Application,
) -> laravel::Result<()> {
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_passport::social::clear_jwks_cache();
    let (_old_private, old_public) = test_keypair();
    let (new_private, new_public) = test_keypair();
    let _http = client::fake().with(
        "appleid.apple.com/auth/keys",
        client::sequence()
            .push(apple_jwks_with_kid(&old_public, "test-key"))
            .push(apple_jwks_with_kid(&new_public, "test-key-2")),
    );

    let id_token = signed_apple_id_token_with_kid(&new_private, "test-key-2");

    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "social"),
            ("provider", "apple"),
            ("access_token", id_token.as_str()),
        ]))
        .await;

    // Kunci baru ditemukan setelah JWKS diambil ulang (rotasi kunci).
    response.assert_status(200);
    response.assert_json(json!({ "token_type": "Bearer" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn social_grant_with_apple_ignores_key_without_kid(app: Application) -> laravel::Result<()> {
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_passport::social::clear_jwks_cache();
    let (private_key, public_key) = test_keypair();
    let (_other_private, other_public) = test_keypair();
    let mut jwks = apple_jwks(&public_key);
    let mut entry = apple_jwks(&other_public)["keys"][0].clone();
    entry.as_object_mut().unwrap().remove("kid");
    jwks["keys"].as_array_mut().unwrap().insert(0, entry);
    let _http = client::fake().with("appleid.apple.com/auth/keys", jwks);

    let id_token = signed_apple_id_token(&private_key);

    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "social"),
            ("provider", "apple"),
            ("access_token", id_token.as_str()),
        ]))
        .await;

    response.assert_status(200);
    response.assert_json(json!({ "token_type": "Bearer" }));

    Ok(())
}

/// --- Putaran ketiga review (2026-12-02): audience Google dicek,
/// ambil-ulang JWKS dibatasi, token endpoint di-throttle ---

#[laravel::test(app = create)]
async fn social_grant_with_google_rejects_token_for_another_app(
    app: Application,
) -> laravel::Result<()> {
    // tokeninfo bilang token ini diterbitkan untuk aplikasi lain,
    // sementara userinfo akan mengembalikan profil yang valid — grant
    // harus menolak sebelum memanggil userinfo.
    let http = client::fake()
        .with(
            "oauth2.googleapis.com/tokeninfo*",
            json!({
                "aud": "aplikasi-lain",
                "expires_in": "3600",
            }),
        )
        .with(
            "googleapis.com/oauth2/v2/userinfo",
            json!({
                "id": "google-123",
                "email": "taylor@laravel.com",
                "verified_email": true,
                "name": "Taylor Otwell",
            }),
        );

    app.post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "social"),
            ("provider", "google"),
            ("access_token", "google-access-token"),
        ]))
        .await
        .assert_json(json!({ "error": "invalid_grant" }));
    assert_eq!(
        http.sent()
            .into_iter()
            .filter(|request| request.url().contains("userinfo"))
            .count(),
        0,
        "userinfo tidak boleh dipanggil bila audience tokeninfo salah"
    );

    Ok(())
}

/// ID token Google yang benar-benar ditandatangani kunci test.
fn signed_google_id_token(private_key: &RsaPrivateKey) -> String {
    let header = URL_SAFE_NO_PAD.encode(json!({ "alg": "RS256", "kid": "test-key" }).to_string());
    let payload = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": "https://accounts.google.com",
            "aud": "google-client-id",
            "sub": "google-123",
            "email": "taylor@laravel.com",
            "email_verified": true,
            "name": "Taylor Otwell",
            "exp": 2_000_000_000,
        })
        .to_string(),
    );
    let signing_input = format!("{header}.{payload}");
    let signing_key = SigningKey::<Sha256>::new(private_key.clone());
    let signature = signing_key.sign(signing_input.as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    format!("{signing_input}.{signature}")
}

fn google_jwks(public_key: &RsaPublicKey) -> serde_json::Value {
    json!({
        "keys": [{
            "kty": "RSA",
            "kid": "test-key",
            "use": "sig",
            "alg": "RS256",
            "n": URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be()),
        }],
    })
}

#[laravel::test(app = create)]
async fn social_grant_with_google_accepts_id_token(app: Application) -> laravel::Result<()> {
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_passport::social::clear_jwks_cache();
    let (private_key, public_key) = test_keypair();
    let http = client::fake().with("googleapis.com/oauth2/v3/certs", google_jwks(&public_key));

    let id_token = signed_google_id_token(&private_key);

    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "social"),
            ("provider", "google"),
            ("access_token", id_token.as_str()),
        ]))
        .await;

    response.assert_status(200);
    response.assert_json(json!({ "token_type": "Bearer" }));
    assert_eq!(
        http.sent()
            .into_iter()
            .filter(
                |request| request.url().contains("tokeninfo") || request.url().contains("userinfo")
            )
            .count(),
        0,
        "ID token diverifikasi lewat JWKS saja, tanpa tokeninfo/userinfo"
    );

    app.assert_database_has(
        "test_users",
        json!({ "email": "taylor@laravel.com", "provider_id": "google-123" }),
    )
    .await;

    Ok(())
}

#[laravel::test(app = create)]
async fn social_grant_with_apple_forced_refresh_is_rate_limited(
    app: Application,
) -> laravel::Result<()> {
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_passport::social::clear_jwks_cache();
    let (private_key, public_key) = test_keypair();
    let http = client::fake().with(
        "appleid.apple.com/auth/keys",
        client::sequence()
            .push(apple_jwks(&public_key))
            .push(apple_jwks(&public_key)),
    );

    let valid = signed_apple_id_token(&private_key);
    app.post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "social"),
            ("provider", "apple"),
            ("access_token", valid.as_str()),
        ]))
        .await
        .assert_status(200);

    // Dua token palsu dengan `kid` acak, berurutan — seperti banjir.
    for kid in ["kid-acak-1", "kid-acak-2"] {
        let fake = signed_apple_id_token_with_kid(&private_key, kid);
        app.post("/oauth/token")
            .form(token_form(&[
                ("grant_type", "social"),
                ("provider", "apple"),
                ("access_token", fake.as_str()),
            ]))
            .await
            .assert_json(json!({ "error": "invalid_grant" }));
    }
    let jwks_requests = http
        .sent()
        .into_iter()
        .filter(|request| request.url().contains("auth/keys"))
        .count();
    assert_eq!(
        jwks_requests, 2,
        "ambil-ulang paksa paling sering sekali per 30 detik: 1 awal + 1 paksa"
    );

    Ok(())
}

#[laravel::test(app = create)]
async fn token_endpoint_is_throttled(app: Application) -> laravel::Result<()> {
    // 30 request pertama lolos ke handler (invalid_grant karena user
    // tidak ada); request ke-31 ditolak throttle sebelum handler.
    for _ in 0..30 {
        app.post("/oauth/token")
            .form(token_form(&[
                ("grant_type", "password"),
                ("username", "tidak-ada@example.com"),
                ("password", "salah"),
            ]))
            .await
            .assert_json(json!({ "error": "invalid_grant" }));
    }
    app.post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "password"),
            ("username", "tidak-ada@example.com"),
            ("password", "salah"),
        ]))
        .await
        .assert_status(429);

    Ok(())
}

/// --- Perdalam grant (padanan upstream PasswordGrantTest,
/// ClientCredentialsGrantTest, RefreshTokenGrantTest,
/// AccessTokenControllerTest, TokenGuardTest) ---

#[laravel::test(app = create)]
async fn password_grant_with_public_client_issues_tokens(app: Application) -> laravel::Result<()> {
    // Padanan `PasswordGrantTest::testPublicClient`: client password
    // public (tanpa secret) tidak perlu mengirim secret.
    let user = make_user().await?;
    let (client, secret) =
        ClientRepository::create_password_grant_client("Public Password", None, false).await?;
    assert!(secret.is_none());

    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "password"),
            ("username", user.email.as_str()),
            ("password", "secret123"),
            ("client_id", client.id.as_str()),
        ])
        .await;
    response.assert_status(200);
    response.assert_json(json!({ "token_type": "Bearer" }));
    assert!(
        response.json()["refresh_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );

    Ok(())
}

#[laravel::test(app = create)]
async fn password_grant_with_all_scopes_issues_superuser_token(
    app: Application,
) -> laravel::Result<()> {
    // Padanan `PasswordGrantTest::testIssueTokenWithAllScopes`: scope
    // `*` memberi semua scope.
    Passport::tokens_can(&[("read", "Membaca"), ("write", "Mengubah")]);
    let user = make_user().await?;

    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "password"),
            ("username", user.email.as_str()),
            ("password", "secret123"),
            ("scope", "*"),
        ]))
        .await;
    response.assert_status(200);
    let token = response.json()["access_token"].as_str().unwrap().to_owned();

    // Token superuser lolos middleware yang butuh `read` + `write`.
    app.get("/api/check-token").token(&token).await.assert_ok();

    Ok(())
}

#[laravel::test(app = create)]
async fn client_credentials_grant_with_all_scopes(app: Application) -> laravel::Result<()> {
    // Padanan `ClientCredentialsGrantTest::testIssueAccessTokenWithAllScopes`.
    let (client, secret) =
        ClientRepository::create_client_credentials_grant_client("Test CC").await?;
    let secret = secret.expect("client credentials client punya secret");

    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "client_credentials"),
            ("client_id", client.id.as_str()),
            ("client_secret", secret.as_str()),
            ("scope", "*"),
        ])
        .await;
    response.assert_status(200);
    response.assert_json(json!({ "token_type": "Bearer" }));
    response.assert_json_missing_path("refresh_token");

    Ok(())
}

/// Aplikasi test dengan masa berlaku token client credentials 7 hari.
fn create_dengan_ttl_cc_7_hari() -> Application {
    configure()
        .with_envs([("PASSPORT_CLIENT_CREDENTIALS_TOKEN_TTL", "604800")])
        .create()
}

#[laravel::test(app = create_dengan_ttl_cc_7_hari)]
async fn client_credentials_grant_custom_expiration(app: Application) -> laravel::Result<()> {
    // Padanan `ClientCredentialsGrantTest::
    // testCustomClientCredentialsTokenExpiration` (7 hari = 604800 detik).
    let (client, secret) =
        ClientRepository::create_client_credentials_grant_client("Test CC").await?;
    let secret = secret.expect("client credentials client punya secret");

    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "client_credentials"),
            ("client_id", client.id.as_str()),
            ("client_secret", secret.as_str()),
        ])
        .await;
    response.assert_status(200);
    response.assert_json(json!({ "expires_in": 604800 }));

    Ok(())
}

#[laravel::test(app = create)]
async fn client_credentials_grant_rejects_unauthorized_client(
    app: Application,
) -> laravel::Result<()> {
    // Padanan `ClientCredentialsGrantTest::testUnauthorizedClient`:
    // client password grant tidak boleh memakai grant ini.
    let (client, secret) =
        ClientRepository::create_password_grant_client("Password Saja", None, true).await?;
    let secret = secret.expect("client password punya secret");

    app.post("/oauth/token")
        .form([
            ("grant_type", "client_credentials"),
            ("client_id", client.id.as_str()),
            ("client_secret", secret.as_str()),
        ])
        .await
        .assert_json(json!({ "error": "unauthorized_client" }));

    // Secret yang salah -> invalid_client.
    let (cc, _) = ClientRepository::create_client_credentials_grant_client("Test CC").await?;
    app.post("/oauth/token")
        .form([
            ("grant_type", "client_credentials"),
            ("client_id", cc.id.as_str()),
            ("client_secret", "secret-yang-salah"),
        ])
        .await
        .assert_json(json!({ "error": "invalid_client" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn refresh_token_grant_with_narrower_scope(app: Application) -> laravel::Result<()> {
    // Padanan `RefreshTokenGrantTest::testRefreshingToken`: refresh
    // boleh meminta subset scope token lama.
    Passport::tokens_can(&[
        ("read", "Membaca"),
        ("write", "Mengubah"),
        ("delete", "Menghapus"),
    ]);
    let user = make_user().await?;

    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "password"),
            ("username", user.email.as_str()),
            ("password", "secret123"),
            ("scope", "read write delete"),
        ]))
        .await;
    response.assert_status(200);
    let body = response.json();
    let old_refresh = body["refresh_token"].as_str().unwrap().to_owned();

    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", old_refresh.as_str()),
            ("scope", "read delete"),
        ]))
        .await;
    response.assert_status(200);
    let new_access = response.json()["access_token"].as_str().unwrap().to_owned();

    // Token baru hanya punya scope yang diminta saat refresh.
    let list = app.get("/oauth/tokens").token(&new_access).await;
    list.assert_json_count(1);
    assert_eq!(list.json()[0]["scopes"], json!(["read", "delete"]));

    Ok(())
}

#[laravel::test(app = create)]
async fn refresh_token_grant_rejects_additional_scopes(app: Application) -> laravel::Result<()> {
    // Padanan `RefreshTokenGrantTest::testRefreshingTokenWithAdditionalScopes`:
    // scope baru harus subset dari scope token lama.
    Passport::tokens_can(&[("read", "Membaca"), ("write", "Mengubah")]);
    let user = make_user().await?;

    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "password"),
            ("username", user.email.as_str()),
            ("password", "secret123"),
            ("scope", "read"),
        ]))
        .await;
    let old_refresh = response.json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    app.post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", old_refresh.as_str()),
            ("scope", "read write"),
        ]))
        .await
        .assert_json(json!({ "error": "invalid_scope" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn token_endpoint_rejects_unsupported_grant_type(app: Application) -> laravel::Result<()> {
    app.post("/oauth/token")
        .form(token_form(&[("grant_type", "foo")]))
        .await
        .assert_json(json!({ "error": "unsupported_grant_type" }));

    // Tanpa grant_type sama sekali juga ditolak dengan error yang sama.
    app.post("/oauth/token")
        .form(token_form(&[]))
        .await
        .assert_json(json!({ "error": "unsupported_grant_type" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn token_endpoint_rejects_malformed_client_id(app: Application) -> laravel::Result<()> {
    // Padanan `AccessTokenControllerTest::
    // testGettingAccessTokenWithMalformedUuidClientId`.
    app.post("/oauth/token")
        .form([
            ("grant_type", "password"),
            ("username", "budi@example.com"),
            ("password", "secret123"),
            ("client_id", "bukan-uuid"),
            ("client_secret", "secret"),
        ])
        .await
        .assert_json(json!({ "error": "invalid_client" }));

    Ok(())
}

#[laravel::test(app = create)]
async fn guard_rejects_expired_token(app: Application) -> laravel::Result<()> {
    // Padanan `TokenGuardTest` upstream: token kedaluwarsa tidak bisa
    // dipakai di guard.
    let user = make_user().await?;
    let (access, _) = password_tokens(&app, &user.email).await;
    db::table("oauth_access_tokens")
        .filter(col("id").eq(tokens::hash_token(&access)))
        .update(values! { expires_at: laravel::now().minus(2.hours()).timestamp() })
        .await?;

    app.get("/api/me").token(&access).await.assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn guard_rejects_token_for_deleted_user(app: Application) -> laravel::Result<()> {
    // Padanan `TokenGuardTest::test_null_is_returned_if_no_user_is_found`:
    // token milik user yang sudah tidak ada ditolak guard.
    let issued =
        tokens::issue_tokens(Some(9999), "test-client", &[], None, 31536000, 31536000).await?;

    app.get("/api/me")
        .token(&issued.access_token)
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = create)]
async fn client_credentials_grant_rejects_public_client(app: Application) -> laravel::Result<()> {
    // Padanan `ClientCredentialsGrantTest::testPublicClient`: client
    // public (tanpa secret) tidak boleh memakai grant ini.
    let (client, secret) = ClientRepository::create(
        "CC Public",
        &["client_credentials".to_owned()],
        &[],
        None,
        false,
        None,
    )
    .await?;
    assert!(secret.is_none());

    let response = app
        .post("/oauth/token")
        .form([
            ("grant_type", "client_credentials"),
            ("client_id", client.id.as_str()),
        ])
        .await;
    response.assert_status(401);
    response.assert_json(json!({ "error": "invalid_client" }));

    Ok(())
}

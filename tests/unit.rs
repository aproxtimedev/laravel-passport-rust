//! Test unit — padanan upstream `tests/Unit/` yang masih relevan:
//! `ScopeTest`, `PassportTest` (registry scope), `AccessTokenTest` /
//! `TokenTest` (method `can`/`cant`), `ClientTest` (model client),
//! `ClientRepositoryTest` (repository client), `BridgeScopeRepositoryTest`
//! (validasi scope), dan helper `tokens` (`hash_token`, `expired`,
//! `expires_in`).
//!
//! Test yang tidak butuh aplikasi memakai `#[test]` biasa; yang butuh
//! `laravel::now()` atau database memakai `#[laravel::test]`.

mod common;

use laravel::testing::prelude::*;
use serde_json::json;

use common::create;
use laravel_passport::clients::ClientRepository;
use laravel_passport::models::{AccessToken, OAuthClient, parse_json_array, scopes_json};
use laravel_passport::scopes::{Passport, Scope, scope_exists_in};
use laravel_passport::tokens;

/// Scope bisa diubah ke array/JSON (padanan `ScopeTest` upstream).
#[test]
fn scope_bisa_diserialisasi_ke_json() {
    let scope = Scope::new("user", "get user information");
    assert_eq!(
        serde_json::to_value(&scope).unwrap(),
        json!({ "id": "user", "description": "get user information" })
    );
    assert_eq!(
        serde_json::to_string(&scope).unwrap(),
        r#"{"id":"user","description":"get user information"}"#
    );
}

/// `parse_json_array` toleran terhadap data lama/bukan JSON.
#[test]
fn parse_json_array_toleran_terhadap_data_lama() {
    assert_eq!(parse_json_array(r#"["a","b"]"#), vec!["a", "b"]);
    assert_eq!(parse_json_array("satu"), vec!["satu"]);
    assert!(parse_json_array("").is_empty());
    assert!(parse_json_array("   ").is_empty());
    assert_eq!(
        scopes_json(&["a".to_owned(), "b".to_owned()]),
        r#"["a","b"]"#
    );
    assert_eq!(scopes_json(&[]), "[]");
}

#[laravel::test(app = create)]
async fn passport_registry_scope_bisa_dikelola(app: Application) -> laravel::Result<()> {
    let _app = app;
    // Padanan `PassportTest::test_scopes_can_be_managed`.
    Passport::tokens_can(&[("user", "get user information")]);

    assert!(Passport::has_scope("user"));
    assert!(!Passport::has_scope("lain"));
    // `*` selalu dianggap terdefinisi (scope superuser).
    assert!(Passport::has_scope("*"));
    assert_eq!(Passport::scope_ids(), vec!["user"]);
    assert_eq!(Passport::scopes()[0].id, "user");

    Ok(())
}

#[laravel::test(app = create)]
async fn passport_valid_scopes_menyaring_yang_tidak_terdaftar(
    app: Application,
) -> laravel::Result<()> {
    let _app = app;
    Passport::tokens_can(&[("read", "Membaca"), ("write", "Mengubah")]);

    // Scope yang tidak terdaftar dibuang, duplikat dihilangkan,
    // urutan tetap.
    assert_eq!(
        Passport::valid_scopes(&[
            "read".to_owned(),
            "tidak-ada".to_owned(),
            "write".to_owned(),
            "read".to_owned(),
        ]),
        vec!["read", "write"]
    );
    assert!(Passport::valid_scopes(&["*".to_owned()]).contains(&"*".to_owned()));

    Ok(())
}

#[laravel::test(app = create)]
async fn scope_exists_in_menghormati_superuser_dan_turunan(
    app: Application,
) -> laravel::Result<()> {
    let _app = app;
    // Tanpa scope turunan: induk tidak memberi scope anak.
    Passport::with_inherited_scopes(false);
    assert!(!scope_exists_in("user:read", &["user".to_owned()]));
    assert!(scope_exists_in("user", &["user".to_owned()]));
    assert!(scope_exists_in("apa-pun", &["*".to_owned()]));

    // Dengan scope turunan aktif: `user` memberi `user:read` dan
    // `user:read:detail`, tapi bukan sebaliknya.
    Passport::with_inherited_scopes(true);
    assert!(scope_exists_in("user:read", &["user".to_owned()]));
    assert!(scope_exists_in("user:read:detail", &["user".to_owned()]));
    assert!(!scope_exists_in("user", &["user:read".to_owned()]));
    assert!(!scope_exists_in("user:read", &["user:write".to_owned()]));

    // Kembalikan ke mati supaya tidak memengaruhi test lain di file ini.
    Passport::with_inherited_scopes(false);

    Ok(())
}

/// Buat `AccessToken` di memori (tanpa database) untuk menguji `can`.
fn token_dengan_scope(scopes: &str) -> AccessToken {
    let now = laravel::now().timestamp();
    AccessToken {
        id: "hash-token".to_owned(),
        user_id: Some(1),
        client_id: "test-client".to_owned(),
        name: None,
        scopes: Some(scopes.to_owned()),
        revoked: false,
        created_at: now,
        updated_at: now,
        expires_at: Some(now),
    }
}

#[laravel::test(app = create)]
async fn access_token_can_memeriksa_scope(app: Application) -> laravel::Result<()> {
    let _app = app;
    // Padanan `AccessTokenTest` / `TokenTest` upstream.
    Passport::with_inherited_scopes(false);
    let token = token_dengan_scope(r#"["user"]"#);

    assert!(token.can("user"));
    assert!(!token.can("lain"));
    assert!(token.cant("lain"));
    assert!(!token.cant("user"));
    // Tanpa scope turunan, `user` tidak memberi `user:read`.
    assert!(token.cant("user:read"));

    Ok(())
}

#[laravel::test(app = create)]
async fn access_token_can_dengan_scope_turunan(app: Application) -> laravel::Result<()> {
    let _app = app;
    Passport::with_inherited_scopes(true);
    let token = token_dengan_scope(r#"["user"]"#);

    assert!(token.can("user:read"));
    assert!(token.can("user:read:detail"));
    assert!(!token.can("admin"));

    Passport::with_inherited_scopes(false);

    Ok(())
}

#[laravel::test(app = create)]
async fn access_token_can_dengan_scope_superuser(app: Application) -> laravel::Result<()> {
    let _app = app;
    Passport::with_inherited_scopes(false);
    let token = token_dengan_scope(r#"["*"]"#);

    assert!(token.can("apa-pun"));
    assert!(token.can("user:read"));

    Ok(())
}

/// Buat `OAuthClient` di memori (tanpa database) untuk menguji method model.
fn client_contoh() -> OAuthClient {
    let now = laravel::now().timestamp();
    OAuthClient {
        id: "client-1".to_owned(),
        user_id: None,
        name: "Test".to_owned(),
        secret: Some(tokens::hash_secret("rahasia")),
        provider: None,
        redirect_uris: r#"["https://client.example/callback"]"#.to_owned(),
        grant_types: r#"["password","refresh_token"]"#.to_owned(),
        scopes: None,
        personal_access_client: false,
        password_client: true,
        revoked: false,
        created_at: now,
        updated_at: now,
    }
}

#[laravel::test(app = create)]
async fn oauth_client_has_scope_dan_grant_type(app: Application) -> laravel::Result<()> {
    let _app = app;
    // Padanan `ClientTest` upstream (scope/grant dengan kolom null).
    let client = client_contoh();

    // `scopes` null berarti semua scope diizinkan.
    assert!(client.has_scope("apa-pun"));
    assert!(client.has_grant_type("password"));
    assert!(client.has_grant_type("refresh_token"));
    assert!(!client.has_grant_type("client_credentials"));
    assert!(client.confidential());
    assert!(client.first_party());
    assert_eq!(
        client.redirect_uris(),
        vec!["https://client.example/callback"]
    );

    // `scopes` terisi berarti hanya scope itu yang diizinkan.
    let mut dibatasi = client_contoh();
    dibatasi.scopes = Some(r#"["read"]"#.to_owned());
    assert!(dibatasi.has_scope("read"));
    assert!(!dibatasi.has_scope("write"));

    // Client public (tanpa secret) dan milik user.
    let mut public = client_contoh();
    public.secret = None;
    public.user_id = Some(7);
    assert!(!public.confidential());
    assert!(!public.first_party());

    Ok(())
}

#[laravel::test(app = create)]
async fn tokens_helper_hash_dan_kedaluwarsa(app: Application) -> laravel::Result<()> {
    let _app = app;
    // `hash_token` deterministik dan unik per input.
    assert_eq!(tokens::hash_token("a"), tokens::hash_token("a"));
    assert_ne!(tokens::hash_token("a"), tokens::hash_token("b"));
    assert_eq!(tokens::hash_token("a").len(), 64);

    // `expired` memakai jam aplikasi.
    let now = laravel::now().timestamp();
    assert!(!tokens::expired(None));
    assert!(tokens::expired(Some(
        laravel::now().minus(1.hours()).timestamp()
    )));
    assert!(!tokens::expired(Some(
        laravel::now().plus(1.hours()).timestamp()
    )));
    assert!(tokens::expires_in(3600).as_second() > now.as_second());

    Ok(())
}

#[laravel::test(app = create)]
async fn client_repository_crud(app: Application) -> laravel::Result<()> {
    let _app = app;
    // Padanan `ClientRepositoryTest` upstream (lookup + validasi).
    assert!(ClientRepository::find("tidak-ada").await?.is_none());
    assert!(ClientRepository::find_active("tidak-ada").await?.is_none());

    let (client, secret) =
        ClientRepository::create_password_grant_client("Klien Repo", None, true).await?;
    let secret = secret.expect("client confidential punya secret");

    let ditemukan = ClientRepository::find(&client.id).await?;
    assert!(ditemukan.is_some());
    assert!(ClientRepository::find_active(&client.id).await?.is_some());
    // Bukan milik user lain.
    assert!(
        ClientRepository::find_for_user(&client.id, 9999)
            .await?
            .is_none()
    );

    // Ubah nama.
    ClientRepository::update(
        &client,
        "Klien Repo Baru",
        &["https://baru.example/callback".to_owned()],
    )
    .await?;
    let diubah = ClientRepository::find(&client.id).await?.unwrap();
    assert_eq!(diubah.name, "Klien Repo Baru");
    assert_eq!(
        diubah.redirect_uris(),
        vec!["https://baru.example/callback"]
    );

    // Secret baru bisa diverifikasi, yang lama tidak.
    let secret_baru = ClientRepository::regenerate_secret(&client).await?;
    let sesudah = ClientRepository::find(&client.id).await?.unwrap();
    assert!(tokens::verify_secret(
        &secret_baru,
        sesudah.secret.as_deref().unwrap()
    ));
    assert!(!tokens::verify_secret(
        &secret,
        sesudah.secret.as_deref().unwrap()
    ));

    // Hapus: client dicabut, tidak lagi aktif.
    ClientRepository::delete(&client).await?;
    assert!(ClientRepository::find_active(&client.id).await?.is_none());
    assert!(ClientRepository::find(&client.id).await?.unwrap().revoked);

    Ok(())
}

#[laravel::test(app = create)]
async fn client_repository_personal_access_client_butuh_client_terdaftar(
    app: Application,
) -> laravel::Result<()> {
    let _app = app;
    // Belum ada client personal access: error.
    assert!(
        ClientRepository::personal_access_client(None)
            .await
            .is_err()
    );

    let (dibuat, _) =
        ClientRepository::create_personal_access_grant_client("Personal", None).await?;
    let ditemukan = ClientRepository::personal_access_client(None).await?;
    assert_eq!(ditemukan.id, dibuat.id);

    Ok(())
}

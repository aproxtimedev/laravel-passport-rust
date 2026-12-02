use laravel::db::{self, col, values};

use crate::models::{OAuthClient, scopes_json};
use crate::tokens::{hash_secret, revoke_access_token};

/// Repository client OAuth2, padanan `ClientRepository` di upstream.
///
/// Client dibuat dengan secret acak 40 karakter; yang disimpan hanya
/// SHA-256 dari secret itu, dan secret aslinya dikembalikan sekali saat
/// pembuatan (seperti `$client->plainSecret` di upstream).
pub struct ClientRepository;

impl ClientRepository {
    /// Cari client berdasarkan id (UUID string).
    pub async fn find(id: &str) -> laravel::Result<Option<OAuthClient>> {
        db::table("oauth_clients")
            .filter(col("id").eq(id))
            .first()
            .await
    }

    /// Cari client yang masih aktif (belum dicabut).
    pub async fn find_active(id: &str) -> laravel::Result<Option<OAuthClient>> {
        let client = Self::find(id).await?;
        Ok(client.filter(|client| !client.revoked))
    }

    /// Cari client milik user tertentu.
    pub async fn find_for_user(
        client_id: &str,
        user_id: i64,
    ) -> laravel::Result<Option<OAuthClient>> {
        db::table("oauth_clients")
            .filter(col("id").eq(client_id) & col("user_id").eq(user_id) & col("revoked").eq(false))
            .first()
            .await
    }

    /// Semua client milik user, diurutkan berdasarkan nama.
    pub async fn for_user(user_id: i64) -> laravel::Result<Vec<OAuthClient>> {
        db::table("oauth_clients")
            .filter(col("user_id").eq(user_id) & col("revoked").eq(false))
            .order_by("name")
            .get()
            .await
    }

    /// Client personal access terbaru yang masih aktif untuk provider
    /// tersebut (dipakai `create_token()`). Error bila belum ada — buat
    /// dulu dengan `passport:client --personal`.
    pub async fn personal_access_client(provider: Option<&str>) -> laravel::Result<OAuthClient> {
        let clients: Vec<OAuthClient> = db::table("oauth_clients")
            .filter(col("revoked").eq(false))
            .order_by(col("created_at").desc())
            .get()
            .await?;

        clients
            .into_iter()
            .find(|client| {
                client.has_grant_type("personal_access")
                    && (client.provider.as_deref().is_none()
                        || provider.is_none()
                        || client.provider.as_deref() == provider)
            })
            .ok_or_else(|| {
                laravel::abort_with(
                    500,
                    "Personal access client tidak ditemukan. Buat dulu dengan `passport:client --personal`.",
                )
            })
    }

    /// Buat client personal access token.
    pub async fn create_personal_access_grant_client(
        name: &str,
        provider: Option<&str>,
    ) -> laravel::Result<(OAuthClient, Option<String>)> {
        Self::create(
            name,
            &["personal_access".to_owned()],
            &[],
            provider,
            true,
            None,
        )
        .await
    }

    /// Buat client password grant.
    pub async fn create_password_grant_client(
        name: &str,
        provider: Option<&str>,
        confidential: bool,
    ) -> laravel::Result<(OAuthClient, Option<String>)> {
        Self::create(
            name,
            &["password".to_owned(), "refresh_token".to_owned()],
            &[],
            provider,
            confidential,
            None,
        )
        .await
    }

    /// Buat client client credentials grant.
    pub async fn create_client_credentials_grant_client(
        name: &str,
    ) -> laravel::Result<(OAuthClient, Option<String>)> {
        Self::create(
            name,
            &["client_credentials".to_owned()],
            &[],
            None,
            true,
            None,
        )
        .await
    }

    /// Buat client implicit grant (public, tanpa secret).
    pub async fn create_implicit_grant_client(
        name: &str,
        redirect_uris: &[String],
    ) -> laravel::Result<(OAuthClient, Option<String>)> {
        Self::create(
            name,
            &["implicit".to_owned()],
            redirect_uris,
            None,
            false,
            None,
        )
        .await
    }

    /// Buat client device authorization grant.
    pub async fn create_device_authorization_grant_client(
        name: &str,
        confidential: bool,
        user_id: Option<i64>,
    ) -> laravel::Result<(OAuthClient, Option<String>)> {
        Self::create(
            name,
            &[
                "urn:ietf:params:oauth:grant-type:device_code".to_owned(),
                "refresh_token".to_owned(),
            ],
            &[],
            None,
            confidential,
            user_id,
        )
        .await
    }

    /// Buat client authorization code grant (opsional dengan device flow).
    pub async fn create_authorization_code_grant_client(
        name: &str,
        redirect_uris: &[String],
        confidential: bool,
        user_id: Option<i64>,
        enable_device_flow: bool,
    ) -> laravel::Result<(OAuthClient, Option<String>)> {
        let mut grant_types = vec!["authorization_code".to_owned(), "refresh_token".to_owned()];
        if enable_device_flow {
            grant_types.push("urn:ietf:params:oauth:grant-type:device_code".to_owned());
        }

        Self::create(
            name,
            &grant_types,
            redirect_uris,
            None,
            confidential,
            user_id,
        )
        .await
    }

    /// Buat client apa pun. Mengembalikan client beserta secret aslinya
    /// (hanya sekali ini secret bisa dibaca).
    pub async fn create(
        name: &str,
        grant_types: &[String],
        redirect_uris: &[String],
        provider: Option<&str>,
        confidential: bool,
        user_id: Option<i64>,
    ) -> laravel::Result<(OAuthClient, Option<String>)> {
        let id = laravel::str::uuid().to_string();
        let plain_secret = confidential.then(|| laravel::str::random(40));
        let secret_hash = plain_secret.as_deref().map(hash_secret);
        let now = laravel::now().timestamp();

        db::table("oauth_clients")
            .insert(values! {
                id: id.clone(),
                user_id: user_id,
                name: name,
                secret: secret_hash,
                provider: provider,
                redirect_uris: scopes_json(redirect_uris),
                grant_types: scopes_json(grant_types),
                scopes: Option::<String>::None,
                personal_access_client: grant_types.iter().any(|grant| grant == "personal_access"),
                password_client: grant_types.iter().any(|grant| grant == "password"),
                revoked: false,
                created_at: now,
                updated_at: now,
            })
            .await?;

        let client = Self::find(&id).await?.ok_or_else(|| laravel::abort(500))?;

        Ok((client, plain_secret))
    }

    /// Ubah nama dan redirect URI client.
    pub async fn update(
        client: &OAuthClient,
        name: &str,
        redirect_uris: &[String],
    ) -> laravel::Result<()> {
        db::table("oauth_clients")
            .filter(col("id").eq(&client.id))
            .update(values! {
                name: name,
                redirect_uris: scopes_json(redirect_uris),
                updated_at: laravel::now().timestamp(),
            })
            .await?;

        Ok(())
    }

    /// Buat ulang secret client; mengembalikan secret barunya (hanya
    /// terlihat sekali).
    pub async fn regenerate_secret(client: &OAuthClient) -> laravel::Result<String> {
        let secret = laravel::str::random(40);
        db::table("oauth_clients")
            .filter(col("id").eq(&client.id))
            .update(values! {
                secret: hash_secret(&secret),
                updated_at: laravel::now().timestamp(),
            })
            .await?;

        Ok(secret)
    }

    /// Cabut client beserta semua tokennya.
    pub async fn delete(client: &OAuthClient) -> laravel::Result<()> {
        let tokens: Vec<crate::models::AccessToken> = db::table("oauth_access_tokens")
            .filter(col("client_id").eq(&client.id))
            .get()
            .await?;

        for token in tokens {
            revoke_access_token(&token.id).await?;
        }

        db::table("oauth_clients")
            .filter(col("id").eq(&client.id))
            .update(values! { revoked: true })
            .await?;

        Ok(())
    }
}

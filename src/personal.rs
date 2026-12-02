use serde::Serialize;

use crate::clients::ClientRepository;
use crate::config::PassportConfig;
use crate::models::AccessToken;
use crate::tokens;

/// Hasil pembuatan personal access token, padanan
/// `PersonalAccessTokenResult` di upstream.
#[derive(Debug, Clone, Serialize)]
pub struct PersonalAccessTokenResult {
    /// Token aslinya (hanya terlihat sekali, di sini).
    #[serde(rename = "accessToken")]
    pub access_token: String,
    #[serde(rename = "tokenType")]
    pub token_type: String,
    #[serde(rename = "expiresIn")]
    pub expires_in: i64,
    /// SHA-256 hash dari token (id baris di `oauth_access_tokens`).
    #[serde(rename = "accessTokenId", skip_serializing)]
    pub access_token_id: String,
}

impl PersonalAccessTokenResult {
    /// Muat baris token-nya dari database.
    pub async fn token(&self) -> laravel::Result<Option<AccessToken>> {
        tokens::find_access_token(&self.access_token_id).await
    }
}

/// Factory personal access token, padanan `PersonalAccessTokenFactory`
/// di upstream. Bedanya: upstream menembak grant `personal_access`
/// internal ke authorization server; di sini factory langsung
/// menerbitkan token ke client personal access yang terdaftar.
pub struct PersonalAccessTokenFactory;

impl PersonalAccessTokenFactory {
    /// Buat personal access token untuk user. Client personal access
    /// harus sudah dibuat (`passport:client --personal`).
    pub async fn make(
        user_id: i64,
        name: &str,
        scopes: &[String],
        config: &PassportConfig,
    ) -> laravel::Result<PersonalAccessTokenResult> {
        let client = ClientRepository::personal_access_client(None).await?;
        let issued = tokens::issue_tokens(
            Some(user_id),
            &client.id,
            scopes,
            Some(name),
            config.personal_access_token_ttl_seconds,
            config.refresh_token_ttl_seconds,
        )
        .await?;

        Ok(PersonalAccessTokenResult {
            access_token_id: tokens::hash_token(&issued.access_token),
            access_token: issued.access_token,
            token_type: "Bearer".to_owned(),
            expires_in: issued.expires_in,
        })
    }
}

/// Jalan pintas `HasApiTokens::createToken`: buat personal access token
/// untuk user dengan config aplikasi. Scope yang diminta harus
/// terdefinisi, kalau tidak mengembalikan `invalid_scope`.
pub async fn create_token(
    user_id: i64,
    name: &str,
    scopes: &[String],
) -> laravel::Result<PersonalAccessTokenResult> {
    let config = laravel::config();
    let config = config.section::<PassportConfig>();
    let valid = crate::scopes::Passport::valid_scopes(scopes);
    if valid.len() != scopes.len() {
        return Err(laravel::abort_with(400, "invalid_scope"));
    }

    PersonalAccessTokenFactory::make(user_id, name, &valid, config).await
}

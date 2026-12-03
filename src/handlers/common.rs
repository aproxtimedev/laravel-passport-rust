use laravel::prelude::*;
use serde_json::{Value, json};

use crate::clients::ClientRepository;
use crate::config::PassportConfig;
use crate::models::OAuthClient;
use crate::scopes::Passport as ScopeRegistry;
use crate::tokens;

/// Error OAuth dalam bentuk JSON: `{"error": "..."}`.
pub fn error(status: StatusCode, error: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "error": error })))
}

/// Client tidak dikenal / secret salah. Upstream (League) membalas
/// 401 untuk kegagalan autentikasi client.
pub fn invalid_client() -> (StatusCode, Json<Value>) {
    error(StatusCode::UNAUTHORIZED, "invalid_client")
}

/// Client yang terotentikasi, beserta apakah ia client env first-party
/// (bukan dari database). Client env dipakai flow lama aplikasi mobile
/// (`PASSPORT_CLIENT_ID`/`PASSPORT_CLIENT_SECRET` di `.env`); client
/// database adalah cara upstream.
pub struct AuthenticatedClient {
    pub client: OAuthClient,
    pub from_env: bool,
}

/// Otentikasi client: cari di database dulu; bila tidak ada, coba
/// client env first-party. Client public (tanpa secret, misalnya PKCE)
/// tidak perlu secret; client confidential wajib menyertakan secret
/// yang cocok (dibandingkan SHA-256, waktu konstan).
pub async fn authenticate_client(
    config: &PassportConfig,
    client_id: Option<&str>,
    client_secret: Option<&str>,
) -> laravel::Result<Result<AuthenticatedClient, (StatusCode, Json<Value>)>> {
    let Some(client_id) = client_id else {
        return Ok(Err(invalid_client()));
    };

    if let Some(client) = ClientRepository::find_active(client_id).await? {
        return Ok(verify_client_secret(&client, client_secret, false));
    }

    if let (Some(env_id), Some(env_secret)) = (&config.client_id, &config.client_secret)
        && client_id == env_id.as_str()
    {
        let client = env_client(env_id, env_secret);
        return Ok(verify_client_secret(&client, client_secret, true));
    }

    Ok(Err(invalid_client()))
}

fn verify_client_secret(
    client: &OAuthClient,
    presented: Option<&str>,
    from_env: bool,
) -> Result<AuthenticatedClient, (StatusCode, Json<Value>)> {
    let Some(stored) = &client.secret else {
        return Ok(AuthenticatedClient {
            client: client.clone(),
            from_env,
        });
    };

    let Some(presented) = presented else {
        return Err(invalid_client());
    };
    if !tokens::verify_secret(presented, stored) {
        return Err(invalid_client());
    }

    Ok(AuthenticatedClient {
        client: client.clone(),
        from_env,
    })
}

/// Client first-party dari env, dibuat di memori (tidak disimpan di DB).
/// Grant-nya hanya yang dipakai flow lama aplikasi mobile.
fn env_client(id: &str, secret: &str) -> OAuthClient {
    let now = laravel::now().timestamp();
    OAuthClient {
        id: id.to_owned(),
        user_id: None,
        name: "First-party client".to_owned(),
        secret: Some(tokens::hash_secret(secret)),
        provider: None,
        redirect_uris: "[]".to_owned(),
        grant_types: "[\"password\",\"refresh_token\",\"social\"]".to_owned(),
        scopes: None,
        personal_access_client: false,
        password_client: true,
        revoked: false,
        created_at: now,
        updated_at: now,
    }
}

/// Scope yang diminta, dipisah spasi (`scope` di form OAuth).
pub fn requested_scopes(scope: Option<&str>) -> Vec<String> {
    scope
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// Validasi scope yang diminta: harus terdefinisi dan diizinkan client.
pub fn validate_scopes(
    client: &OAuthClient,
    requested: &[String],
) -> Result<Vec<String>, (StatusCode, Json<Value>)> {
    for scope in requested {
        if !ScopeRegistry::has_scope(scope) || !client.has_scope(scope) {
            return Err(error(StatusCode::BAD_REQUEST, "invalid_scope"));
        }
    }

    Ok(requested.to_vec())
}

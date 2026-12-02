use laravel::http::HeaderMap;
use laravel::prelude::*;
use serde_json::{Value, json};

use crate::clients::ClientRepository;
use crate::models::OAuthClient;
use crate::personal::PersonalAccessTokenFactory;
use crate::scopes::Passport as ScopeRegistry;
use crate::tokens;

// Management API (padanan `Http/Controllers` di upstream):
// client, token, scope, dan personal access token milik user yang
// login. Semua handler memakai `tokens::current_token_from_headers`
// untuk mengotentikasi bearer token sendiri, karena guard aplikasi
// generik atas model User-nya dan tidak bisa dipakai dari crate.
//
// Rute-rute ini didaftarkan lewat `routes::oauth` (lihat
// `src/routes.rs`).

fn client_json(client: &OAuthClient) -> Value {
    json!({
        "id": client.id,
        "user_id": client.user_id,
        "name": client.name,
        "secret": client.secret,
        "provider": client.provider,
        "redirect_uris": client.redirect_uris(),
        "grant_types": client.grant_types(),
        "scopes": client.allowed_scopes(),
        "personal_access_client": client.personal_access_client,
        "password_client": client.password_client,
        "revoked": client.revoked,
        "created_at": client.created_at.as_second(),
        "updated_at": client.updated_at.as_second(),
    })
}

fn token_json(token: &crate::models::AccessToken) -> Value {
    json!({
        "id": token.id,
        "user_id": token.user_id,
        "client_id": token.client_id,
        "name": token.name,
        "scopes": token.scopes_list(),
        "revoked": token.revoked,
        "created_at": token.created_at.as_second(),
        "expires_at": token.expires_at.map(|expires| expires.as_second()),
    })
}

/// User id dari bearer token; token client credentials (tanpa user)
/// ditolak dengan 403.
///
/// Handler memakai `HeaderMap`, bukan `Request`, karena `Request`
/// membaca body dan harus jadi argumen terakhir — tidak bisa digabung
/// dengan `Valid<T>` atau `Params<T>` yang juga harus terakhir.
async fn current_user_id(headers: &HeaderMap) -> laravel::Result<i64> {
    let token = tokens::current_token_from_headers(headers).await?;
    token
        .user_id
        .ok_or_else(|| laravel::abort_with(403, "Token ini bukan milik user."))
}

/// `GET /oauth/clients`: semua client milik user.
pub async fn list_clients(headers: HeaderMap) -> laravel::Result<Json<Value>> {
    let user_id = current_user_id(&headers).await?;
    let clients = ClientRepository::for_user(user_id).await?;
    Ok(Json(json!(
        clients.iter().map(client_json).collect::<Vec<_>>()
    )))
}

#[laravel::input]
#[validate(anyone)]
pub struct CreateClientRequest {
    pub name: Option<String>,
    /// Satu redirect URI (bentuk upstream) atau daftar.
    pub redirect: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub grant_types: Option<Vec<String>>,
    /// Bila true, client dibuat public (tanpa secret, untuk PKCE).
    pub public: Option<bool>,
}

/// `POST /oauth/clients`: buat client baru milik user. Secret asli
/// dikembalikan sekali di `secret` (bila confidential).
pub async fn create_client(
    headers: HeaderMap,
    Valid(form): Valid<CreateClientRequest>,
) -> laravel::Result<(StatusCode, Json<Value>)> {
    let user_id = current_user_id(&headers).await?;
    let Some(name) = form.name.as_deref().filter(|name| !name.trim().is_empty()) else {
        return Err(laravel::abort_with(422, "name wajib diisi."));
    };

    let mut redirect_uris = form.redirect_uris.unwrap_or_default();
    if let Some(redirect) = form.redirect {
        redirect_uris.push(redirect);
    }
    let grant_types = form
        .grant_types
        .unwrap_or_else(|| vec!["authorization_code".to_owned(), "refresh_token".to_owned()]);
    let confidential = !form.public.unwrap_or(false);

    let (client, secret) = ClientRepository::create(
        name,
        &grant_types,
        &redirect_uris,
        None,
        confidential,
        Some(user_id),
    )
    .await?;

    let mut body = client_json(&client);
    body["secret"] = json!(secret);
    Ok((StatusCode::CREATED, Json(body)))
}

#[laravel::input]
#[validate(anyone)]
pub struct UpdateClientRequest {
    pub name: Option<String>,
    pub redirect: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
}

/// `PUT /oauth/clients/{id}`: ubah nama dan redirect URI client milik
/// user.
pub async fn update_client(
    headers: HeaderMap,
    Params(id): Params<String>,
    Valid(form): Valid<UpdateClientRequest>,
) -> laravel::Result<Json<Value>> {
    let user_id = current_user_id(&headers).await?;
    let Some(client) = ClientRepository::find_for_user(&id, user_id).await? else {
        return Err(laravel::abort(404));
    };

    let name = form.name.as_deref().unwrap_or(&client.name);
    let mut redirect_uris = form.redirect_uris.unwrap_or_else(|| client.redirect_uris());
    if let Some(redirect) = form.redirect {
        redirect_uris.push(redirect);
    }
    ClientRepository::update(&client, name, &redirect_uris).await?;

    let client = ClientRepository::find(&id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;
    Ok(Json(client_json(&client)))
}

/// `DELETE /oauth/clients/{id}`: cabut client beserta semua tokennya.
pub async fn delete_client(
    headers: HeaderMap,
    Params(id): Params<String>,
) -> laravel::Result<Json<Value>> {
    let user_id = current_user_id(&headers).await?;
    let Some(client) = ClientRepository::find_for_user(&id, user_id).await? else {
        return Err(laravel::abort(404));
    };

    ClientRepository::delete(&client).await?;
    Ok(Json(json!({ "revoked": true })))
}

/// `GET /oauth/tokens`: token aktif milik user.
pub async fn list_tokens(headers: HeaderMap) -> laravel::Result<Json<Value>> {
    let user_id = current_user_id(&headers).await?;
    let tokens = tokens::tokens_for_user(user_id).await?;
    Ok(Json(json!(
        tokens.iter().map(token_json).collect::<Vec<_>>()
    )))
}

/// `DELETE /oauth/tokens/{id}`: cabut satu token milik user.
pub async fn delete_token(
    headers: HeaderMap,
    Params(id): Params<String>,
) -> laravel::Result<Json<Value>> {
    let user_id = current_user_id(&headers).await?;
    let Some(token) = tokens::find_access_token(&id).await? else {
        return Err(laravel::abort(404));
    };
    if token.user_id != Some(user_id) {
        return Err(laravel::abort(404));
    }

    tokens::revoke_access_token(&id).await?;
    Ok(Json(json!({ "revoked": true })))
}

/// `GET /oauth/scopes`: semua scope yang terdaftar (`Passport::scopes`).
pub async fn list_scopes() -> Json<Value> {
    Json(json!(
        ScopeRegistry::scopes()
            .into_iter()
            .map(|scope| json!({ "id": scope.id, "description": scope.description }))
            .collect::<Vec<_>>()
    ))
}

/// `GET /oauth/personal-access-tokens`: token personal milik user.
/// Token personal dikenali dari `name` yang terisi (token biasa dari
/// grant lain tidak punya nama).
pub async fn list_personal_tokens(headers: HeaderMap) -> laravel::Result<Json<Value>> {
    let user_id = current_user_id(&headers).await?;
    let tokens = tokens::tokens_for_user(user_id).await?;
    let personal: Vec<Value> = tokens
        .iter()
        .filter(|token| token.name.is_some())
        .map(token_json)
        .collect();
    Ok(Json(json!(personal)))
}

#[laravel::input]
#[validate(anyone)]
pub struct CreatePersonalTokenRequest {
    pub name: Option<String>,
    pub scopes: Option<Vec<String>>,
}

/// `POST /oauth/personal-access-tokens`: buat personal access token.
/// Token aslinya dikembalikan sekali di `accessToken`.
pub async fn create_personal_token(
    headers: HeaderMap,
    Valid(form): Valid<CreatePersonalTokenRequest>,
) -> laravel::Result<(StatusCode, Json<Value>)> {
    let user_id = current_user_id(&headers).await?;
    let Some(name) = form.name.as_deref().filter(|name| !name.trim().is_empty()) else {
        return Err(laravel::abort_with(422, "name wajib diisi."));
    };

    let scopes = form.scopes.unwrap_or_default();
    let valid = ScopeRegistry::valid_scopes(&scopes);
    if valid.len() != scopes.len() {
        return Err(laravel::abort_with(400, "invalid_scope"));
    }

    let config = laravel::config();
    let config = config.section::<crate::config::PassportConfig>();
    let result = PersonalAccessTokenFactory::make(user_id, name, &valid, config).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "accessToken": result.access_token,
            "tokenType": result.token_type,
            "expiresIn": result.expires_in,
            "accessTokenId": result.access_token_id,
        })),
    ))
}

/// `DELETE /oauth/personal-access-tokens/{id}`: cabut personal token.
pub async fn delete_personal_token(
    headers: HeaderMap,
    Params(id): Params<String>,
) -> laravel::Result<Json<Value>> {
    delete_token(headers, Params(id)).await
}

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::config::Section;
use laravel::prelude::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::PassportConfig;
use crate::social;
use crate::tokens::{self, IssuedTokens};
use crate::user_store::UserStore;

use super::common::{
    authenticate_client, error, invalid_client, requested_scopes, validate_scopes,
};

/// Token endpoint pengganti Passport: `POST /oauth/token`.
///
/// Grant yang didukung (upstream + tambahan):
/// `password`, `client_credentials`, `authorization_code` (+PKCE),
/// `refresh_token`, `urn:ietf:params:oauth:grant-type:device_code`,
/// dan `social` (custom, dari coderello — bukan bagian upstream).
///
/// Bentuk request/response mengikuti Passport supaya client yang sudah
/// ada tidak perlu diubah: `grant_type`, `client_id`, `client_secret`,
/// dan balasan `token_type` / `expires_in` / `access_token` /
/// `refresh_token`. Error mengikuti bentuk OAuth:
/// `{"error": "invalid_grant"}` dan kawan-kawan, bukan 422 validasi.
#[laravel::input]
#[validate(anyone)]
pub struct TokenRequest {
    pub grant_type: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub refresh_token: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub scope: Option<String>,
    pub provider: Option<String>,
    pub access_token: Option<String>,
    pub device_code: Option<String>,
}

pub async fn token(
    config: Section<PassportConfig>,
    Valid(form): Valid<TokenRequest>,
) -> laravel::Result<(StatusCode, Json<Value>)> {
    match form.grant_type.as_deref() {
        Some("password") => password_grant(&config, &form).await,
        Some("client_credentials") => client_credentials_grant(&config, &form).await,
        Some("authorization_code") => authorization_code_grant(&config, &form).await,
        Some("refresh_token") => refresh_grant(&config, &form).await,
        Some("urn:ietf:params:oauth:grant-type:device_code") => {
            device_code_grant(&config, &form).await
        }
        Some("social") => social_grant(&config, &form).await,
        _ => Ok(error(StatusCode::BAD_REQUEST, "unsupported_grant_type")),
    }
}

/// Ambil `UserStore` aplikasi bila terdaftar; `None` bila aplikasi
/// tidak menyediakannya (grant password/social jadi `invalid_grant`).
async fn user_store() -> Option<std::sync::Arc<dyn UserStore>> {
    laravel::resolve::<dyn UserStore>()
        .await
        .ok()
        .map(Into::into)
}

async fn password_grant(
    config: &PassportConfig,
    form: &TokenRequest,
) -> laravel::Result<(StatusCode, Json<Value>)> {
    let client = match authenticate_client(
        config,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .await?
    {
        Ok(client) => client,
        Err(error) => return Ok(error),
    };
    if !client.client.has_grant_type("password") {
        return Ok(error(StatusCode::BAD_REQUEST, "unauthorized_client"));
    }

    let (Some(email), Some(password)) = (&form.username, &form.password) else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_request"));
    };

    let scopes = match validate_scopes(&client.client, &requested_scopes(form.scope.as_deref())) {
        Ok(scopes) => scopes,
        Err(error) => return Ok(error),
    };

    let Some(store) = user_store().await else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    };
    let user = store.find_by_email(email).await?;
    let Some(user) = user else {
        // Bakar biaya bcrypt yang sama seperti pengecekan asli, supaya
        // waktu respons tidak membocorkan ada tidaknya email itu.
        let _ = laravel::hash::make(password).await;
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    };
    let ok = match &user.password_hash {
        Some(hash) => laravel::hash::check(password, hash).await,
        // Akun social-only tidak punya password.
        None => false,
    };
    if !ok {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }

    let issued = tokens::issue_tokens(
        Some(user.id),
        &client.client.id,
        &scopes,
        None,
        config.token_ttl_seconds,
        config.refresh_token_ttl_seconds,
    )
    .await?;
    Ok((StatusCode::OK, Json(token_response(&issued))))
}

async fn client_credentials_grant(
    config: &PassportConfig,
    form: &TokenRequest,
) -> laravel::Result<(StatusCode, Json<Value>)> {
    let client = match authenticate_client(
        config,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .await?
    {
        Ok(client) => client,
        Err(error) => return Ok(error),
    };
    if !client.client.has_grant_type("client_credentials") {
        return Ok(error(StatusCode::BAD_REQUEST, "unauthorized_client"));
    }
    // Grant client credentials hanya untuk client confidential (punya
    // secret): client public tidak boleh memakai grant ini.
    if client.client.secret.is_none() {
        return Ok(invalid_client());
    }

    let scopes = match validate_scopes(&client.client, &requested_scopes(form.scope.as_deref())) {
        Ok(scopes) => scopes,
        Err(error) => return Ok(error),
    };

    // Upstream tidak menerbitkan refresh token untuk grant ini.
    let issued = tokens::issue_access_token(
        None,
        &client.client.id,
        &scopes,
        None,
        config.client_credentials_token_ttl_seconds,
    )
    .await?;
    Ok((StatusCode::OK, Json(token_response(&issued))))
}

async fn authorization_code_grant(
    config: &PassportConfig,
    form: &TokenRequest,
) -> laravel::Result<(StatusCode, Json<Value>)> {
    let client = match authenticate_client(
        config,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .await?
    {
        Ok(client) => client,
        Err(error) => return Ok(error),
    };
    if !client.client.has_grant_type("authorization_code") {
        return Ok(error(StatusCode::BAD_REQUEST, "unauthorized_client"));
    }

    let (Some(code), Some(redirect_uri)) = (&form.code, &form.redirect_uri) else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_request"));
    };

    let hash = tokens::hash_token(code);
    let Some(auth_code) = tokens::find_auth_code(&hash).await? else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    };
    if auth_code.revoked || tokens::expired(auth_code.expires_at) {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }
    if auth_code.client_id != client.client.id || auth_code.redirect_uri != *redirect_uri {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }
    if !pkce_valid(&auth_code, form.code_verifier.as_deref()) {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }

    // Code sekali pakai: cabut sebelum menerbitkan token.
    tokens::revoke_auth_code(&hash).await?;

    let issued = tokens::issue_tokens(
        Some(auth_code.user_id),
        &client.client.id,
        &auth_code.scopes_list(),
        None,
        config.token_ttl_seconds,
        config.refresh_token_ttl_seconds,
    )
    .await?;
    Ok((StatusCode::OK, Json(token_response(&issued))))
}

/// Verifikasi PKCE: bila code dibuat tanpa challenge, verifier tidak
/// diperlukan; bila ada challenge S256, verifier harus menghasilkan
/// hash yang sama; bila plain, harus sama persis.
fn pkce_valid(code: &crate::models::AuthCode, verifier: Option<&str>) -> bool {
    let Some(challenge) = &code.code_challenge else {
        return true;
    };
    let Some(verifier) = verifier else {
        return false;
    };

    match code.code_challenge_method.as_deref() {
        Some("plain") => verifier == challenge,
        _ => {
            let digest = Sha256::digest(verifier.as_bytes());
            URL_SAFE_NO_PAD.encode(digest) == *challenge
        }
    }
}

async fn refresh_grant(
    config: &PassportConfig,
    form: &TokenRequest,
) -> laravel::Result<(StatusCode, Json<Value>)> {
    let client = match authenticate_client(
        config,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .await?
    {
        Ok(client) => client,
        Err(error) => return Ok(error),
    };
    if !client.client.has_grant_type("refresh_token") && !client.from_env {
        return Ok(error(StatusCode::BAD_REQUEST, "unauthorized_client"));
    }

    let Some(refresh_token) = &form.refresh_token else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_request"));
    };

    let hash = tokens::hash_token(refresh_token);
    let Some(refresh) = tokens::find_refresh_token(&hash).await? else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    };
    if refresh.revoked || tokens::expired(refresh.expires_at) {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }
    let Some(access) = tokens::find_access_token(&refresh.access_token_id).await? else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    };
    if access.client_id != client.client.id {
        return Ok(invalid_client());
    }

    // Scope baru harus subset dari scope token lama (bila diminta).
    let requested = requested_scopes(form.scope.as_deref());
    let scopes = if requested.is_empty() {
        access.scopes_list()
    } else {
        let original = access.scopes_list();
        if requested.iter().any(|scope| !original.contains(scope)) {
            return Ok(error(StatusCode::BAD_REQUEST, "invalid_scope"));
        }
        match validate_scopes(&client.client, &requested) {
            Ok(scopes) => scopes,
            Err(error) => return Ok(error),
        }
    };

    // Rotasi: cabut pasangan lama sebelum menerbitkan yang baru.
    tokens::revoke_access_token(&refresh.access_token_id).await?;
    let issued = tokens::issue_tokens(
        access.user_id,
        &client.client.id,
        &scopes,
        access.name.as_deref(),
        config.token_ttl_seconds,
        config.refresh_token_ttl_seconds,
    )
    .await?;
    Ok((StatusCode::OK, Json(token_response(&issued))))
}

async fn device_code_grant(
    config: &PassportConfig,
    form: &TokenRequest,
) -> laravel::Result<(StatusCode, Json<Value>)> {
    let client = match authenticate_client(
        config,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .await?
    {
        Ok(client) => client,
        Err(error) => return Ok(error),
    };
    if !client
        .client
        .has_grant_type("urn:ietf:params:oauth:grant-type:device_code")
    {
        return Ok(error(StatusCode::BAD_REQUEST, "unauthorized_client"));
    }

    let Some(device_code) = &form.device_code else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_request"));
    };

    let hash = tokens::hash_token(device_code);
    let Some(mut device) = tokens::find_device_code(&hash).await? else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    };
    if device.client_id != client.client.id {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    }
    if device.revoked {
        // User menolak di halaman device.
        return Ok(error(StatusCode::BAD_REQUEST, "access_denied"));
    }
    if tokens::expired(device.expires_at) {
        return Ok(error(StatusCode::BAD_REQUEST, "expired_token"));
    }

    let now = laravel::now().timestamp();
    if !device.approved() {
        // Polling terlalu cepat: beri tahu client untuk melambat.
        let too_fast = device.last_polled_at.is_some_and(|last| {
            now.as_second() - last.as_second() < config.device_code_interval_seconds
        });
        device.last_polled_at = Some(now);
        update_device_poll(&device).await?;
        if too_fast {
            return Ok(error(StatusCode::BAD_REQUEST, "slow_down"));
        }
        return Ok(error(StatusCode::BAD_REQUEST, "authorization_pending"));
    }

    // Sekali pakai: hapus setelah berhasil (polling berikutnya jadi
    // `invalid_grant`; `revoked` dicadangkan untuk penolakan eksplisit).
    tokens::delete_device_code(&hash).await?;
    let user_id = device.user_id;
    let issued = tokens::issue_tokens(
        user_id,
        &client.client.id,
        &device.scopes_list(),
        None,
        config.token_ttl_seconds,
        config.refresh_token_ttl_seconds,
    )
    .await?;
    Ok((StatusCode::OK, Json(token_response(&issued))))
}

async fn update_device_poll(device: &crate::models::DeviceCode) -> laravel::Result<()> {
    use laravel::db::{self, col, values};

    db::table("oauth_device_codes")
        .filter(col("id").eq(&device.id))
        .update(values! { last_polled_at: device.last_polled_at })
        .await?;

    Ok(())
}

async fn social_grant(
    config: &PassportConfig,
    form: &TokenRequest,
) -> laravel::Result<(StatusCode, Json<Value>)> {
    let client = match authenticate_client(
        config,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .await?
    {
        Ok(client) => client,
        Err(error) => return Ok(error),
    };
    // Grant social (custom) diizinkan untuk client password dan
    // client env first-party — keduanya melayani aplikasi mobile.
    if !client.client.has_grant_type("social") && !client.client.has_grant_type("password") {
        return Ok(error(StatusCode::BAD_REQUEST, "unauthorized_client"));
    }

    let (Some(provider), Some(provider_token)) = (&form.provider, &form.access_token) else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_request"));
    };

    let scopes = match validate_scopes(&client.client, &requested_scopes(form.scope.as_deref())) {
        Ok(scopes) => scopes,
        Err(error) => return Ok(error),
    };

    let Some(store) = user_store().await else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    };
    let user = match provider.as_str() {
        "google" => {
            let Some(google_client_id) = &config.google_client_id else {
                return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
            };
            let mut audiences = vec![google_client_id.as_str()];
            if let Some(extra) = &config.google_audiences {
                audiences.extend(
                    extra
                        .split(',')
                        .map(str::trim)
                        .filter(|part| !part.is_empty()),
                );
            }
            social::google_user(store.as_ref(), provider_token, &audiences).await?
        }
        "apple" => {
            let Some(apple_client_id) = &config.apple_client_id else {
                return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
            };
            let mut audiences = vec![apple_client_id.as_str()];
            if let Some(extra) = &config.apple_audiences {
                audiences.extend(
                    extra
                        .split(',')
                        .map(str::trim)
                        .filter(|part| !part.is_empty()),
                );
            }
            social::apple_user(store.as_ref(), provider_token, &audiences).await?
        }
        _ => return Ok(error(StatusCode::BAD_REQUEST, "unsupported_grant_type")),
    };
    let Some(user) = user else {
        return Ok(error(StatusCode::BAD_REQUEST, "invalid_grant"));
    };

    let issued = tokens::issue_tokens(
        Some(user.id),
        &client.client.id,
        &scopes,
        None,
        config.token_ttl_seconds,
        config.refresh_token_ttl_seconds,
    )
    .await?;
    Ok((StatusCode::OK, Json(token_response(&issued))))
}

fn token_response(issued: &IssuedTokens) -> Value {
    let mut response = json!({
        "token_type": "Bearer",
        "expires_in": issued.expires_in,
        "access_token": issued.access_token,
    });
    if let Some(refresh_token) = &issued.refresh_token {
        response["refresh_token"] = json!(refresh_token);
    }

    response
}

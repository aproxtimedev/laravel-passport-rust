use laravel::auth::{Auth, Authenticatable};
use laravel::config::Section;
use laravel::db::{self, values};
use laravel::http::{Redirect, Response};
use laravel::prelude::*;
use laravel::session::Session;
use laravel::view::Html;
use serde_json::json;

use crate::config::PassportConfig;
use crate::tokens;

use super::common::{authenticate_client, error, requested_scopes, validate_scopes};
use super::views;

/// Huruf/angka yang tidak ambigu untuk `user_code` (tanpa 0/O/1/I).
const USER_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[laravel::input]
#[validate(anyone)]
pub struct DeviceCodeRequest {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub scope: Option<String>,
}

#[laravel::input]
#[validate(anyone)]
pub struct DeviceApproval {
    pub user_code: Option<String>,
}

/// `POST /oauth/device/code`: perangkat meminta device code + user
/// code (10 menit). Balasan mengikuti RFC 8628.
pub async fn device_code(
    config: Section<PassportConfig>,
    Valid(form): Valid<DeviceCodeRequest>,
) -> laravel::Result<(StatusCode, Json<serde_json::Value>)> {
    let client = match authenticate_client(
        &config,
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

    let scopes = match validate_scopes(&client.client, &requested_scopes(form.scope.as_deref())) {
        Ok(scopes) => scopes,
        Err(error) => return Ok(error),
    };

    // User code harus unik di antara device code yang masih aktif.
    let mut user_code = generate_user_code();
    for _ in 0..5 {
        if tokens::find_device_code_by_user_code(&user_code)
            .await?
            .is_none()
        {
            break;
        }
        user_code = generate_user_code();
    }

    let device_code = laravel::str::random(64);
    let now = laravel::now().timestamp();
    db::table("oauth_device_codes")
        .insert(values! {
            id: tokens::hash_token(&device_code),
            user_id: Option::<i64>::None,
            client_id: &client.client.id,
            user_code: tokens::hash_token(&user_code),
            scopes: crate::models::scopes_json(&scopes),
            revoked: false,
            expires_at: tokens::expires_in(config.device_code_ttl_seconds),
            last_polled_at: Option::<laravel::time::Timestamp>::None,
            created_at: now,
            updated_at: now,
        })
        .await?;

    let verification_uri = config.device_verification_uri.clone();
    let verification_uri_complete = format!(
        "{verification_uri}?{}",
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("user_code", &user_code)
            .finish()
    );

    Ok((
        StatusCode::OK,
        Json(json!({
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": verification_uri,
            "verification_uri_complete": verification_uri_complete,
            "expires_in": config.device_code_ttl_seconds,
            "interval": config.device_code_interval_seconds,
        })),
    ))
}

fn generate_user_code() -> String {
    let bytes = laravel::str::random(8);
    bytes
        .bytes()
        .map(|byte| USER_CODE_ALPHABET[(byte as usize) % USER_CODE_ALPHABET.len()] as char)
        .collect()
}

/// `GET /oauth/device`: halaman aktivasi (tamu diarahkan ke login).
pub async fn device_form<U: Authenticatable<Id = i64>>(
    config: Section<PassportConfig>,
    auth: Auth<U>,
    session: Session,
) -> laravel::Result<Response> {
    if auth.user().await?.is_none() {
        return Ok(Response::new(Redirect::to(login_url(
            &config,
            "/oauth/device",
        ))));
    }

    let error: Option<String> = session.pull("passport.device_error");
    Ok(Response::new(Html::raw(views::device_page(
        error.as_deref(),
    ))))
}

/// `POST /oauth/device`: user memasukkan user code untuk menyetujui
/// perangkat.
pub async fn device_approve<U: Authenticatable<Id = i64>>(
    config: Section<PassportConfig>,
    auth: Auth<U>,
    session: Session,
    Valid(form): Valid<DeviceApproval>,
) -> laravel::Result<Response> {
    let Some(user_id) = auth.id().await? else {
        return Ok(Response::new(Redirect::to(login_url(
            &config,
            "/oauth/device",
        ))));
    };

    let Some(user_code) = form.user_code.as_deref().map(str::trim) else {
        session.put("passport.device_error", "Kode wajib diisi.");
        return Ok(Response::new(Redirect::to("/oauth/device")));
    };

    let device = tokens::find_device_code_by_user_code(user_code).await?;
    let error = match &device {
        None => Some("Kode tidak ditemukan. Periksa lagi kode di perangkat Anda."),
        Some(device) if device.revoked || tokens::expired(device.expires_at) => {
            Some("Kode sudah kedaluwarsa. Minta kode baru di perangkat Anda.")
        }
        Some(device) if device.approved() => Some("Kode ini sudah dipakai."),
        _ => None,
    };
    if let Some(message) = error {
        session.put("passport.device_error", message);
        return Ok(Response::new(Redirect::to("/oauth/device")));
    }

    let device = device.unwrap();
    tokens::approve_device_code(&device.id, user_id).await?;
    Ok(Response::new(Html::raw(views::device_approved_page())))
}

fn login_url(config: &PassportConfig, redirect: &str) -> String {
    format!(
        "{}?{}",
        config.login_route,
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("redirect", redirect)
            .finish()
    )
}

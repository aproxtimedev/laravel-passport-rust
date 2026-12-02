use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::http::client;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::sha2::Sha256;
use rsa::signature::Verifier;
use rsa::{BigUint, RsaPublicKey};
use serde::Deserialize;
use serde_json::Value;

use crate::user_store::{PassportUser, UserStore};

/// Verifikasi token akses Google lewat userinfo, lalu cari/buat user.
/// Token yang tidak valid menghasilkan `None` (pemanggil membalas
/// `invalid_grant`).
pub async fn google_user(
    store: &dyn UserStore,
    provider_token: &str,
) -> laravel::Result<Option<PassportUser>> {
    #[derive(Deserialize)]
    struct GoogleUser {
        id: String,
        #[serde(default)]
        email: Option<String>,
        #[serde(default)]
        verified_email: Option<bool>,
        #[serde(default)]
        name: Option<String>,
    }

    let response = client::get("https://www.googleapis.com/oauth2/v2/userinfo")
        .token(provider_token)
        .accept_json()
        .ensure_successful()
        .await;
    let Ok(response) = response else {
        return Ok(None);
    };
    let Ok(profile) = response.json::<GoogleUser>() else {
        return Ok(None);
    };

    let verified_email = if profile.verified_email == Some(true) {
        profile.email.as_deref()
    } else {
        None
    };

    store
        .find_or_create_social(
            "google",
            &profile.id,
            verified_email,
            profile.name.as_deref(),
        )
        .await
}

/// Verifikasi ID token Apple dari aplikasi mobile: signature diperiksa
/// terhadap JWKS Apple (token dari client tidak boleh dipercaya begitu
/// saja), lalu `iss`/`aud`/`exp` dicek. Berbeda dengan handler web
/// login Apple, di sana token datang langsung dari endpoint token
/// Apple lewat TLS.
pub async fn apple_user(
    store: &dyn UserStore,
    id_token: &str,
    apple_client_id: &str,
) -> laravel::Result<Option<PassportUser>> {
    let claims = match verify_apple_id_token(id_token, apple_client_id).await {
        Ok(claims) => claims,
        Err(_) => return Ok(None),
    };

    let Some(sub) = claims["sub"].as_str() else {
        return Ok(None);
    };
    let email = claims["email"].as_str();
    let email_verified = match claims.get("email_verified") {
        Some(Value::Bool(verified)) => *verified,
        Some(Value::String(verified)) => verified == "true",
        _ => false,
    };
    let verified_email = if email_verified { email } else { None };

    // ID token Apple tidak membawa nama.
    store
        .find_or_create_social("apple", sub, verified_email, None)
        .await
}

async fn verify_apple_id_token(id_token: &str, client_id: &str) -> laravel::Result<Value> {
    let mut parts = id_token.split('.');
    let (Some(header), Some(payload), Some(signature)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(laravel::abort(502));
    };
    if parts.next().is_some() {
        return Err(laravel::abort(502));
    }

    let header_json: Value = URL_SAFE_NO_PAD
        .decode(header)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .filter(Value::is_object)
        .ok_or_else(|| laravel::abort(502))?;
    let kid = header_json["kid"]
        .as_str()
        .ok_or_else(|| laravel::abort(502))?;

    #[derive(Deserialize)]
    struct Jwks {
        keys: Vec<Jwk>,
    }
    #[derive(Deserialize)]
    struct Jwk {
        kid: String,
        #[allow(dead_code)]
        kty: String,
        n: String,
        e: String,
    }

    let jwks: Jwks = client::get("https://appleid.apple.com/auth/keys")
        .accept_json()
        .ensure_successful()
        .await?
        .json()?;
    let key = jwks
        .keys
        .iter()
        .find(|key| key.kid == kid)
        .ok_or_else(|| laravel::abort(502))?;

    let n = URL_SAFE_NO_PAD
        .decode(&key.n)
        .map_err(|_| laravel::abort(502))?;
    let e = URL_SAFE_NO_PAD
        .decode(&key.e)
        .map_err(|_| laravel::abort(502))?;
    let public_key = RsaPublicKey::new(BigUint::from_bytes_be(&n), BigUint::from_bytes_be(&e))
        .map_err(|_| laravel::abort(502))?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| laravel::abort(502))?;
    let signature =
        Signature::try_from(signature_bytes.as_slice()).map_err(|_| laravel::abort(502))?;
    VerifyingKey::<Sha256>::new(public_key)
        .verify(format!("{header}.{payload}").as_bytes(), &signature)
        .map_err(|_| laravel::abort(502))?;

    let claims: Value = URL_SAFE_NO_PAD
        .decode(payload)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .filter(Value::is_object)
        .ok_or_else(|| laravel::abort(502))?;

    if claims.get("iss").and_then(Value::as_str) != Some("https://appleid.apple.com") {
        return Err(laravel::abort(502));
    }
    let audience_ok = match claims.get("aud") {
        Some(Value::String(aud)) => aud == client_id,
        Some(Value::Array(auds)) => auds.iter().any(|aud| aud.as_str() == Some(client_id)),
        _ => false,
    };
    if !audience_ok {
        return Err(laravel::abort(502));
    }
    let now = laravel::now().timestamp().as_second();
    if claims
        .get("exp")
        .and_then(Value::as_i64)
        .is_some_and(|exp| exp <= now)
    {
        return Err(laravel::abort(502));
    }

    Ok(claims)
}

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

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

/// Toleransi selisih jam antara server kita dan Apple (detik).
/// Apple di PHP memakai 3 detik; 5 detik memberi ruang lebih.
pub const CLOCK_SKEW_LEEWAY: i64 = 5;

/// Masa berlaku cache JWKS Apple (detik) — sama seperti PHP yang
/// menyimpan kunci Apple di cache 5 menit.
pub const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);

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
    audiences: &[&str],
) -> laravel::Result<Option<PassportUser>> {
    let claims = match verify_apple_id_token(id_token, audiences).await {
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

async fn verify_apple_id_token(id_token: &str, audiences: &[&str]) -> laravel::Result<Value> {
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
    if header_json.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err(laravel::abort(502));
    }
    let kid = header_json["kid"]
        .as_str()
        .ok_or_else(|| laravel::abort(502))?;

    let jwks = fetch_apple_jwks(false).await?;
    let key = match jwks.keys.iter().find(|key| key.kid.as_deref() == Some(kid)) {
        Some(key) => key.clone(),
        None => {
            // Apple mungkin baru merotasi kunci: ambil JWKS segar sekali
            // sebelum menolak token, supaya token dengan `kid` baru tidak
            // ditolak sampai cache 5 menit kedaluwarsa.
            let fresh = fetch_apple_jwks(true).await?;
            fresh
                .keys
                .iter()
                .find(|key| key.kid.as_deref() == Some(kid))
                .ok_or_else(|| laravel::abort(502))?
                .clone()
        }
    };
    let public_key = key.rsa_public_key().ok_or_else(|| laravel::abort(502))?;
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
        Some(Value::String(aud)) => audiences.contains(&aud.as_str()),
        Some(Value::Array(auds)) => auds
            .iter()
            .filter_map(Value::as_str)
            .any(|aud| audiences.contains(&aud)),
        _ => false,
    };
    if !audience_ok {
        return Err(laravel::abort(502));
    }
    let now = laravel::now().timestamp().as_second();
    // `exp` wajib: token tanpa masa kedaluwarsa tidak boleh lolos.
    let Some(exp) = claims.get("exp").and_then(Value::as_i64) else {
        return Err(laravel::abort(502));
    };
    if exp <= now - CLOCK_SKEW_LEEWAY {
        return Err(laravel::abort(502));
    }
    // `iat`/`nbf` dicek bila ada: token tidak boleh berasal dari masa
    // depan (di luar toleransi selisih jam).
    if claims
        .get("iat")
        .and_then(Value::as_i64)
        .is_some_and(|iat| iat > now + CLOCK_SKEW_LEEWAY)
    {
        return Err(laravel::abort(502));
    }
    if claims
        .get("nbf")
        .and_then(Value::as_i64)
        .is_some_and(|nbf| nbf > now + CLOCK_SKEW_LEEWAY)
    {
        return Err(laravel::abort(502));
    }

    Ok(claims)
}

#[derive(Debug, Clone, Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    /// ID kunci. Opsional: satu entri JWKS tanpa `kid` tidak boleh
    /// membuat parsing seluruh daftar kunci gagal (entri itu dilewati
    /// saat mencari kunci, karena tidak bisa dicocokkan).
    #[serde(default)]
    kid: Option<String>,
    /// Jenis kunci. Kunci non-RSA dilewati saat verifikasi (lihat
    /// [`Jwk::rsa_public_key`]) — `n`/`e` yang tidak ada tidak boleh
    /// membuat parsing seluruh daftar kunci gagal.
    #[serde(default)]
    kty: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

impl Jwk {
    /// Kunci publik RSA dari JWK ini, atau `None` bila kuncinya bukan
    /// RSA (mis. EC) atau `n`/`e`-nya tidak ada / tidak bisa dibaca.
    fn rsa_public_key(&self) -> Option<RsaPublicKey> {
        if !matches!(self.kty.as_deref(), None | Some("RSA")) {
            return None;
        }
        let n = URL_SAFE_NO_PAD.decode(self.n.as_ref()?).ok()?;
        let e = URL_SAFE_NO_PAD.decode(self.e.as_ref()?).ok()?;
        RsaPublicKey::new(BigUint::from_bytes_be(&n), BigUint::from_bytes_be(&e)).ok()
    }
}

struct CachedJwks {
    fetched_at: Instant,
    jwks: Jwks,
}

static JWKS_CACHE: LazyLock<Mutex<HashMap<String, CachedJwks>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Ambil JWKS Apple, memakai cache 5 menit bila masih segar.
/// `force_refresh` melewati cache (dipakai saat `kid` tidak ditemukan,
/// karena Apple mungkin baru merotasi kunci).
async fn fetch_apple_jwks(force_refresh: bool) -> laravel::Result<Jwks> {
    const URL: &str = "https://appleid.apple.com/auth/keys";
    if !force_refresh
        && let Some(cached) = JWKS_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(URL)
            .filter(|cached| cached.fetched_at.elapsed() < JWKS_CACHE_TTL)
    {
        return Ok(cached.jwks.clone());
    }

    let jwks: Jwks = client::get(URL)
        .accept_json()
        .ensure_successful()
        .await?
        .json()?;
    JWKS_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            URL.to_owned(),
            CachedJwks {
                fetched_at: Instant::now(),
                jwks: jwks.clone(),
            },
        );
    Ok(jwks)
}

/// Kosongkan cache JWKS. Dipakai test yang memalsukan JWKS (supaya kunci
/// palsu dari test lain tidak terpakai) dan bila kunci Apple dirotasi
/// secara darurat.
pub fn clear_jwks_cache() {
    JWKS_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
}

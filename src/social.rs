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

/// Masa berlaku cache JWKS Google/Apple (detik) — sama seperti PHP
/// yang menyimpan kunci Apple di cache 5 menit.
pub const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);

/// Verifikasi token Google lewat grant `social`, lalu cari/buat user.
/// Token yang tidak valid menghasilkan `None` (pemanggil membalas
/// `invalid_grant`).
///
/// ID token (JWT) diverifikasi terhadap JWKS Google (`iss`/`aud`/
/// `exp` dicek). Access token opaque dicek audience-nya lewat
/// tokeninfo — userinfo saja tidak cukup, karena ia menerima token
/// yang diterbitkan untuk aplikasi lain (serangan token substitution).
pub async fn google_user(
    store: &dyn UserStore,
    provider_token: &str,
    audiences: &[&str],
) -> laravel::Result<Option<PassportUser>> {
    if is_jwt_token(provider_token) {
        let claims = match verify_rs256_id_token(
            provider_token,
            "https://www.googleapis.com/oauth2/v3/certs",
            &["https://accounts.google.com", "accounts.google.com"],
            audiences,
        )
        .await
        {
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
        return store
            .find_or_create_social("google", sub, verified_email, claims["name"].as_str())
            .await;
    }

    if !google_access_token_audience_ok(provider_token, audiences).await {
        return Ok(None);
    }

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

/// Token berbentuk JWT bila punya 3 bagian dipisah titik dan cukup
/// panjang — ID token Google/Apple selalu begitu, access token opaque
/// (`ya29...`) tidak.
fn is_jwt_token(token: &str) -> bool {
    token.len() > 100 && token.split('.').count() == 3
}

/// Cek audience access token Google lewat tokeninfo: `aud` harus
/// salah satu client ID kita dan token belum kedaluwarsa.
async fn google_access_token_audience_ok(token: &str, audiences: &[&str]) -> bool {
    #[derive(Deserialize)]
    struct TokenInfo {
        #[serde(default)]
        aud: Option<String>,
        // tokeninfo mengembalikan `expires_in` sebagai string ("3599").
        #[serde(default)]
        expires_in: Option<Value>,
    }

    let Ok(response) = client::get("https://oauth2.googleapis.com/tokeninfo")
        .query([("access_token", token)])
        .accept_json()
        .ensure_successful()
        .await
    else {
        return false;
    };
    let Ok(info) = response.json::<TokenInfo>() else {
        return false;
    };
    let Some(aud) = info.aud.as_deref() else {
        return false;
    };
    if !audiences.contains(&aud) {
        return false;
    }
    let expires_in = match info.expires_in {
        Some(Value::String(ref seconds)) => seconds.parse::<i64>().unwrap_or(0),
        Some(Value::Number(ref seconds)) => seconds.as_i64().unwrap_or(0),
        _ => 0,
    };
    expires_in > 0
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
    let claims = match verify_rs256_id_token(
        id_token,
        "https://appleid.apple.com/auth/keys",
        &["https://appleid.apple.com"],
        audiences,
    )
    .await
    {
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

/// Verifikasi ID token RS256 (Google/Apple): signature diperiksa
/// terhadap JWKS provider (token dari client tidak boleh dipercaya
/// begitu saja), lalu `iss`/`aud`/`exp` dicek. `iss` harus salah satu
/// dari `issuers`, dan `aud` (string atau array) harus menyinggung
/// salah satu dari `audiences`.
async fn verify_rs256_id_token(
    id_token: &str,
    jwks_url: &str,
    issuers: &[&str],
    audiences: &[&str],
) -> laravel::Result<Value> {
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

    let jwks = fetch_jwks(jwks_url, false).await?;
    let key = match jwks.keys.iter().find(|key| key.kid.as_deref() == Some(kid)) {
        Some(key) => key.clone(),
        None => {
            // Provider mungkin baru merotasi kunci: ambil JWKS segar
            // sekali sebelum menolak token, supaya token dengan `kid`
            // baru tidak ditolak sampai cache 5 menit kedaluwarsa.
            let fresh = fetch_jwks(jwks_url, true).await?;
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

    if !claims
        .get("iss")
        .and_then(Value::as_str)
        .is_some_and(|iss| issuers.contains(&iss))
    {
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
    /// Kapan terakhir ambil-ulang paksa untuk URL ini. Tanpa ini,
    /// token palsu dengan `kid` acak memicu satu request keluar ke
    /// Google/Apple di setiap request — dibanjiri, server kita bisa
    /// kena rate limit dan login yang sah ikut gagal.
    last_forced_refresh: Option<Instant>,
    jwks: Jwks,
}

/// Jeda minimum antar ambil-ulang paksa JWKS per URL.
pub const JWKS_FORCE_REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(30);

static JWKS_CACHE: LazyLock<Mutex<HashMap<String, CachedJwks>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Ambil JWKS, memakai cache 5 menit per URL bila masih segar.
/// `force_refresh` melewati cache (dipakai saat `kid` tidak ditemukan,
/// karena provider mungkin baru merotasi kunci) — tapi paling sering
/// sekali per 30 detik per URL: bila ambil-ulang sudah terjadi dalam
/// jangka itu, JWKS cache dipakai lagi dan token ditolak tanpa
/// request keluar.
async fn fetch_jwks(url: &str, force_refresh: bool) -> laravel::Result<Jwks> {
    if !force_refresh
        && let Some(cached) = JWKS_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(url)
            .filter(|cached| cached.fetched_at.elapsed() < JWKS_CACHE_TTL)
    {
        return Ok(cached.jwks.clone());
    }

    if force_refresh {
        let mut cache = JWKS_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = cache.get_mut(url) {
            if let Some(last) = entry.last_forced_refresh
                && last.elapsed() < JWKS_FORCE_REFRESH_MIN_INTERVAL
            {
                // Terlalu cepat sejak ambil-ulang terakhir: pakai
                // JWKS cache — `kid` tetap tidak ketemu, jadi token
                // ditolak tanpa request keluar.
                return Ok(entry.jwks.clone());
            }
            entry.last_forced_refresh = Some(Instant::now());
        }
    }

    let jwks: Jwks = client::get(url)
        .accept_json()
        .ensure_successful()
        .await?
        .json()?;
    JWKS_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            url.to_owned(),
            CachedJwks {
                fetched_at: Instant::now(),
                last_forced_refresh: if force_refresh {
                    Some(Instant::now())
                } else {
                    None
                },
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

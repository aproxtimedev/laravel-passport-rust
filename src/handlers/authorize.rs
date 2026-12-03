use laravel::auth::{Auth, Authenticatable};
use laravel::config::Section;
use laravel::db::{self, values};
use laravel::http::{Redirect, Response};
use laravel::prelude::*;
use laravel::session::Session;
use laravel::view::Html;
use serde::{Deserialize, Serialize};

use crate::clients::ClientRepository;
use crate::config::PassportConfig;
use crate::models::OAuthClient;
use crate::scopes::Passport as ScopeRegistry;
use crate::tokens;

use super::views;

/// Kunci session untuk permintaan authorize yang sedang berjalan.
/// Mirip `RetrievesAuthRequestFromSession` di upstream: permintaan
/// disimpan di session, dan POST approve/deny hanya boleh sekali.
const SESSION_KEY: &str = "passport.auth_request";

/// Permintaan authorize yang tersimpan di session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    /// Token sekali pakai yang menjaga POST approve/deny (pengganti
    /// CSRF di endpoint ini, yang memang CSRF-exempt).
    pub auth_token: String,
}

#[laravel::query]
pub struct AuthorizeQuery {
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub response_type: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

#[laravel::input]
#[validate(anyone)]
pub struct AuthorizeDecision {
    pub auth_token: Option<String>,
    pub approved: Option<String>,
}

/// `GET /oauth/authorize`: validasi permintaan, arahkan tamu ke login,
/// lalu tampilkan halaman consent.
pub async fn authorize<U: Authenticatable<Id = i64>>(
    config: Section<PassportConfig>,
    auth: Auth<U>,
    session: Session,
    Query(query): Query<AuthorizeQuery>,
    request: Request,
) -> laravel::Result<Response> {
    let validated = match validate_request(&query).await {
        Ok(validated) => validated,
        Err((status, message)) => {
            return Ok(Response::new(Html::raw(views::error_page(
                "Permintaan tidak valid",
                &message,
            )))
            .with_status(status));
        }
    };

    // Tamu diarahkan ke route login aplikasi; setelah login, aplikasi
    // mengarahkan kembali ke URL authorize ini (parameter `redirect`).
    if auth.user().await?.is_none() {
        let login_url = format!(
            "{}?{}",
            config.login_route,
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("redirect", &request.full_url())
                .finish()
        );
        return Ok(Response::new(Redirect::to(login_url)));
    }

    let auth_token = laravel::str::random(32);
    let auth_request = AuthRequest {
        client_id: validated.client.id.clone(),
        redirect_uri: validated.redirect_uri,
        scopes: validated.scopes.clone(),
        state: query.state.clone(),
        code_challenge: query.code_challenge.clone(),
        code_challenge_method: query.code_challenge_method.clone(),
        auth_token: auth_token.clone(),
    };
    session.put(SESSION_KEY, &auth_request);

    let descriptions: Vec<(String, String)> = ScopeRegistry::scopes()
        .into_iter()
        .map(|scope| (scope.id, scope.description))
        .collect();
    Ok(Response::new(Html::raw(views::consent_page(
        &validated.client.name,
        &validated.scopes,
        &descriptions,
        &auth_token,
    ))))
}

/// `POST /oauth/authorize`: approve (terbitkan auth code 10 menit,
/// sekali pakai) atau deny (redirect dengan `error=access_denied`).
pub async fn decide<U: Authenticatable<Id = i64>>(
    config: Section<PassportConfig>,
    auth: Auth<U>,
    session: Session,
    Valid(form): Valid<AuthorizeDecision>,
) -> laravel::Result<Response> {
    // Sekali pakai: permintaan hilang dari session setelah dibaca.
    let Some(auth_request) = session.pull::<AuthRequest>(SESSION_KEY) else {
        return Ok(Response::new(Html::raw(views::error_page(
            "Permintaan kedaluwarsa",
            "Permintaan authorize tidak ditemukan atau sudah dipakai. Silakan mulai lagi dari aplikasi.",
        )))
        .with_status(StatusCode::FORBIDDEN));
    };
    if form.auth_token.as_deref() != Some(auth_request.auth_token.as_str()) {
        return Ok(Response::new(Html::raw(views::error_page(
            "Permintaan tidak valid",
            "Token authorize tidak cocok.",
        )))
        .with_status(StatusCode::FORBIDDEN));
    }

    let Some(user_id) = auth.id().await? else {
        let login_url = format!(
            "{}?{}",
            config.login_route,
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("redirect", "/oauth/authorize")
                .finish()
        );
        return Ok(Response::new(Redirect::to(login_url)));
    };

    if form.approved.as_deref() != Some("1") {
        let redirect = with_query(
            &auth_request.redirect_uri,
            &[
                ("error", "access_denied"),
                ("state", auth_request.state.as_deref().unwrap_or("")),
            ],
        );
        return Ok(Response::new(Redirect::to(redirect)));
    }

    let code = laravel::str::random(64);
    let now = laravel::now().timestamp();
    db::table("oauth_auth_codes")
        .insert(values! {
            id: tokens::hash_token(&code),
            user_id: user_id,
            client_id: &auth_request.client_id,
            redirect_uri: &auth_request.redirect_uri,
            code_challenge: auth_request.code_challenge.as_deref(),
            code_challenge_method: auth_request.code_challenge_method.as_deref(),
            scopes: crate::models::scopes_json(&auth_request.scopes),
            revoked: false,
            expires_at: tokens::expires_in(config.auth_code_ttl_seconds),
            created_at: now,
            updated_at: now,
        })
        .await?;

    let redirect = with_query(
        &auth_request.redirect_uri,
        &[
            ("code", &code),
            ("state", auth_request.state.as_deref().unwrap_or("")),
        ],
    );
    Ok(Response::new(Redirect::to(redirect)))
}

struct ValidatedRequest {
    client: OAuthClient,
    redirect_uri: String,
    scopes: Vec<String>,
}

/// `code_challenge` mengikuti RFC-7636: 43-128 karakter dari
/// `A-Z a-z 0-9 - . _ ~`.
fn valid_code_challenge(challenge: &str) -> bool {
    (43..=128).contains(&challenge.len())
        && challenge
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~'))
}

async fn validate_request(
    query: &AuthorizeQuery,
) -> Result<ValidatedRequest, (StatusCode, String)> {
    let bad = |message: &str| (StatusCode::BAD_REQUEST, message.to_owned());

    let Some(client_id) = &query.client_id else {
        return Err(bad("client_id wajib diisi."));
    };
    let client = match ClientRepository::find_active(client_id).await {
        Ok(Some(client)) => client,
        _ => return Err(bad("Client tidak ditemukan.")),
    };
    if !client.has_grant_type("authorization_code") {
        return Err(bad("Client tidak diizinkan memakai authorization code."));
    }

    // Client public (tanpa secret) wajib memakai PKCE: tanpa
    // code_challenge, permintaan ditolak — seperti upstream
    // (`testRequireCodeChallenge`).
    if client.secret.is_none() && query.code_challenge.as_deref().is_none_or(str::is_empty) {
        return Err(bad("Client public wajib mengirim code_challenge (PKCE)."));
    }
    if let Some(challenge) = &query.code_challenge
        && !valid_code_challenge(challenge)
    {
        return Err(bad(
            "code_challenge harus mengikuti RFC-7636 (43-128 karakter).",
        ));
    }

    let redirect_uri = match &query.redirect_uri {
        Some(uri) => {
            if !client.redirect_uris().contains(uri) {
                return Err(bad("redirect_uri tidak terdaftar untuk client ini."));
            }
            uri.clone()
        }
        // Bila client hanya punya satu redirect URI, pakai itu.
        None => {
            let uris = client.redirect_uris();
            if uris.len() == 1 {
                uris.into_iter().next().unwrap()
            } else {
                return Err(bad("redirect_uri wajib diisi."));
            }
        }
    };

    if query.response_type.as_deref() != Some("code") {
        return Err(bad("response_type harus 'code'."));
    }

    if let Some(method) = &query.code_challenge_method
        && method != "S256"
        && method != "plain"
    {
        return Err(bad("code_challenge_method harus 'S256' atau 'plain'."));
    }

    let scopes: Vec<String> = query
        .scope
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    for scope in &scopes {
        if !ScopeRegistry::has_scope(scope) || !client.has_scope(scope) {
            return Err(bad(&format!(
                "Scope '{scope}' tidak dikenal atau tidak diizinkan."
            )));
        }
    }

    Ok(ValidatedRequest {
        client,
        redirect_uri,
        scopes,
    })
}

/// Tambah parameter query ke URL redirect (state kosong dilewati).
fn with_query(base: &str, params: &[(&str, &str)]) -> String {
    let mut url = match url::Url::parse(base) {
        Ok(url) => url,
        Err(_) => return base.to_owned(),
    };
    {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in params {
            if !value.is_empty() {
                pairs.append_pair(key, value);
            }
        }
    }
    url.to_string()
}

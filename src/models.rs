use laravel::db;
use laravel::time::Timestamp;

use crate::scopes::scope_exists_in;

/// OAuth client (`oauth_clients`), padanan `Client` di upstream.
/// Secret disimpan sebagai SHA-256 hex (lihat `tokens::hash_secret`);
/// `redirect_uris`, `grant_types`, dan `scopes` disimpan sebagai array
/// JSON di kolom text.
#[derive(Debug, Clone, db::FromRow)]
pub struct OAuthClient {
    pub id: String,
    pub user_id: Option<i64>,
    pub name: String,
    pub secret: Option<String>,
    pub provider: Option<String>,
    pub redirect_uris: String,
    pub grant_types: String,
    pub scopes: Option<String>,
    pub personal_access_client: bool,
    pub password_client: bool,
    pub revoked: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl OAuthClient {
    /// Redirect URI yang terdaftar (array JSON).
    pub fn redirect_uris(&self) -> Vec<String> {
        parse_json_array(&self.redirect_uris)
    }

    /// Grant type yang diizinkan untuk client ini (array JSON).
    pub fn grant_types(&self) -> Vec<String> {
        parse_json_array(&self.grant_types)
    }

    /// Scope yang diizinkan untuk client ini; `None` berarti semua
    /// scope yang terdaftar diizinkan.
    pub fn allowed_scopes(&self) -> Option<Vec<String>> {
        self.scopes.as_deref().map(parse_json_array)
    }

    /// Apakah client ini confidential (punya secret).
    pub fn confidential(&self) -> bool {
        self.secret
            .as_ref()
            .is_some_and(|secret| !secret.is_empty())
    }

    /// Apakah client ini first-party (tidak dimiliki user tertentu).
    pub fn first_party(&self) -> bool {
        self.user_id.is_none()
    }

    /// Apakah client boleh memakai grant type ini.
    pub fn has_grant_type(&self, grant_type: &str) -> bool {
        self.grant_types().iter().any(|grant| grant == grant_type)
    }

    /// Apakah client boleh meminta scope ini.
    pub fn has_scope(&self, scope: &str) -> bool {
        match self.allowed_scopes() {
            None => true,
            Some(allowed) => scope_exists_in(scope, &allowed),
        }
    }
}

/// Access token (`oauth_access_tokens`), padanan `Token` di upstream.
/// `id` adalah SHA-256 hex dari token; `user_id` null untuk token
/// client credentials.
#[derive(Debug, Clone, db::FromRow)]
pub struct AccessToken {
    pub id: String,
    pub user_id: Option<i64>,
    pub client_id: String,
    pub name: Option<String>,
    pub scopes: Option<String>,
    pub revoked: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Option<Timestamp>,
}

impl AccessToken {
    /// Scope yang diberikan ke token ini (array JSON).
    pub fn scopes_list(&self) -> Vec<String> {
        self.scopes
            .as_deref()
            .map(parse_json_array)
            .unwrap_or_default()
    }

    /// Apakah token ini boleh memakai scope tersebut (`Token::can` di
    /// upstream). Scope `*` memberi semua scope.
    pub fn can(&self, scope: &str) -> bool {
        scope_exists_in(scope, &self.scopes_list())
    }

    /// Kebalikan `can`.
    pub fn cant(&self, scope: &str) -> bool {
        !self.can(scope)
    }
}

/// Refresh token (`oauth_refresh_tokens`), padanan `RefreshToken` di upstream.
#[derive(Debug, Clone, db::FromRow)]
pub struct RefreshToken {
    pub id: String,
    pub access_token_id: String,
    pub revoked: bool,
    pub expires_at: Option<Timestamp>,
}

/// Authorization code (`oauth_auth_codes`), padanan `AuthCode` di upstream.
/// `id` adalah SHA-256 hex dari code.
#[derive(Debug, Clone, db::FromRow)]
pub struct AuthCode {
    pub id: String,
    pub user_id: i64,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub scopes: Option<String>,
    pub revoked: bool,
    pub expires_at: Option<Timestamp>,
}

impl AuthCode {
    /// Scope yang diminta saat authorize (array JSON).
    pub fn scopes_list(&self) -> Vec<String> {
        self.scopes
            .as_deref()
            .map(parse_json_array)
            .unwrap_or_default()
    }
}

/// Device code (`oauth_device_codes`), padanan `DeviceCode` di upstream.
/// `id` adalah SHA-256 hex dari device_code.
#[derive(Debug, Clone, db::FromRow)]
pub struct DeviceCode {
    pub id: String,
    pub user_id: Option<i64>,
    pub client_id: String,
    pub user_code: String,
    pub scopes: String,
    pub revoked: bool,
    pub user_approved_at: Option<Timestamp>,
    pub last_polled_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
}

impl DeviceCode {
    /// Scope yang diminta (array JSON).
    pub fn scopes_list(&self) -> Vec<String> {
        parse_json_array(&self.scopes)
    }

    /// Apakah user sudah menyetujui device ini.
    pub fn approved(&self) -> bool {
        self.user_approved_at.is_some()
    }
}

/// Uraikan array JSON menjadi `Vec<String>`; string yang bukan array
/// JSON dianggap satu scope (toleran terhadap data lama).
pub fn parse_json_array(json: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(json).unwrap_or_else(|_| {
        if json.trim().is_empty() {
            Vec::new()
        } else {
            vec![json.to_owned()]
        }
    })
}

/// Serialisasi daftar scope menjadi array JSON untuk disimpan.
pub fn scopes_json(scopes: &[String]) -> String {
    serde_json::to_string(scopes).unwrap_or_else(|_| "[]".to_owned())
}

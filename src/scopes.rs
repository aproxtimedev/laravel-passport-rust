use std::sync::{OnceLock, RwLock};

/// Satu scope OAuth2: id dan penjelasannya, seperti `Scope` di upstream.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Scope {
    pub id: String,
    pub description: String,
}

impl Scope {
    pub fn new(id: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            description: description.into(),
        }
    }
}

static SCOPES: OnceLock<RwLock<Vec<Scope>>> = OnceLock::new();
static INHERITED_SCOPES: OnceLock<RwLock<bool>> = OnceLock::new();

fn registry() -> &'static RwLock<Vec<Scope>> {
    SCOPES.get_or_init(|| RwLock::new(Vec::new()))
}

fn inherited_flag() -> &'static RwLock<bool> {
    INHERITED_SCOPES.get_or_init(|| RwLock::new(false))
}

/// Registry scope aplikasi, padanan `Passport` statis di upstream.
///
/// Aplikasi mendaftarkan scope-nya sekali saat startup, misalnya di
/// callback `booted`:
///
/// ```ignore
/// laravel_passport::Passport::tokens_can([
///     ("read", "Membaca data"),
///     ("write", "Mengubah data"),
/// ]);
/// ```
pub struct Passport;

impl Passport {
    /// Daftarkan scope yang boleh diminta (menggantikan daftar lama).
    pub fn tokens_can(scopes: &[(&str, &str)]) {
        let mut registry = registry().write().expect("scope registry tidak terkunci");
        *registry = scopes
            .iter()
            .map(|(id, description)| Scope::new(*id, *description))
            .collect();
    }

    /// Semua scope yang terdaftar.
    pub fn scopes() -> Vec<Scope> {
        registry()
            .read()
            .expect("scope registry tidak terkunci")
            .clone()
    }

    /// Id semua scope yang terdaftar.
    pub fn scope_ids() -> Vec<String> {
        Self::scopes().into_iter().map(|scope| scope.id).collect()
    }

    /// Apakah scope ini terdefinisi (`*` selalu dianggap terdefinisi,
    /// seperti upstream: `*` adalah scope superuser).
    pub fn has_scope(id: &str) -> bool {
        id == "*" || Self::scopes().iter().any(|scope| scope.id == id)
    }

    /// Saring daftar scope ke yang terdefinisi saja (unik, urutan tetap).
    pub fn valid_scopes(scopes: &[String]) -> Vec<String> {
        let mut valid = Vec::new();
        for scope in scopes {
            if Self::has_scope(scope) && !valid.contains(scope) {
                valid.push(scope.clone());
            }
        }
        valid
    }

    /// Aktifkan scope turunan (`Passport::$withInheritedScopes` di
    /// upstream): token berscope `user` juga boleh memakai `user:read`.
    pub fn with_inherited_scopes(enabled: bool) {
        *inherited_flag()
            .write()
            .expect("scope registry tidak terkunci") = enabled;
    }

    /// Apakah scope turunan aktif.
    pub fn inherited_scopes_enabled() -> bool {
        *inherited_flag()
            .read()
            .expect("scope registry tidak terkunci")
    }
}

/// Apakah `scope` ada di `haystack`, dengan aturan upstream:
/// scope `*` di haystack memberi semua scope, dan bila scope turunan
/// aktif, scope induk (`user`) juga memberi scope anaknya (`user:read`).
pub fn scope_exists_in(scope: &str, haystack: &[String]) -> bool {
    if haystack.iter().any(|granted| granted == "*") {
        return true;
    }

    for candidate in resolve_inherited_scopes(scope) {
        if haystack.iter().any(|granted| granted == &candidate) {
            return true;
        }
    }

    false
}

/// Uraikan scope menjadi dirinya sendiri plus semua induknya
/// (`user:read:detail` -> `user`, `user:read`, `user:read:detail`).
/// Bila scope turunan tidak aktif, hasilnya hanya scope itu sendiri.
fn resolve_inherited_scopes(scope: &str) -> Vec<String> {
    if !Passport::inherited_scopes_enabled() {
        return vec![scope.to_owned()];
    }

    let parts: Vec<&str> = scope.split(':').collect();
    (1..=parts.len())
        .map(|len| parts[..len].join(":"))
        .collect()
}

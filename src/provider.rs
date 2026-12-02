use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

/// Service provider crate ini. Aplikasi mendaftarkannya di `src/app.rs`:
///
/// ```ignore
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(laravel_passport::PassportServiceProvider);
///     })
/// ```
///
/// Provider ini mendaftarkan config (`PassportConfig`), migrasi, dan
/// console command (`passport:client`, `passport:keys`,
/// `passport:purge`). Rute didaftarkan aplikasi sendiri lewat
/// `laravel_passport::routes::oauth::<User>` karena halaman authorize
/// dan device butuh model User aplikasi (`Auth<U>`).
///
/// Provider TIDAK bisa mendaftarkan guard (`Authenticate::via`) —
/// hanya aplikasi yang bisa, lewat `with_auth`. Lihat README.
pub struct PassportServiceProvider;

impl ServiceProvider for PassportServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations()
            .add(laravel::db::migrations!("database/migrations"));
        app.discover(env!("CARGO_CRATE_NAME"));
    }
}

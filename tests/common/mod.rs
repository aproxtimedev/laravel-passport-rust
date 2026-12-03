//! Harness test bersama: aplikasi test, model User test, dan helper.
#![allow(dead_code)]

use std::sync::Arc;

use async_trait::async_trait;
use laravel::auth::Authenticate;
use laravel::auth::{Authenticatable, Authenticated};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::model::{create, model, update};
use laravel::testing::MakesHttpRequests;
use laravel::time::Timestamp;
use laravel::{Application, model as laravel_model};
use serde_json::json;

use laravel_passport::middleware::{check_token, check_token_for_any_scope};
use laravel_passport::provider::PassportServiceProvider;
use laravel_passport::routes;
use laravel_passport::user_store::{ApiTokens, PassportUser, UserLoader, UserStore};

/// Model User khusus test: bentuk minimal yang dibutuhkan Passport
/// (id, email, password opsional, provider social).
#[model]
#[derive(Authenticatable)]
pub struct TestUser {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    pub provider: Option<String>,
    pub provider_id: Option<String>,
    #[serde(skip)]
    pub remember_token: Option<laravel::auth::RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Penyimpanan user test: membaca/menulis `test_users` dan
/// mengimplementasikan kedua kontrak yang dibutuhkan crate.
pub struct TestUsers;

fn to_passport_user(user: TestUser) -> PassportUser {
    PassportUser {
        id: user.id,
        email: user.email,
        password_hash: user.password,
    }
}

#[async_trait]
impl UserStore for TestUsers {
    async fn find_by_email(&self, email: &str) -> laravel::Result<Option<PassportUser>> {
        let user: Option<TestUser> = TestUser::first_where(TestUser::email.eq(email)).await?;
        Ok(user.map(to_passport_user))
    }

    async fn find_by_id(&self, id: i64) -> laravel::Result<Option<PassportUser>> {
        let user: Option<TestUser> = TestUser::find(id).await?;
        Ok(user.map(to_passport_user))
    }

    async fn find_or_create_social(
        &self,
        provider: &str,
        provider_id: &str,
        email: Option<&str>,
        name: Option<&str>,
    ) -> laravel::Result<Option<PassportUser>> {
        // Sudah tertaut ke provider ini?
        if let Some(user) = TestUser::first_where(TestUser::provider_id.eq(provider_id)).await?
            && user.provider.as_deref() == Some(provider)
        {
            return Ok(Some(to_passport_user(user)));
        }

        // Email terverifikasi: tautkan ke akun yang sudah ada, atau buat baru.
        let Some(email) = email else {
            return Ok(None);
        };
        if let Some(mut user) = TestUser::first_where(TestUser::email.eq(email)).await? {
            update!(user {
                provider: Some(provider.to_owned()),
                provider_id: Some(provider_id.to_owned()),
            })
            .await?;
            return Ok(Some(to_passport_user(user)));
        }

        let user = create!(TestUser {
            name: name.unwrap_or(provider_id),
            email: email,
            provider: Some(provider.to_owned()),
            provider_id: Some(provider_id.to_owned()),
        })
        .await?;
        Ok(Some(to_passport_user(user)))
    }
}

#[async_trait]
impl UserLoader for TestUsers {
    type User = TestUser;

    async fn load(&self, id: i64) -> laravel::Result<Option<TestUser>> {
        TestUser::find(id).await
    }
}

/// Route `/api/me` untuk menguji guard bearer token.
async fn me(
    Authenticated(user): Authenticated<TestUser>,
) -> laravel::http::Json<serde_json::Value> {
    laravel::http::Json(json!({ "id": user.id, "email": user.email }))
}

/// Route untuk menguji middleware CheckToken (lihat
/// tests/scope_middleware.rs): mengembalikan 200 bila lolos.
async fn check_ok() -> laravel::http::Json<serde_json::Value> {
    laravel::http::Json(json!({ "ok": true }))
}

pub fn create() -> Application {
    configure().create()
}

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_ENV", "testing"),
            ("APP_DEBUG", "true"),
            ("BCRYPT_ROUNDS", "4"),
            ("CACHE_STORE", "memory"),
            ("MAIL_MAILER", "log"),
            ("QUEUE_CONNECTION", "sync"),
            ("SESSION_DRIVER", "memory"),
            ("PASSPORT_CLIENT_ID", "test-client"),
            ("PASSPORT_CLIENT_SECRET", "test-secret"),
            ("APPLE_CLIENT_ID", "com.example.web"),
            ("GOOGLE_CLIENT_ID", "google-client-id"),
        ])
        .with_providers(|providers| {
            providers.add(PassportServiceProvider);
        })
        .with_services(|services| {
            services.singleton_as(async |_| Ok(Arc::new(TestUsers) as Arc<dyn UserStore>));
            services.singleton(async |_| Ok(ApiTokens::new(Arc::new(TestUsers))));
        })
        .with_auth(|auth, _| {
            auth.session::<laravel_model::Users<TestUser>>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                routes::oauth::<TestUser>(route);
            });
            routing.api(|route| {
                route
                    .middleware(Authenticate::via::<ApiTokens<TestUsers>>())
                    .group(|route| {
                        // Group api sudah berprefix `/api`.
                        route.get("/me", me);
                        // Guard + CheckToken (padanan route `/guarded` di
                        // upstream CheckTokenTest).
                        route
                            .get("/check-token-guarded", check_ok)
                            .middleware(check_token(vec!["read".to_owned()]));
                    });
                // CheckToken tanpa guard (padanan route `/bearer` di
                // upstream CheckTokenTest): middleware membaca bearer
                // token sendiri.
                route
                    .get("/check-token", check_ok)
                    .middleware(check_token(vec!["read".to_owned(), "write".to_owned()]));
                route
                    .get("/check-any-scope", check_ok)
                    .middleware(check_token_for_any_scope(vec![
                        "read".to_owned(),
                        "write".to_owned(),
                    ]));
            });
        })
        .with_migrations(laravel::db::migrations!("tests/migrations"))
        .refresh_database()
}

/// Buat user test dengan password `secret123`.
pub async fn make_user() -> laravel::Result<TestUser> {
    create!(TestUser {
        name: "Budi",
        email: "budi@example.com",
        password: "secret123",
    })
    .await
}

/// Form token endpoint dengan client env first-party.
pub fn token_form<'a>(pairs: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut form = vec![
        ("client_id", "test-client"),
        ("client_secret", "test-secret"),
    ];
    form.extend_from_slice(pairs);
    form
}

/// Ambil access + refresh token lewat grant password.
pub async fn password_tokens(app: &Application, email: &str) -> (String, String) {
    let response = app
        .post("/oauth/token")
        .form(token_form(&[
            ("grant_type", "password"),
            ("username", email),
            ("password", "secret123"),
        ]))
        .await;
    response.assert_status(200);
    let body = response.json();
    (
        body["access_token"].as_str().unwrap().to_owned(),
        body["refresh_token"].as_str().unwrap().to_owned(),
    )
}

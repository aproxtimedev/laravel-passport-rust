use laravel::config::Section;

/// Konfigurasi Passport. Semua field opsional kecuali yang punya
/// `default`, supaya aplikasi tetap boot tanpa Passport dikonfigurasi;
/// endpoint yang butuh nilai yang belum diisi mengembalikan
/// `invalid_client`.
///
/// Nilai default mengikuti upstream: token berlaku 1 tahun, auth code
/// dan device code 10 menit, interval polling device 5 detik.
#[derive(Debug, Clone, Section)]
pub struct PassportConfig {
    /// Client first-party untuk grant `password` (dipakai juga oleh
    /// `POST /api/login` ala `LoginService` di project PHP).
    #[env("PASSPORT_CLIENT_ID")]
    pub client_id: Option<String>,
    #[env("PASSPORT_CLIENT_SECRET")]
    pub client_secret: Option<String>,

    /// Client personal access token (untuk `create_token()`), dibuat
    /// dengan `passport:client --personal`.
    #[env("PASSPORT_PERSONAL_ACCESS_CLIENT_ID")]
    pub personal_access_client_id: Option<String>,

    /// Client password grant (untuk `POST /oauth/token` grant
    /// `password` saat client disimpan di database, bukan di env).
    #[env("PASSPORT_PASSWORD_CLIENT_ID")]
    pub password_client_id: Option<String>,

    /// Masa berlaku access token, dalam detik.
    #[env("PASSPORT_TOKEN_TTL", default = 31536000)]
    pub token_ttl_seconds: i64,

    /// Masa berlaku refresh token, dalam detik.
    #[env("PASSPORT_REFRESH_TOKEN_TTL", default = 31536000)]
    pub refresh_token_ttl_seconds: i64,

    /// Masa berlaku personal access token, dalam detik.
    #[env("PASSPORT_PERSONAL_ACCESS_TOKEN_TTL", default = 31536000)]
    pub personal_access_token_ttl_seconds: i64,

    /// Masa berlaku token client credentials, dalam detik.
    #[env("PASSPORT_CLIENT_CREDENTIALS_TOKEN_TTL", default = 31536000)]
    pub client_credentials_token_ttl_seconds: i64,

    /// Masa berlaku authorization code, dalam detik.
    #[env("PASSPORT_AUTH_CODE_TTL", default = 600)]
    pub auth_code_ttl_seconds: i64,

    /// Masa berlaku device code, dalam detik.
    #[env("PASSPORT_DEVICE_CODE_TTL", default = 600)]
    pub device_code_ttl_seconds: i64,

    /// Jeda minimum antar polling device code, dalam detik.
    #[env("PASSPORT_DEVICE_CODE_INTERVAL", default = 5)]
    pub device_code_interval_seconds: i64,

    /// Route halaman login aplikasi, dipakai saat `GET /oauth/authorize`
    /// dikunjungi tamu (belum login).
    #[env("PASSPORT_LOGIN_ROUTE", default = "/login")]
    pub login_route: String,

    /// URL verifikasi device code yang ditampilkan ke user.
    #[env("PASSPORT_DEVICE_VERIFICATION_URI", default = "/oauth/device")]
    pub device_verification_uri: String,

    /// Client ID Apple untuk grant `social` (dipakai sebagai `aud`
    /// saat memverifikasi ID token Apple).
    #[env("APPLE_CLIENT_ID")]
    pub apple_client_id: Option<String>,

    /// Audience tambahan untuk grant `social` Apple (dipisah koma),
    /// mis. Services ID bila aplikasi juga login lewat web Android.
    /// `APPLE_CLIENT_ID` (bundle ID iOS) selalu diterima.
    #[env("APPLE_AUDIENCES")]
    pub apple_audiences: Option<String>,

    /// Client ID Google untuk grant `social` (dipakai sebagai `aud`
    /// saat memverifikasi ID token Google, dan saat mengecek audience
    /// access token lewat tokeninfo). Wajib bila grant `social` Google
    /// dipakai — tanpa ini tidak ada cara memastikan token diterbitkan
    /// untuk aplikasi kita (serangan token substitution).
    #[env("GOOGLE_CLIENT_ID")]
    pub google_client_id: Option<String>,

    /// Audience tambahan untuk grant `social` Google (dipisah koma),
    /// mis. client ID Android + iOS. `GOOGLE_CLIENT_ID` selalu
    /// diterima.
    #[env("GOOGLE_AUDIENCES")]
    pub google_audiences: Option<String>,
}

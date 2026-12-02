use laravel::console::{Console, command};
use laravel::prelude::*;

use crate::clients::ClientRepository;
use crate::tokens;

/// Buat client OAuth baru (padanan `passport:client` di upstream).
/// Secret aslinya hanya tampil sekali di output — simpan baik-baik.
#[command("passport:client")]
pub async fn create_client(
    /// Nama client.
    name: Option<String>,
    /// Redirect URI (bisa diulang).
    #[arg(long)]
    redirect_uri: Vec<String>,
    /// Buat personal access client.
    #[arg(long)]
    personal: bool,
    /// Buat password grant client.
    #[arg(long)]
    password: bool,
    /// Buat client credentials client.
    #[arg(long)]
    client_credentials: bool,
    /// Buat authorization code client (dengan PKCE).
    #[arg(long)]
    authorization_code: bool,
    /// Aktifkan juga device flow pada client authorization code.
    #[arg(long)]
    device: bool,
    /// Buat public client (tanpa secret, untuk PKCE / aplikasi native).
    #[arg(long)]
    public: bool,
    console: &mut Console,
) -> laravel::Result<()> {
    let name = match name {
        Some(name) if !name.trim().is_empty() => name,
        _ => console.ask("Nama client baru?").await?,
    };
    let confidential = !public;

    let (client, secret) = if personal {
        ClientRepository::create_personal_access_grant_client(&name, None).await?
    } else if password {
        ClientRepository::create_password_grant_client(&name, None, confidential).await?
    } else if client_credentials {
        ClientRepository::create_client_credentials_grant_client(&name).await?
    } else if authorization_code {
        ClientRepository::create_authorization_code_grant_client(
            &name,
            &redirect_uri,
            confidential,
            None,
            device,
        )
        .await?
    } else if device {
        ClientRepository::create_device_authorization_grant_client(&name, confidential, None)
            .await?
    } else {
        // Tanpa flag: client authorization code + refresh token.
        ClientRepository::create_authorization_code_grant_client(
            &name,
            &redirect_uri,
            confidential,
            None,
            false,
        )
        .await?
    };

    console.success(format!("Client `{}` dibuat.", client.name));
    console.line(format!("Client ID: {}", client.id));
    if let Some(secret) = secret {
        console.line(format!("Client secret: {secret}"));
        console.line("Simpan secret ini — secret aslinya tidak bisa dilihat lagi.");
    } else {
        console.line("Client public (tanpa secret).");
    }

    Ok(())
}

/// Jelaskan kenapa crate ini tidak butuh kunci enkripsi (padanan
/// `passport:keys` di upstream).
///
/// Upstream Passport memakai JWT yang ditandatangani kunci RSA, jadi
/// `passport:keys` membuat pasangan kunci. Crate ini memakai token
/// opaque acak yang disimpan sebagai SHA-256 — tidak ada yang perlu
/// ditandatangani atau diverifikasi dengan kunci, jadi command ini
/// tidak membuat apa pun.
#[command("passport:keys")]
pub async fn keys(console: &mut Console) -> laravel::Result<()> {
    console.line(
        "Crate ini tidak memakai kunci enkripsi: token adalah string acak \
         (opaque) yang disimpan sebagai SHA-256 di database, bukan JWT. \
         Tidak ada kunci yang perlu dibuat atau dirotasi.",
    );

    Ok(())
}

/// Hapus token/code yang dicabut dan/atau kedaluwarsa (padanan
/// `passport:purge` di upstream). Tanpa flag, keduanya dihapus;
/// token kedaluwarsa hanya dihapus bila sudah lebih tua dari
/// `--hours` (default 168 jam / 7 hari, seperti upstream).
#[command("passport:purge")]
pub async fn purge(
    /// Hapus token yang sudah dicabut.
    #[arg(long)]
    revoked: bool,
    /// Hapus token yang sudah kedaluwarsa.
    #[arg(long)]
    expired: bool,
    /// Umur minimal (jam) token kedaluwarsa yang dihapus.
    #[arg(long, default_value_t = 168)]
    hours: i64,
    console: &mut Console,
) -> laravel::Result<()> {
    let purge_revoked = revoked || !expired;
    let purge_expired = expired || !revoked;
    let cutoff = if purge_expired {
        Some(laravel::now().minus(hours.hours()).timestamp())
    } else {
        None
    };

    let (access, refresh, codes, device) = tokens::purge(purge_revoked, cutoff).await?;
    console.success(format!(
        "Dihapus: {access} access token, {refresh} refresh token, {codes} auth code, {device} device code."
    ));

    Ok(())
}

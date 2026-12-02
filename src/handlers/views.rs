/// Halaman HTML sederhana untuk consent authorize dan device flow.
/// Sengaja tanpa template engine supaya crate tetap ringan; semua nilai
/// yang berasal dari input di-escape.
///
/// `laravel::html::escape` tidak diekspor publik oleh framework, jadi
/// escape kecil ini ditulis sendiri (cukup untuk teks dan atribut).
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'&' => escaped.push_str("&amp;"),
            b'<' => escaped.push_str("&lt;"),
            b'>' => escaped.push_str("&gt;"),
            b'"' => escaped.push_str("&quot;"),
            b'\'' => escaped.push_str("&#039;"),
            _ => escaped.push(byte as char),
        }
    }
    escaped
}

fn layout(title: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"id\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title}</title>\
         <style>body{{font-family:system-ui,sans-serif;max-width:480px;margin:3rem auto;padding:0 1rem;color:#111}}\
         h1{{font-size:1.4rem}}button{{padding:.6rem 1.2rem;margin-right:.5rem;cursor:pointer}}\
         .primary{{background:#111;color:#fff;border:1px solid #111}}\
         .secondary{{background:#fff;color:#111;border:1px solid #999}}\
         ul{{padding-left:1.2rem}}input[type=text]{{width:100%;padding:.6rem;font-size:1.1rem;letter-spacing:.2em;text-transform:uppercase}}\
         code{{background:#eee;padding:.1rem .3rem}}</style></head>\
         <body>{body}</body></html>",
        title = escape(title),
        body = body,
    )
}

/// Halaman persetujuan authorize: nama client, scope yang diminta, dan
/// tombol Izinkan / Tolak. Form POST ke `/oauth/authorize` dengan
/// `auth_token` sekali pakai (bukan CSRF token framework, karena
/// endpoint ini tidak memakai middleware CSRF).
pub fn consent_page(
    client_name: &str,
    scopes: &[String],
    scope_descriptions: &[(String, String)],
    auth_token: &str,
) -> String {
    let mut scopes_html = String::new();
    if scopes.is_empty() {
        scopes_html.push_str("<li>Akses dasar akun Anda</li>");
    } else {
        for scope in scopes {
            let description = scope_descriptions
                .iter()
                .find(|(id, _)| id == scope)
                .map(|(_, description)| description.clone())
                .unwrap_or_else(|| scope.clone());
            scopes_html.push_str(&format!(
                "<li><code>{}</code> — {}</li>",
                escape(scope),
                escape(&description)
            ));
        }
    }

    layout(
        "Izinkan akses?",
        &format!(
            "<h1>Izinkan akses?</h1>\
             <p><strong>{}</strong> meminta akses ke akun Anda dengan izin berikut:</p>\
             <ul>{}</ul>\
             <form method=\"post\" action=\"/oauth/authorize\">\
             <input type=\"hidden\" name=\"auth_token\" value=\"{}\">\
             <button class=\"primary\" type=\"submit\" name=\"approved\" value=\"1\">Izinkan</button>\
             <button class=\"secondary\" type=\"submit\" name=\"approved\" value=\"0\">Tolak</button>\
             </form>",
            escape(client_name),
            scopes_html,
            escape(auth_token),
        ),
    )
}

/// Halaman error authorize/device: pesan singkat, tanpa detail internal.
pub fn error_page(title: &str, message: &str) -> String {
    layout(
        title,
        &format!("<h1>{}</h1><p>{}</p>", escape(title), escape(message)),
    )
}

/// Halaman aktivasi device: user memasukkan `user_code` 8 karakter.
pub fn device_page(error: Option<&str>) -> String {
    let error_html = error.map_or(String::new(), |message| {
        format!("<p><strong>{}</strong></p>", escape(message))
    });

    layout(
        "Aktivasi perangkat",
        &format!(
            "<h1>Aktivasi perangkat</h1>\
             <p>Masukkan kode yang tampil di perangkat Anda:</p>\
             {error_html}\
             <form method=\"post\" action=\"/oauth/device\">\
             <input type=\"text\" name=\"user_code\" maxlength=\"8\" autocomplete=\"off\" autofocus>\
             <p><button class=\"primary\" type=\"submit\">Aktifkan</button></p>\
             </form>"
        ),
    )
}

/// Halaman sukses setelah device di-approve.
pub fn device_approved_page() -> String {
    layout(
        "Perangkat terhubung",
        "<h1>Perangkat terhubung</h1>\
         <p>Kode diterima. Anda bisa kembali ke perangkat Anda — \
         perangkat itu akan masuk secara otomatis.</p>",
    )
}

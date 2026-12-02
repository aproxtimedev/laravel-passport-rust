use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_auth_codes", |table| {
            // SHA-256 hex dari authorization code (code asli hanya
            // terlihat sekali, di redirect ke client). Masa berlaku
            // 10 menit, sekali pakai.
            table.string("id").primary();
            table.big_integer("user_id");
            table.string("client_id");
            // Redirect URI yang diminta saat authorize; harus sama persis
            // saat code ditukar (mencegah pencurian code).
            table.string("redirect_uri");
            // PKCE: challenge + metodenya (S256 atau plain).
            table.string("code_challenge").nullable();
            table.string("code_challenge_method").nullable();
            table.text("scopes").nullable();
            table.boolean("revoked").default(false);
            table.timestamp("expires_at").nullable();
            table.timestamps();
        })
        .await
}

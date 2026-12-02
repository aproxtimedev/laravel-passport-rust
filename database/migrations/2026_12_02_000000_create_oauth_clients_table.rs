use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_clients", |table| {
            // UUID sebagai string (laravel::str::uuid), seperti upstream.
            table.string("id").primary();
            // Pemilik client (user yang mendaftarkan). Upstream memakai
            // morph owner; crate ini memakai user_id saja karena model
            // User aplikasi selalu punya id i64.
            table.big_integer("user_id").nullable();
            table.string("name");
            // SHA-256 hex dari secret (secret asli hanya terlihat sekali
            // saat client dibuat). Upstream memakai bcrypt; di sini
            // SHA-256 cukup karena secret adalah 40 karakter acak.
            table.string("secret").nullable();
            table.string("provider").nullable();
            // Array JSON: redirect URI, grant type, dan scope yang
            // diizinkan (null = semua scope yang terdaftar diizinkan).
            table.text("redirect_uris");
            table.text("grant_types");
            table.text("scopes").nullable();
            table.boolean("personal_access_client").default(false);
            table.boolean("password_client").default(false);
            table.boolean("revoked").default(false);
            table.timestamps();
        })
        .await
}

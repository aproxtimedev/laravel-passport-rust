use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_access_tokens", |table| {
            // SHA-256 hex dari token (token asli tidak pernah disimpan).
            table.string("id").primary();
            // Null untuk token client credentials (tanpa user).
            table.big_integer("user_id").nullable();
            table.string("client_id");
            // Nama personal access token, kalau ada.
            table.string("name").nullable();
            table.text("scopes").nullable();
            table.boolean("revoked").default(false);
            table.timestamps();
            table.timestamp("expires_at").nullable();
        })
        .await
}

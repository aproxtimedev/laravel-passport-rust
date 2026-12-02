use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_device_codes", |table| {
            // SHA-256 hex dari device_code.
            table.string("id").primary();
            table.big_integer("user_id").nullable();
            table.string("client_id");
            // SHA-256 hex dari user_code 8 karakter yang diketik user
            // (unik, tanpa tanda hubung).
            table.string("user_code").unique();
            table.text("scopes");
            table.boolean("revoked").default(false);
            table.timestamp("user_approved_at").nullable();
            table.timestamp("last_polled_at").nullable();
            table.timestamp("expires_at").nullable();
            table.timestamps();
        })
        .await
}

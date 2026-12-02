use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_refresh_tokens", |table| {
            // SHA-256 hex dari refresh token.
            table.string("id").primary();
            table.string("access_token_id");
            table.boolean("revoked").default(false);
            table.timestamp("expires_at").nullable();
        })
        .await
}

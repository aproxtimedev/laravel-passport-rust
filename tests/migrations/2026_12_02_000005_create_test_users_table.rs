use laravel::db::AnyTransaction;

/// Tabel user khusus test crate ini (bukan bagian dari crate yang
/// dikirim — aplikasi membawa model User-nya sendiri).
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("test_users", |table| {
            table.id();
            table.string("name");
            table.string("email").unique();
            table.string("password").nullable();
            table.string("provider").nullable();
            table.string("provider_id").nullable();
            table.remember_token();
            table.timestamps();
        })
        .await
}

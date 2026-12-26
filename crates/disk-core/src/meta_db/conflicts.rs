//! `conflicts` table CRUD.

use sqlx::Row;

use super::MetaDb;
use crate::error::MetaDbError;
use crate::types::ConflictRecord;

/// Default TTL for resolved conflicts: 30 days in seconds.
///
/// Pass to [`MetaDb::cleanup_resolved_conflicts`] from the daemon's periodic
/// maintenance loop to prune old resolved rows.
pub const DEFAULT_CONFLICT_TTL_SECS: i64 = 30 * 24 * 3600;

impl MetaDb {
    /// Insert a new conflict row; returns the freshly-assigned `id` (legacy single-tenant).
    pub async fn create_conflict(&self, c: &ConflictRecord) -> Result<i64, MetaDbError> {
        self.create_conflict_scoped(None, c).await
    }

    /// Tenant-scoped conflict insert (DISK-0017 slice 3).
    ///
    /// When `c.resolved` is `false`:
    /// - If `c.fork_path` is `None`, updates the latest open row for
    ///   `(tenant_id, vault_id, path)` in place (keeping its existing
    ///   `fork_path` intact so no saved copy name is ever overwritten).
    /// - If `c.fork_path` is `Some(fp)`, updates an open row for
    ///   `(tenant_id, vault_id, path)` in place only when that row already
    ///   names the same copy (`fork_path = fp`) or names no copy yet
    ///   (`fork_path IS NULL`).
    /// - Otherwise, when existing open rows name different saved copies,
    ///   inserts a separate open row so every distinct saved copy remains
    ///   named until the user decides about it.
    pub async fn create_conflict_scoped(
        &self,
        tenant_id: Option<&str>,
        c: &ConflictRecord,
    ) -> Result<i64, MetaDbError> {
        let mut tx = self.pool.begin().await?;

        if !c.resolved {
            let existing: Option<i64> = match c.fork_path.as_deref() {
                None => {
                    sqlx::query_scalar(
                        r#"
                        SELECT id
                          FROM conflicts
                         WHERE tenant_id IS ?1
                           AND vault_id = ?2
                           AND path = ?3
                           AND resolved = 0
                         ORDER BY id DESC
                         LIMIT 1
                        "#,
                    )
                    .bind(tenant_id)
                    .bind(&c.vault_id)
                    .bind(&c.path)
                    .fetch_optional(&mut *tx)
                    .await?
                }
                Some(fp) => {
                    sqlx::query_scalar(
                        r#"
                        SELECT id
                          FROM conflicts
                         WHERE tenant_id IS ?1
                           AND vault_id = ?2
                           AND path = ?3
                           AND resolved = 0
                           AND (fork_path = ?4 OR fork_path IS NULL)
                         ORDER BY CASE WHEN fork_path = ?4 THEN 0 ELSE 1 END ASC, id DESC
                         LIMIT 1
                        "#,
                    )
                    .bind(tenant_id)
                    .bind(&c.vault_id)
                    .bind(&c.path)
                    .bind(fp)
                    .fetch_optional(&mut *tx)
                    .await?
                }
            };

            if let Some(existing_id) = existing {
                sqlx::query(
                    r#"
                    UPDATE conflicts
                       SET conflict_type = ?1,
                           local_hash = COALESCE(?2, local_hash),
                           remote_hash = COALESCE(?3, remote_hash),
                           base_hash = COALESCE(?4, base_hash),
                           fork_path = COALESCE(?5, fork_path)
                     WHERE id = ?6
                    "#,
                )
                .bind(&c.conflict_type)
                .bind(c.local_hash.map(|h| h.to_vec()))
                .bind(c.remote_hash.map(|h| h.to_vec()))
                .bind(c.base_hash.map(|h| h.to_vec()))
                .bind(c.fork_path.clone())
                .bind(existing_id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                return Ok(existing_id);
            }
        }

        let now = unix_now();
        let row = sqlx::query(
            r#"
            INSERT INTO conflicts (
                tenant_id, vault_id, path, conflict_type, local_hash,
                remote_hash, base_hash, resolution, fork_path, resolved,
                created_at, resolved_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            RETURNING id
            "#,
        )
        .bind(tenant_id)
        .bind(&c.vault_id)
        .bind(&c.path)
        .bind(&c.conflict_type)
        .bind(c.local_hash.map(|h| h.to_vec()))
        .bind(c.remote_hash.map(|h| h.to_vec()))
        .bind(c.base_hash.map(|h| h.to_vec()))
        .bind(c.resolution.clone())
        .bind(c.fork_path.clone())
        .bind(if c.resolved { 1i32 } else { 0 })
        .bind(now)
        .bind(c.resolved_at)
        .fetch_one(&mut *tx)
        .await?;
        let id: i64 = row.try_get("id")?;
        tx.commit().await?;
        Ok(id)
    }

    /// List all unresolved conflicts (`resolved = 0`).
    pub async fn list_unresolved_conflicts(&self) -> Result<Vec<ConflictRecord>, MetaDbError> {
        let rows = sqlx::query(
            r#"
            SELECT id, vault_id, path, conflict_type, local_hash, remote_hash, base_hash,
                   resolution, fork_path, resolved, created_at, resolved_at
            FROM conflicts
            WHERE resolved = 0
            ORDER BY created_at ASC, id ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter().map(row_to_conflict).collect()
    }

    /// Mark a conflict as resolved and record the resolution string.
    ///
    /// Sets `resolved = 1`, `resolution = resolution`, and `resolved_at = now()`
    /// for the row with `id`. The row disappears from `list_unresolved_conflicts`
    /// after this call.
    pub async fn resolve_conflict(&self, id: i64, resolution: &str) -> Result<(), MetaDbError> {
        let now = unix_now();
        sqlx::query(
            r#"
            UPDATE conflicts
               SET resolved = 1,
                   resolution = ?1,
                   resolved_at = ?2
             WHERE id = ?3
            "#,
        )
        .bind(resolution)
        .bind(now)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Mark every unresolved single-tenant (`tenant_id IS NULL`) conflict row
    /// for `(vault_id, path)` as resolved.
    pub async fn resolve_conflicts_for_path(
        &self,
        vault_id: &str,
        path: &str,
        resolution: &str,
    ) -> Result<u64, MetaDbError> {
        self.resolve_conflicts_for_path_scoped(None, vault_id, path, resolution)
            .await
    }

    /// Tenant-scoped variant of [`MetaDb::resolve_conflicts_for_path`].
    ///
    /// Sets `resolved = 1`, `resolution`, and `resolved_at = now()` on all
    /// open rows matching `(tenant_id, vault_id, path)` and returns the count
    /// updated.
    pub async fn resolve_conflicts_for_path_scoped(
        &self,
        tenant_id: Option<&str>,
        vault_id: &str,
        path: &str,
        resolution: &str,
    ) -> Result<u64, MetaDbError> {
        let now = unix_now();
        let result = sqlx::query(
            r#"
            UPDATE conflicts
               SET resolved = 1,
                   resolution = ?1,
                   resolved_at = ?2
             WHERE resolved = 0
               AND tenant_id IS ?3
               AND vault_id = ?4
               AND path = ?5
            "#,
        )
        .bind(resolution)
        .bind(now)
        .bind(tenant_id)
        .bind(vault_id)
        .bind(path)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Mark unresolved single-tenant (`tenant_id IS NULL`) conflict rows for
    /// one specific saved copy `(vault_id, path, fork_path)` as resolved.
    ///
    /// Other distinct saved copies for the same `(vault_id, path)` remain open.
    pub async fn resolve_conflicts_for_copy(
        &self,
        vault_id: &str,
        path: &str,
        fork_path: Option<&str>,
        resolution: &str,
    ) -> Result<u64, MetaDbError> {
        self.resolve_conflicts_for_copy_scoped(None, vault_id, path, fork_path, resolution)
            .await
    }

    /// Tenant-scoped variant of [`MetaDb::resolve_conflicts_for_copy`].
    ///
    /// Closes every open row matching `(tenant_id, vault_id, path, fork_path)`
    /// (using SQL `IS` so `None` matches `fork_path IS NULL` and `Some(p)`
    /// matches only `fork_path = p`), leaving open rows for any other saved
    /// copy untouched.
    pub async fn resolve_conflicts_for_copy_scoped(
        &self,
        tenant_id: Option<&str>,
        vault_id: &str,
        path: &str,
        fork_path: Option<&str>,
        resolution: &str,
    ) -> Result<u64, MetaDbError> {
        let now = unix_now();
        let result = sqlx::query(
            r#"
            UPDATE conflicts
               SET resolved = 1,
                   resolution = ?1,
                   resolved_at = ?2
             WHERE resolved = 0
               AND tenant_id IS ?3
               AND vault_id = ?4
               AND path = ?5
               AND fork_path IS ?6
            "#,
        )
        .bind(resolution)
        .bind(now)
        .bind(tenant_id)
        .bind(vault_id)
        .bind(path)
        .bind(fork_path)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Delete resolved conflicts whose `resolved_at` timestamp is older than
    /// `ttl_secs` seconds ago.
    ///
    /// Returns the number of rows deleted.  Unresolved conflicts are never
    /// touched.  Pass [`DEFAULT_CONFLICT_TTL_SECS`] for the 30-day default.
    pub async fn cleanup_resolved_conflicts(&self, ttl_secs: i64) -> Result<u64, MetaDbError> {
        let cutoff = unix_now() - ttl_secs;
        let result = sqlx::query(
            r#"
            DELETE FROM conflicts
             WHERE resolved = 1
               AND resolved_at IS NOT NULL
               AND resolved_at <= ?1
            "#,
        )
        .bind(cutoff)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}

fn row_to_conflict(row: sqlx::sqlite::SqliteRow) -> Result<ConflictRecord, MetaDbError> {
    fn opt_hash(blob: Option<Vec<u8>>) -> Result<Option<[u8; 32]>, MetaDbError> {
        match blob {
            None => Ok(None),
            Some(b) if b.len() == 32 => {
                let mut out = [0u8; 32];
                out.copy_from_slice(&b);
                Ok(Some(out))
            }
            Some(b) => Err(MetaDbError::Invalid(format!(
                "hash blob length = {}, expected 32",
                b.len()
            ))),
        }
    }

    let id: Option<i64> = row.try_get("id")?;
    let local_hash: Option<Vec<u8>> = row.try_get("local_hash")?;
    let remote_hash: Option<Vec<u8>> = row.try_get("remote_hash")?;
    let base_hash: Option<Vec<u8>> = row.try_get("base_hash")?;
    let resolution: Option<String> = row.try_get("resolution")?;
    let fork_path: Option<String> = row.try_get("fork_path")?;
    let resolved_int: i64 = row.try_get("resolved")?;
    let resolved_at: Option<i64> = row.try_get("resolved_at")?;

    Ok(ConflictRecord {
        id,
        vault_id: row.try_get("vault_id")?,
        path: row.try_get("path")?,
        conflict_type: row.try_get("conflict_type")?,
        local_hash: opt_hash(local_hash)?,
        remote_hash: opt_hash(remote_hash)?,
        base_hash: opt_hash(base_hash)?,
        resolution,
        fork_path,
        resolved: resolved_int != 0,
        created_at: row.try_get("created_at")?,
        resolved_at,
    })
}

fn unix_now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ConflictRecord;

    async fn open_temp_db() -> (MetaDb, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("meta.db");
        let db = MetaDb::open(&db_path).await.unwrap();
        (db, dir)
    }

    fn sample_record(path: &str) -> ConflictRecord {
        ConflictRecord {
            id: None,
            vault_id: "default".into(),
            path: path.into(),
            conflict_type: "Concurrent".into(),
            local_hash: None,
            remote_hash: None,
            base_hash: None,
            resolution: None,
            fork_path: Some(format!("{path}.sync-conflict-abc12345-20260101-120000")),
            resolved: false,
            created_at: 0,
            resolved_at: None,
        }
    }

    /// create_conflict → list_unresolved_conflicts returns the row.
    #[tokio::test]
    async fn conflicts_lifecycle_create_and_list() {
        let (db, _dir) = open_temp_db().await;
        let rec = sample_record("notes/todo.md");
        let id = db.create_conflict(&rec).await.unwrap();
        assert!(id > 0, "id must be positive");

        let list = db.list_unresolved_conflicts().await.unwrap();
        assert_eq!(list.len(), 1, "one unresolved conflict expected");
        assert_eq!(list[0].path, "notes/todo.md");
        assert!(!list[0].resolved);
    }

    #[tokio::test]
    async fn conflicts_preserve_vault_identity_for_same_path() {
        let (db, _dir) = open_temp_db().await;
        let mut wiki = sample_record("notes/todo.md");
        wiki.vault_id = "wiki".into();
        let mut docs = sample_record("notes/todo.md");
        docs.vault_id = "docs".into();

        db.create_conflict(&wiki).await.unwrap();
        db.create_conflict(&docs).await.unwrap();

        let rows = db.list_unresolved_conflicts().await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].vault_id, "wiki");
        assert_eq!(rows[1].vault_id, "docs");
        assert_eq!(rows[0].path, rows[1].path);
    }

    /// resolve_conflict → row disappears from list_unresolved_conflicts.
    #[tokio::test]
    async fn conflicts_lifecycle_resolve_removes_from_list() {
        let (db, _dir) = open_temp_db().await;
        let rec = sample_record("docs/readme.md");
        let id = db.create_conflict(&rec).await.unwrap();

        // Before resolve: appears in list.
        let before = db.list_unresolved_conflicts().await.unwrap();
        assert_eq!(before.len(), 1);

        db.resolve_conflict(id, "keep-local").await.unwrap();

        // After resolve: gone from list.
        let after = db.list_unresolved_conflicts().await.unwrap();
        assert!(
            after.is_empty(),
            "resolved conflict must not appear in unresolved list"
        );
    }

    /// cleanup_resolved_conflicts deletes only resolved rows older than TTL.
    #[tokio::test]
    async fn conflicts_lifecycle_cleanup_ttl() {
        let (db, _dir) = open_temp_db().await;

        // Insert and immediately resolve a conflict.
        let rec = sample_record("file.txt");
        let id = db.create_conflict(&rec).await.unwrap();
        db.resolve_conflict(id, "fork-local").await.unwrap();

        // Insert an unresolved conflict — must NOT be cleaned up.
        let unrec = sample_record("other.txt");
        db.create_conflict(&unrec).await.unwrap();

        // Cleanup with TTL = 0 (everything resolved is "old enough").
        let deleted = db.cleanup_resolved_conflicts(0).await.unwrap();
        assert_eq!(deleted, 1, "exactly one resolved row should be deleted");

        // The unresolved conflict must still be there.
        let remaining = db.list_unresolved_conflicts().await.unwrap();
        assert_eq!(remaining.len(), 1, "unresolved must survive cleanup");

        // Cleanup with a large TTL (far in the future) — nothing matches.
        let deleted2 = db.cleanup_resolved_conflicts(i64::MAX).await.unwrap();
        assert_eq!(deleted2, 0, "large TTL should delete nothing");
    }

    #[tokio::test]
    async fn create_conflict_deduplicates_same_copy_and_keeps_distinct_copies() {
        let (db, _dir) = open_temp_db().await;

        let mut first = sample_record("notes/todo.md");
        first.fork_path = Some("notes/todo.fork1".into());
        let id1 = db.create_conflict(&first).await.unwrap();

        // Repeating the same copy reuses the open row.
        let id1_repeat = db.create_conflict(&first).await.unwrap();
        assert_eq!(id1, id1_repeat);

        // A second conflict naming a different copy creates a separate open row.
        let mut second = sample_record("notes/todo.md");
        second.fork_path = Some("notes/todo.fork2".into());
        let id2 = db.create_conflict(&second).await.unwrap();
        assert_ne!(id1, id2);

        let open = db.list_unresolved_conflicts().await.unwrap();
        assert_eq!(open.len(), 2);
        assert_eq!(open[0].fork_path.as_deref(), Some("notes/todo.fork1"));
        assert_eq!(open[1].fork_path.as_deref(), Some("notes/todo.fork2"));

        // Different share on the same path creates a separate open row.
        let mut other_share = sample_record("notes/todo.md");
        other_share.vault_id = "team".into();
        let id_team = db.create_conflict(&other_share).await.unwrap();
        assert_ne!(id_team, id1);
        assert_ne!(id_team, id2);
        assert_eq!(db.list_unresolved_conflicts().await.unwrap().len(), 3);

        // After resolving fork1, a subsequent conflict naming fork1 inserts a new row.
        db.resolve_conflict(id1, "keep-local").await.unwrap();
        let id3 = db.create_conflict(&first).await.unwrap();
        assert_ne!(id3, id1);
        assert_eq!(db.list_unresolved_conflicts().await.unwrap().len(), 3);

        // Tenant-scoped conflicts on the same (vault_id, path) stay isolated per tenant.
        let id_acme_1 = db
            .create_conflict_scoped(Some("acme"), &first)
            .await
            .unwrap();
        let id_beta_1 = db
            .create_conflict_scoped(Some("beta"), &first)
            .await
            .unwrap();
        assert_ne!(id_acme_1, id_beta_1);
        assert_eq!(
            db.create_conflict_scoped(Some("acme"), &first)
                .await
                .unwrap(),
            id_acme_1
        );
        let id_acme_2 = db
            .create_conflict_scoped(Some("acme"), &second)
            .await
            .unwrap();
        assert_ne!(id_acme_2, id_acme_1);
        assert_eq!(
            db.list_unresolved_conflicts_for_tenant(Some("acme"))
                .await
                .unwrap()
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn resolve_conflicts_for_copy_closes_only_matching_copy_and_isolates_tenants() {
        let (db, _dir) = open_temp_db().await;
        for (tenant, vault, fork) in [
            (None, "default", Some("notes/todo.fork1")),
            (None, "default", Some("notes/todo.fork2")),
            (None, "default", Some("notes/todo.fork2")),
            (None, "team", Some("notes/todo.fork2")),
            (Some("acme"), "default", Some("notes/todo.fork2")),
        ] {
            sqlx::query(
                r#"
                INSERT INTO conflicts (
                    tenant_id, vault_id, path, conflict_type, fork_path, resolved, created_at
                ) VALUES (?1, ?2, 'notes/todo.md', 'Concurrent', ?3, 0, 100)
                "#,
            )
            .bind(tenant)
            .bind(vault)
            .bind(fork)
            .execute(db.pool())
            .await
            .unwrap();
        }

        // Resolving fork2 in default closes both duplicate fork2 rows, leaving fork1 and team/acme open.
        let updated = db
            .resolve_conflicts_for_copy(
                "default",
                "notes/todo.md",
                Some("notes/todo.fork2"),
                "keep-local",
            )
            .await
            .unwrap();
        assert_eq!(updated, 2);

        let null_open = db.list_unresolved_conflicts_for_tenant(None).await.unwrap();
        assert_eq!(null_open.len(), 2);
        assert_eq!(null_open[0].vault_id, "default");
        assert_eq!(null_open[0].fork_path.as_deref(), Some("notes/todo.fork1"));
        assert_eq!(null_open[1].vault_id, "team");
        assert_eq!(null_open[1].fork_path.as_deref(), Some("notes/todo.fork2"));

        assert_eq!(
            db.list_unresolved_conflicts_for_tenant(Some("acme"))
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn resolve_conflicts_for_path_closes_all_open_rows_for_share_only() {
        let (db, _dir) = open_temp_db().await;
        for vault in ["default", "default", "team"] {
            sqlx::query(
                r#"
                INSERT INTO conflicts (
                    tenant_id, vault_id, path, conflict_type, fork_path, resolved, created_at
                ) VALUES (NULL, ?1, 'notes/todo.md', 'Concurrent', 'notes/todo.fork', 0, 100)
                "#,
            )
            .bind(vault)
            .execute(db.pool())
            .await
            .unwrap();
        }

        let updated = db
            .resolve_conflicts_for_path("default", "notes/todo.md", "keep-local")
            .await
            .unwrap();
        assert_eq!(updated, 2);

        let remaining = db.list_unresolved_conflicts().await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].vault_id, "team");
    }

    #[tokio::test]
    async fn resolve_conflicts_for_path_scoped_isolates_tenants() {
        let (db, _dir) = open_temp_db().await;
        for tenant in [None, None, Some("acme"), Some("acme"), Some("beta")] {
            sqlx::query(
                r#"
                INSERT INTO conflicts (
                    tenant_id, vault_id, path, conflict_type, fork_path, resolved, created_at
                ) VALUES (?1, 'default', 'notes/todo.md', 'Concurrent', 'notes/todo.fork', 0, 100)
                "#,
            )
            .bind(tenant)
            .execute(db.pool())
            .await
            .unwrap();
        }

        // Unscoped resolve closes only tenant_id IS NULL rows.
        let updated_null = db
            .resolve_conflicts_for_path("default", "notes/todo.md", "keep-local")
            .await
            .unwrap();
        assert_eq!(updated_null, 2);
        assert_eq!(
            db.list_unresolved_conflicts_for_tenant(Some("acme"))
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            db.list_unresolved_conflicts_for_tenant(Some("beta"))
                .await
                .unwrap()
                .len(),
            1
        );

        // Tenant-scoped resolve closes only that tenant's rows.
        let updated_acme = db
            .resolve_conflicts_for_path_scoped(
                Some("acme"),
                "default",
                "notes/todo.md",
                "keep-local",
            )
            .await
            .unwrap();
        assert_eq!(updated_acme, 2);
        assert!(db
            .list_unresolved_conflicts_for_tenant(Some("acme"))
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            db.list_unresolved_conflicts_for_tenant(Some("beta"))
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn two_different_saved_copies_both_stay_named_in_open_list() {
        let (db, _dir) = open_temp_db().await;

        let mut first = sample_record("notes/todo.md");
        first.fork_path = Some("notes/todo.fork1".into());
        let id1 = db.create_conflict(&first).await.unwrap();

        let mut second = sample_record("notes/todo.md");
        second.fork_path = Some("notes/todo.fork2".into());
        let id2 = db.create_conflict(&second).await.unwrap();

        assert_ne!(
            id1, id2,
            "a second conflict naming a different saved copy must keep a separate open row"
        );
        let open = db.list_unresolved_conflicts().await.unwrap();
        let forks: Vec<Option<&str>> = open.iter().map(|c| c.fork_path.as_deref()).collect();
        assert_eq!(
            forks,
            vec![Some("notes/todo.fork1"), Some("notes/todo.fork2")],
            "both saved copy names must remain in the open list"
        );
    }

    #[tokio::test]
    async fn same_copy_twice_and_unnamed_updates_deduplicate_into_one_row() {
        let (db, _dir) = open_temp_db().await;

        // Same named copy twice -> one row.
        let mut first = sample_record("notes/todo.md");
        first.fork_path = Some("notes/todo.fork1".into());
        let id1 = db.create_conflict(&first).await.unwrap();
        let id1_again = db.create_conflict(&first).await.unwrap();
        assert_eq!(id1, id1_again);

        // Follow-up with no copy name -> updates in place without losing fork1.
        let mut unnamed = sample_record("notes/todo.md");
        unnamed.fork_path = None;
        let id1_unnamed = db.create_conflict(&unnamed).await.unwrap();
        assert_eq!(id1, id1_unnamed);

        let open = db.list_unresolved_conflicts().await.unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].fork_path.as_deref(), Some("notes/todo.fork1"));

        // Unnamed first, then named copy -> upgrades the unnamed row in place.
        let mut unnamed_other = sample_record("notes/other.md");
        unnamed_other.fork_path = None;
        let id_other_1 = db.create_conflict(&unnamed_other).await.unwrap();
        let mut named_other = sample_record("notes/other.md");
        named_other.fork_path = Some("notes/other.fork1".into());
        let id_other_2 = db.create_conflict(&named_other).await.unwrap();
        assert_eq!(id_other_1, id_other_2);

        let open_other: Vec<_> = db
            .list_unresolved_conflicts()
            .await
            .unwrap()
            .into_iter()
            .filter(|c| c.path == "notes/other.md")
            .collect();
        assert_eq!(open_other.len(), 1);
        assert_eq!(
            open_other[0].fork_path.as_deref(),
            Some("notes/other.fork1")
        );
    }
}

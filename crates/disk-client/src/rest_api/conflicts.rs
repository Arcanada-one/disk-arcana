//! `GET /conflicts` and `POST /conflicts/{path}` handlers.
//!
//! These endpoints expose the conflicts table through the loopback REST
//! surface on `127.0.0.1:9444`.  Both endpoints are available only when a
//! `MetaDb` handle has been attached to `DaemonState` via `with_meta_db`.
//!
//! **`GET /conflicts`** — returns all unresolved conflict rows as JSON.
//!
//! **`POST /conflicts/{vault_id}/{path}`** — share-qualified resolve (multi-share daemons).
//! Legacy **`POST /conflicts/{path}`** remains for single-share setups; returns `409`
//! when the same path exists on multiple shares.
//!
//! ## File operations per action
//!
//! The sync-loop APPLY phase writes the remote (losing) bytes to
//! `fork_path` and leaves the local file at `path` untouched before
//! recording the conflict row.  The REST handler therefore assumes:
//!
//! - Live file at `vault_root/path` = current local version.
//! - Fork file at `vault_root/fork_path` = remote version (if present).
//!
//! | Action       | File operation                                                   |
//! |--------------|------------------------------------------------------------------|
//! | `keep-local` | No file change; just mark resolved (local already wins).        |
//! | `keep-remote`| Fork the current local bytes, then overwrite live with remote. |
//! | `fork-local` | Fork the current local bytes, then apply remote (keep-remote).  |
//! | `fork-remote`| Fork file already on disk from APPLY phase; mark resolved.      |
//! | `merge`      | Re-run `apply_conflict` on local vs. remote bytes; base=None.   |
//!
//! Network exposure: inherits the `127.0.0.1:9444` bind from the existing
//! loopback REST listener — no new ports or public sockets.

use std::path::Path;

use axum::{
    extract::{Path as AxumPath, Query, State},
    http::StatusCode,
    response::{IntoResponse, Json},
};
use serde::{Deserialize, Serialize};

use super::DaemonState;
use crate::conflict_writer::{apply_conflict, write_fork};

/// JSON representation of a single unresolved conflict.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConflictListItem {
    pub id: i64,
    pub vault_id: String,
    pub path: String,
    pub conflict_type: String,
    pub fork_path: Option<String>,
    pub created_at: i64,
}

/// Request body for `POST /conflicts/{path}` and `POST /conflicts/{vault_id}/{path}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolveRequest {
    /// Resolution action.  Accepted values: `fork-local`, `fork-remote`,
    /// `merge`, `keep-local`, `keep-remote`.
    pub action: String,
    /// Optional saved-copy path (`fork_path`) to target when multiple distinct
    /// saved copies are open for the same share and path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_path: Option<String>,
}

/// Optional query parameters for `GET /conflicts/.../diff`.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct DiffQuery {
    /// Optional saved-copy path (`fork_path`) to diff when multiple distinct
    /// saved copies are open for the same share and path.
    #[serde(default)]
    pub fork_path: Option<String>,
}

/// `GET /conflicts` — list all unresolved conflicts.
pub async fn get_conflicts(State(state): State<DaemonState>) -> impl IntoResponse {
    let db = match state.meta_db() {
        Some(db) => db.clone(),
        None => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": "meta_db not available"})),
            )
                .into_response();
        }
    };

    match db.list_unresolved_conflicts().await {
        Ok(rows) => {
            let items: Vec<ConflictListItem> = rows
                .into_iter()
                .map(|c| ConflictListItem {
                    id: c.id.unwrap_or(0),
                    vault_id: c.vault_id,
                    path: c.path,
                    conflict_type: c.conflict_type,
                    fork_path: c.fork_path,
                    created_at: c.created_at,
                })
                .collect();
            (StatusCode::OK, Json(serde_json::to_value(items).unwrap())).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("{e}")})),
        )
            .into_response(),
    }
}

/// `POST /conflicts/{path}` — resolve the conflict at `path`.
///
/// The `path` segment is percent-decoded by axum's extractor.  We then
/// validate it for path-traversal before querying the database.
pub async fn post_resolve_conflict(
    State(state): State<DaemonState>,
    AxumPath(raw_path): AxumPath<String>,
    Json(body): Json<ResolveRequest>,
) -> impl IntoResponse {
    resolve_conflict(state, None, raw_path, body).await
}

/// Share-qualified conflict resolution used by the Obsidian plugin.
pub async fn post_resolve_qualified_conflict(
    State(state): State<DaemonState>,
    AxumPath((vault_id, raw_path)): AxumPath<(String, String)>,
    Json(body): Json<ResolveRequest>,
) -> impl IntoResponse {
    resolve_conflict(state, Some(vault_id), raw_path, body).await
}

async fn resolve_conflict(
    state: DaemonState,
    vault_id: Option<String>,
    raw_path: String,
    body: ResolveRequest,
) -> axum::response::Response {
    // Security: validate the path (and optional target fork_path) before touching the database.
    if let Err(e) = validate_conflict_path(&raw_path) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response();
    }
    if let Some(ref target_fork) = body.fork_path {
        if let Err(e) = validate_conflict_path(target_fork) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("invalid fork_path: {e}")})),
            )
                .into_response();
        }
    }

    // Validate the action string.
    if !is_valid_action(&body.action) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("invalid action '{}'; accepted: fork-local, fork-remote, merge, keep-local, keep-remote", body.action)
            })),
        )
            .into_response();
    }

    let db = match state.meta_db() {
        Some(db) => db.clone(),
        None => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": "meta_db not available"})),
            )
                .into_response();
        }
    };

    // Find the conflict row by path.
    let conflicts = match db.list_unresolved_conflicts().await {
        Ok(rows) => rows,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("{e}")})),
            )
                .into_response();
        }
    };

    let matching: Vec<_> = conflicts
        .into_iter()
        .filter(|c| {
            c.path == raw_path
                && vault_id
                    .as_ref()
                    .map(|expected| &c.vault_id == expected)
                    .unwrap_or(true)
        })
        .collect();
    if vault_id.is_none() && spans_multiple_shares(&matching) {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "conflict path is ambiguous across shares; use the share-qualified route"})),
        )
            .into_response();
    }
    if body.fork_path.is_none() && writes_live_file(&body.action) {
        let open_copies = collect_distinct_fork_paths(&matching, None);
        if open_copies.len() > 1 {
            let error = format!(
                "Multiple saved copies are open for '{raw_path}'; pick a copy (fork_path): {}",
                open_copies.join(", ")
            );
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "resolved": false,
                    "error": error,
                    "copies": open_copies,
                })),
            )
                .into_response();
        }
    }
    let row = match select_conflict_row_for_copy(&matching, body.fork_path.as_deref()) {
        Some(r) => r.clone(),
        None => {
            let msg = match &body.fork_path {
                Some(fp) => {
                    format!("no unresolved conflict at path '{raw_path}' with fork_path '{fp}'")
                }
                None => format!("no unresolved conflict at path '{raw_path}'"),
            };
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": msg})),
            )
                .into_response();
        }
    };

    // Actions that mutate files require the matching share root. Database-only
    // actions preserve compatibility with CLI/test callers that attach only a
    // MetaDb handle.
    if let Some(vault_root) = state.vault_root_for(&row.vault_id) {
        match perform_file_op(
            vault_root.as_path(),
            &raw_path,
            row.fork_path.as_deref(),
            &body.action,
        ) {
            Ok(()) => {}
            Err(FileOpError::ForkArtifactMissing(reason)) => {
                return (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({
                        "resolved": false,
                        "reason": reason
                    })),
                )
                    .into_response();
            }
            Err(FileOpError::Io(e)) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": format!("file op failed: {e}")})),
                )
                    .into_response();
            }
        }
    } else if writes_live_file(&body.action) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": format!("storage root unavailable for share '{}'", row.vault_id)})),
        )
            .into_response();
    }

    if let Err(e) = db
        .resolve_conflicts_for_copy(
            &row.vault_id,
            &raw_path,
            row.fork_path.as_deref(),
            &body.action,
        )
        .await
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("{e}")})),
        )
            .into_response();
    }

    // Report every other saved copy for this (vault_id, path) that stays open
    // and untouched on disk so no copy is silently closed or forgotten.
    let remaining_rows: Vec<_> = match db.list_unresolved_conflicts().await {
        Ok(rows) => rows
            .into_iter()
            .filter(|c| c.vault_id == row.vault_id && c.path == raw_path)
            .collect(),
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("{e}")})),
            )
                .into_response();
        }
    };
    let remaining_conflicts: Vec<serde_json::Value> = remaining_rows
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id.unwrap_or(0),
                "fork_path": c.fork_path,
            })
        })
        .collect();
    let other_open_copies = collect_distinct_fork_paths(&remaining_rows, None);
    let other_copies_outcome = describe_other_copies_outcome(
        &body.action,
        row.fork_path.as_deref(),
        &other_open_copies,
        remaining_rows.len(),
    );

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "resolved": true,
            "vault_id": row.vault_id,
            "path": raw_path,
            "fork_path": row.fork_path,
            "action": body.action,
            "remaining_conflicts": remaining_conflicts,
            "other_open_copies": other_open_copies,
            "other_copies_outcome": other_copies_outcome,
        })),
    )
        .into_response()
}

/// Error returned by [`perform_file_op`].
#[derive(Debug)]
enum FileOpError {
    /// A required file (fork artifact or live file) was absent.
    /// Contains a human-readable reason for the 409 response body.
    ForkArtifactMissing(String),
    /// An I/O error while performing the file operation.
    Io(std::io::Error),
}

impl From<std::io::Error> for FileOpError {
    fn from(e: std::io::Error) -> Self {
        FileOpError::Io(e)
    }
}

impl From<crate::conflict_writer::ForkWriteError> for FileOpError {
    fn from(e: crate::conflict_writer::ForkWriteError) -> Self {
        // ForkWriteError wraps io::Error or PersistError — surface as Io.
        FileOpError::Io(std::io::Error::other(e.to_string()))
    }
}

/// Execute the filesystem side of a conflict resolution action.
///
/// `live_rel`  — vault-relative path of the conflicting file.
/// `fork_rel`  — optional vault-relative path of the fork (remote version).
/// `action`    — one of `keep-local`, `keep-remote`, `fork-local`,
///               `fork-remote`, `merge`.
///
/// # Zero-data-loss guarantee
/// Every path that writes to the live file first reads and forks (or re-uses
/// the existing fork of) the losing version.  `keep-local` performs no writes.
///
/// # Honest failure
/// When a required file (fork artifact, live file) is absent the function
/// returns [`FileOpError::ForkArtifactMissing`] instead of silently
/// succeeding.  The caller maps this to a `409 Conflict` response with
/// `{"resolved":false,"reason":"…"}` so the operator knows the action
/// could not be performed.
fn perform_file_op(
    vault_root: &std::path::Path,
    live_rel: &str,
    fork_rel: Option<&str>,
    action: &str,
) -> Result<(), FileOpError> {
    let live_path = vault_root.join(live_rel);

    match action {
        "keep-local" => {
            // Local already wins — no file change required.
        }

        "keep-remote" => {
            // Read the remote bytes from the fork file, then atomically
            // replace the live path.  The fork file is left in place so
            // the operator can inspect it.
            let fork = fork_rel.ok_or_else(|| {
                FileOpError::ForkArtifactMissing(
                    "keep-remote requires a fork artifact but fork_path is not recorded".into(),
                )
            })?;
            let fork_abs = vault_root.join(fork);
            if !fork_abs.exists() {
                return Err(FileOpError::ForkArtifactMissing(format!(
                    "keep-remote: fork artifact '{}' is missing from the vault; \
                     it may have been moved or deleted",
                    fork_abs.display()
                )));
            }
            let remote_bytes = std::fs::read(&fork_abs)?;
            // Save this computer's version before it is replaced. If it cannot
            // be read or saved, stop here and leave the live file as it is.
            match std::fs::read(&live_path) {
                Ok(local_bytes) => {
                    write_fork(vault_root, Path::new(live_rel), &local_bytes, "local-fork")?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            atomic_write(&live_path, &remote_bytes)?;
        }

        "fork-local" => {
            // Fork the current local bytes first (zero-data-loss), then apply
            // the remote version (equivalent to keep-remote after forking local).
            if !live_path.exists() {
                return Err(FileOpError::ForkArtifactMissing(format!(
                    "fork-local: live file '{}' is missing; nothing to fork",
                    live_path.display()
                )));
            }
            // Check the other side's copy first: without it "keep both" cannot
            // be done, and reporting success would be false.
            let fork_abs = fork_rel
                .map(|fork| vault_root.join(fork))
                .filter(|fork_abs| fork_abs.exists())
                .ok_or_else(|| {
                    FileOpError::ForkArtifactMissing(
                        "fork-local: the other side's copy is missing; nothing was changed".into(),
                    )
                })?;
            let remote_bytes = std::fs::read(&fork_abs)?;
            let local_bytes = std::fs::read(&live_path)?;
            // node_id is embedded in the fork name; use a placeholder that
            // is recognisable as "operator-initiated" when no node_id is
            // available from the REST context.
            write_fork(vault_root, Path::new(live_rel), &local_bytes, "local-fork")?;
            atomic_write(&live_path, &remote_bytes)?;
        }

        "fork-remote" => {
            // The fork file was already written by the sync-loop APPLY phase.
            // Verify it is present; if absent, report honestly.
            let fork = fork_rel.ok_or_else(|| {
                FileOpError::ForkArtifactMissing(
                    "fork-remote: no fork_path recorded for this conflict; \
                     the sync-loop APPLY phase may not have run yet"
                        .into(),
                )
            })?;
            let fork_abs = vault_root.join(fork);
            if !fork_abs.exists() {
                return Err(FileOpError::ForkArtifactMissing(format!(
                    "fork-remote: fork artifact '{}' is missing; \
                     it may have already been moved or deleted",
                    fork_abs.display()
                )));
            }
            // Fork file already exists from the APPLY phase — nothing more to do.
        }

        "merge" => {
            // Attempt a 3-way merge using local vs remote (fork) bytes.
            // `base` is not threaded through the REST surface yet (the blob
            // cache lives in the sync-loop task, not in DaemonState).  When
            // no base is available, forking is the safe fallback — but we
            // report that honestly instead of silently forking-as-merge.
            let fork = fork_rel.ok_or_else(|| {
                FileOpError::ForkArtifactMissing(
                    "merge: no fork artifact recorded; cannot determine remote bytes. \
                     Use fork-local or fork-remote to accept one side"
                        .into(),
                )
            })?;
            let fork_abs = vault_root.join(fork);
            if !live_path.exists() || !fork_abs.exists() {
                return Err(FileOpError::ForkArtifactMissing(format!(
                    "merge: live file or fork artifact is missing (live={}, fork={}); \
                     use fork-local/fork-remote to accept one side",
                    live_path.display(),
                    fork_abs.display()
                )));
            }
            let local_bytes = std::fs::read(&live_path)?;
            let remote_bytes = std::fs::read(&fork_abs)?;
            // Pass base=None: the blob cache is not accessible from the REST
            // handler.  `apply_conflict` with no base will fork when the merge
            // is not clean rather than silently overwriting.
            //
            // Operator guidance: if a 3-way merge is desired, ensure the sync
            // daemon has run at least one successful sync cycle (which populates
            // the blob cache) and then retry.  The blob-cache-aware merge path
            // runs automatically in the sync-loop APPLY phase.
            apply_conflict(
                vault_root,
                Path::new(live_rel),
                None,
                &local_bytes,
                &remote_bytes,
                "merge-op",
            )?;
        }

        _ => {
            // Validated earlier — unreachable.
        }
    }

    Ok(())
}

/// Atomically write `contents` to `path` via a temp file in the same directory.
fn atomic_write(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(contents)?;
    tmp.flush()?;
    tmp.persist(path)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(())
}

/// Check that a conflict path does not contain traversal components.
///
/// Rejects: `..` components, absolute paths, NUL bytes.
fn validate_conflict_path(path: &str) -> Result<(), &'static str> {
    if path.contains('\0') {
        return Err("path contains NUL byte");
    }
    if path.starts_with('/') {
        return Err("path must not be absolute");
    }
    // Check for '..' components.
    for seg in path.split('/') {
        if seg == ".." {
            return Err("path contains '..' component");
        }
    }
    Ok(())
}

/// `GET /conflicts/{path}/diff` — return local and fork file contents for
/// side-by-side rendering in the CLI.
pub async fn get_conflict_diff(
    State(state): State<DaemonState>,
    AxumPath(raw_path): AxumPath<String>,
    Query(query): Query<DiffQuery>,
) -> impl IntoResponse {
    conflict_diff(state, None, raw_path, query.fork_path).await
}

/// Share-qualified diff used by the Obsidian plugin.
pub async fn get_qualified_conflict_diff(
    State(state): State<DaemonState>,
    AxumPath((vault_id, raw_path)): AxumPath<(String, String)>,
    Query(query): Query<DiffQuery>,
) -> impl IntoResponse {
    conflict_diff(state, Some(vault_id), raw_path, query.fork_path).await
}

async fn conflict_diff(
    state: DaemonState,
    vault_id: Option<String>,
    raw_path: String,
    target_fork_path: Option<String>,
) -> axum::response::Response {
    if let Err(e) = validate_conflict_path(&raw_path) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e})),
        )
            .into_response();
    }
    if let Some(ref target_fork) = target_fork_path {
        if let Err(e) = validate_conflict_path(target_fork) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("invalid fork_path: {e}")})),
            )
                .into_response();
        }
    }

    let db = match state.meta_db() {
        Some(db) => db.clone(),
        None => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": "meta_db not available"})),
            )
                .into_response();
        }
    };

    let conflicts = match db.list_unresolved_conflicts().await {
        Ok(rows) => rows,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": format!("{e}")})),
            )
                .into_response();
        }
    };

    let matching: Vec<_> = conflicts
        .into_iter()
        .filter(|c| {
            c.path == raw_path
                && vault_id
                    .as_ref()
                    .map(|expected| &c.vault_id == expected)
                    .unwrap_or(true)
        })
        .collect();
    if vault_id.is_none() && spans_multiple_shares(&matching) {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "conflict path is ambiguous across shares; use the share-qualified route"})),
        )
            .into_response();
    }
    let row = match select_conflict_row_for_copy(&matching, target_fork_path.as_deref()) {
        Some(r) => r,
        None => {
            let msg = match &target_fork_path {
                Some(fp) => format!("no unresolved conflict at '{raw_path}' with fork_path '{fp}'"),
                None => format!("no unresolved conflict at '{raw_path}'"),
            };
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": msg})),
            )
                .into_response();
        }
    };
    let other_open_copies = collect_distinct_fork_paths(&matching, row.fork_path.as_deref());

    let (local_content, fork_content) = if let Some(root) = state.vault_root_for(&row.vault_id) {
        let live_path = root.join(&raw_path);
        let local = std::fs::read_to_string(&live_path)
            .map_err(|e| format!("cannot read local file '{}': {}", live_path.display(), e));
        let fork = match &row.fork_path {
            Some(fp) => {
                let fork_abs = root.join(fp);
                std::fs::read_to_string(&fork_abs)
                    .map_err(|e| format!("cannot read fork '{}': {}", fork_abs.display(), e))
            }
            None => Err("no fork artifact recorded for this conflict".into()),
        };
        (local, fork)
    } else {
        (
            Err("vault_root not configured on this daemon".into()),
            Err("vault_root not configured on this daemon".into()),
        )
    };

    let json = serde_json::json!({
        "vault_id": row.vault_id,
        "path": raw_path,
        "fork_path": row.fork_path,
        "other_open_copies": other_open_copies,
        "local_content": local_content.as_deref().unwrap_or(""),
        "local_error": local_content.as_ref().err(),
        "fork_content": fork_content.as_deref().unwrap_or(""),
        "fork_error": fork_content.as_ref().err(),
    });

    (StatusCode::OK, Json(json)).into_response()
}

/// Returns `true` when `rows` contains open conflicts from more than one share.
fn spans_multiple_shares(rows: &[disk_core::types::ConflictRecord]) -> bool {
    let Some(first) = rows.first() else {
        return false;
    };
    rows.iter().any(|c| c.vault_id != first.vault_id)
}

/// Select the representative open conflict row for a single share and path.
///
/// Prefers rows carrying a recorded `fork_path`, breaking ties deterministically
/// by newest `created_at` and then highest `id`.
fn select_conflict_row(
    rows: &[disk_core::types::ConflictRecord],
) -> Option<&disk_core::types::ConflictRecord> {
    rows.iter()
        .max_by_key(|c| (c.fork_path.is_some(), c.created_at, c.id.unwrap_or(0)))
}

/// Select either the open row matching `target_fork_path` or the default
/// representative row when `target_fork_path` is `None`.
fn select_conflict_row_for_copy<'a>(
    rows: &'a [disk_core::types::ConflictRecord],
    target_fork_path: Option<&str>,
) -> Option<&'a disk_core::types::ConflictRecord> {
    match target_fork_path {
        Some(target) => rows
            .iter()
            .filter(|c| c.fork_path.as_deref() == Some(target))
            .max_by_key(|c| (c.created_at, c.id.unwrap_or(0))),
        None => select_conflict_row(rows),
    }
}

/// Collect distinct non-empty `fork_path` names from `rows`, preserving order
/// and optionally excluding `exclude`.
fn collect_distinct_fork_paths(
    rows: &[disk_core::types::ConflictRecord],
    exclude: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();
    for c in rows {
        if let Some(fp) = c.fork_path.as_deref() {
            if exclude == Some(fp) {
                continue;
            }
            if !out.iter().any(|existing: &String| existing == fp) {
                out.push(fp.to_string());
            }
        }
    }
    out
}

/// Describe what happened to other open saved copies for this path after
/// applying `action` to `acted_fork`.
fn describe_other_copies_outcome(
    action: &str,
    acted_fork: Option<&str>,
    other_open_copies: &[String],
    remaining_row_count: usize,
) -> Option<String> {
    if remaining_row_count == 0 {
        return None;
    }
    let others_desc = if other_open_copies.is_empty() {
        format!("{remaining_row_count} other unnamed conflict row(s) remain open")
    } else {
        format!(
            "other saved copies were not deleted and remain open: {}",
            other_open_copies.join(", ")
        )
    };
    let prefix = match action {
        "keep-remote" | "fork-local" => match acted_fork {
            Some(fp) => format!("local file was saved as a separate copy and replaced from {fp}; "),
            None => "local file was saved as a separate copy; ".to_string(),
        },
        _ => String::new(),
    };
    Some(format!("{prefix}{others_desc}"))
}

/// Accepted resolution actions.
fn is_valid_action(action: &str) -> bool {
    matches!(
        action,
        "fork-local" | "fork-remote" | "merge" | "keep-local" | "keep-remote"
    )
}

/// Resolution actions that write or replace the live file on disk.
fn writes_live_file(action: &str) -> bool {
    matches!(action, "keep-remote" | "fork-local" | "merge")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use disk_core::types::ConflictRecord;
    use disk_core::MetaDb;
    use tower::util::ServiceExt;

    async fn test_state_with_db() -> (DaemonState, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = MetaDb::open(&dir.path().join("meta.db")).await.unwrap();
        let (state, _, _) = DaemonState::new("test-node", "v0");
        let state = state
            .with_meta_db(db)
            .with_vault_root(dir.path().to_path_buf());
        (state, dir)
    }

    fn sample_conflict_record(path: &str) -> ConflictRecord {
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

    /// GET /conflicts with no conflicts → empty JSON array.
    #[tokio::test]
    async fn conflict_transport_get_empty() {
        let (state, _dir) = test_state_with_db().await;
        let app = super::super::router(state);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/conflicts")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json, serde_json::json!([]));
    }

    /// Full round-trip: seed conflict → GET /conflicts returns it → POST resolves → GET returns empty.
    #[tokio::test]
    async fn conflict_transport_resolve_roundtrip() {
        let (state, _dir) = test_state_with_db().await;
        let db = state.meta_db().unwrap().clone();

        // Seed a conflict row.
        let rec = sample_conflict_record("notes/todo.md");
        db.create_conflict(&rec).await.unwrap();

        let app = super::super::router(state);

        // GET /conflicts → one item.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/conflicts")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let items: Vec<ConflictListItem> = serde_json::from_slice(&body).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].path, "notes/todo.md");

        // POST /conflicts/notes%2Ftodo.md  { "action": "keep-local" }
        let body_str = r#"{"action":"keep-local"}"#;
        let req = Request::builder()
            .method(Method::POST)
            .uri("/conflicts/notes%2Ftodo.md")
            .header("content-type", "application/json")
            .body(Body::from(body_str))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // GET /conflicts → now empty.
        let req = Request::builder()
            .method(Method::GET)
            .uri("/conflicts")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let items: Vec<ConflictListItem> = serde_json::from_slice(&body).unwrap();
        assert!(items.is_empty(), "conflict must be gone after resolve");
    }

    #[tokio::test]
    async fn unqualified_resolve_returns_409_when_path_ambiguous() {
        let db_dir = tempfile::tempdir().unwrap();
        let wiki = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        let db = MetaDb::open(&db_dir.path().join("meta.db")).await.unwrap();
        let (state, _, _) = DaemonState::new("test-node", "v0");
        let roots = std::collections::HashMap::from([
            ("wiki".to_string(), wiki.path().to_path_buf()),
            ("docs".to_string(), docs.path().to_path_buf()),
        ]);
        let state = state.with_meta_db(db).with_vault_roots(roots);

        for (vault, root) in [("wiki", wiki.path()), ("docs", docs.path())] {
            let mut rec = sample_conflict_record("notes/todo.md");
            rec.vault_id = vault.into();
            state
                .meta_db()
                .unwrap()
                .create_conflict(&rec)
                .await
                .unwrap();
            std::fs::create_dir_all(root.join("notes")).unwrap();
            std::fs::write(root.join("notes/todo.md"), b"local").unwrap();
        }

        let app = super::super::router(state);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/conflicts/notes%2Ftodo.md")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"action":"keep-local"}"#))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn qualified_resolution_uses_matching_share_root() {
        let db_dir = tempfile::tempdir().unwrap();
        let wiki = tempfile::tempdir().unwrap();
        let docs = tempfile::tempdir().unwrap();
        let db = MetaDb::open(&db_dir.path().join("meta.db")).await.unwrap();
        let (state, _, _) = DaemonState::new("test-node", "v0");
        let roots = std::collections::HashMap::from([
            ("wiki".to_string(), wiki.path().to_path_buf()),
            ("docs".to_string(), docs.path().to_path_buf()),
        ]);
        let state = state.with_meta_db(db).with_vault_roots(roots);

        for root in [wiki.path(), docs.path()] {
            std::fs::create_dir_all(root.join("notes")).unwrap();
            std::fs::write(root.join("notes/todo.md"), b"local").unwrap();
            std::fs::write(root.join("notes/todo.remote.md"), b"remote").unwrap();
        }

        let mut rec = sample_conflict_record("notes/todo.md");
        rec.vault_id = "docs".into();
        rec.fork_path = Some("notes/todo.remote.md".into());
        state
            .meta_db()
            .unwrap()
            .create_conflict(&rec)
            .await
            .unwrap();

        let app = super::super::router(state);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/conflicts/docs/notes%2Ftodo.md")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"action":"keep-remote"}"#))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            std::fs::read(docs.path().join("notes/todo.md")).unwrap(),
            b"remote"
        );
        assert_eq!(
            std::fs::read(wiki.path().join("notes/todo.md")).unwrap(),
            b"local"
        );
    }

    /// `POST /conflicts/{path}` returns 409 + `{"resolved":false,...}`
    /// when the fork artifact file is absent on disk.
    ///
    /// Before the fix the handler returned 200 `{"resolved":true}` even when the
    /// fork file was missing — a silent no-op.  The fix: `perform_file_op` now
    /// returns `FileOpError::ForkArtifactMissing` when the required file is not
    /// found, and the handler maps that to 409.
    ///
    /// This test does NOT hand-seed the vault_root; instead it attaches a real
    /// vault_root and a conflict row whose `fork_path` points to a file that
    /// does NOT exist — simulating the production scenario where the fork artifact
    /// was moved or deleted before the operator called `POST /conflicts/{path}`.
    #[tokio::test]
    async fn post_resolve_returns_409_when_fork_file_absent() {
        // Set up a real vault directory and MetaDb — no hand-seeding of the fork file.
        let vault_dir = tempfile::tempdir().unwrap();
        let db_dir = tempfile::tempdir().unwrap();
        let db = MetaDb::open(&db_dir.path().join("meta.db")).await.unwrap();
        let (state, _, _) = DaemonState::new("test-node", "v0");
        let state = state
            .with_meta_db(db)
            .with_vault_root(vault_dir.path().to_path_buf());

        // Create the live file at the conflict path.
        let conflict_path = "docs/notes.md";
        let docs_dir = vault_dir.path().join("docs");
        std::fs::create_dir_all(&docs_dir).unwrap();
        std::fs::write(vault_dir.path().join(conflict_path), b"local content").unwrap();

        // Insert a conflict row whose fork_path does NOT exist on disk.
        // This simulates the case where the fork artifact was moved or deleted.
        let missing_fork = "docs/notes.md.sync-conflict-MISSING";
        let db = state.meta_db().unwrap().clone();
        let rec = disk_core::types::ConflictRecord {
            id: None,
            vault_id: "default".into(),
            path: conflict_path.into(),
            conflict_type: "Concurrent".into(),
            local_hash: None,
            remote_hash: None,
            base_hash: None,
            resolution: None,
            fork_path: Some(missing_fork.into()),
            resolved: false,
            created_at: 0,
            resolved_at: None,
        };
        db.create_conflict(&rec).await.unwrap();

        let app = super::super::router(state);

        // POST /conflicts/docs%2Fnotes.md { "action": "keep-remote" }
        // "keep-remote" reads the fork file — which does NOT exist.
        let body_str = r#"{"action":"keep-remote"}"#;
        let req = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri("/conflicts/docs%2Fnotes.md")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body_str))
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::CONFLICT,
            "POST /conflicts when fork artifact is absent must return 409 CONFLICT; \
             returning 200 would be a silent no-op"
        );

        let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["resolved"],
            serde_json::json!(false),
            "409 response body must carry 'resolved': false"
        );
        assert!(
            json["reason"].is_string(),
            "409 response body must carry a 'reason' string; got {json}"
        );
    }

    #[test]
    fn validate_path_rejects_traversal() {
        assert!(validate_conflict_path("../etc/passwd").is_err());
        assert!(validate_conflict_path("a/../../b").is_err());
        assert!(validate_conflict_path("/absolute").is_err());
    }

    #[test]
    fn validate_path_accepts_valid() {
        assert!(validate_conflict_path("notes/todo.md").is_ok());
        assert!(validate_conflict_path("file.txt").is_ok());
    }

    /// One vault with a recorded conflict: `local` is the live file (absent when
    /// `None`), `remote` is the copy written by the sync loop.
    async fn resolve_fixture(
        live: &str,
        local: Option<&[u8]>,
        remote: &[u8],
    ) -> (DaemonState, tempfile::TempDir, tempfile::TempDir) {
        let vault = tempfile::tempdir().unwrap();
        let db_dir = tempfile::tempdir().unwrap();
        let db = MetaDb::open(&db_dir.path().join("meta.db")).await.unwrap();
        let mut rec = sample_conflict_record(live);
        rec.fork_path = Some("remote-copy".into());
        db.create_conflict(&rec).await.unwrap();
        if let Some(bytes) = local {
            std::fs::write(vault.path().join(live), bytes).unwrap();
        }
        std::fs::write(vault.path().join("remote-copy"), remote).unwrap();
        let (state, _, _) = DaemonState::new("test-node", "v0");
        let state = state
            .with_meta_db(db)
            .with_vault_root(vault.path().to_path_buf());
        (state, vault, db_dir)
    }

    async fn post_action(state: &DaemonState, live: &str, action: &str) -> StatusCode {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("/conflicts/{live}"))
            .header("content-type", "application/json")
            .body(Body::from(format!(r#"{{"action":"{action}"}}"#)))
            .unwrap();
        super::super::router(state.clone())
            .oneshot(req)
            .await
            .unwrap()
            .status()
    }

    async fn unresolved(state: &DaemonState) -> usize {
        let db = state.meta_db().unwrap();
        db.list_unresolved_conflicts().await.unwrap().len()
    }

    /// Contents of the copies made of `stem`, sorted.
    fn copies_of(vault: &Path, stem: &str) -> Vec<Vec<u8>> {
        let prefix = format!("{stem}.sync-conflict-");
        let mut found: Vec<Vec<u8>> = std::fs::read_dir(vault)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
            .map(|entry| std::fs::read(entry.path()).unwrap())
            .collect();
        found.sort();
        found
    }

    #[tokio::test]
    async fn keep_remote_keeps_a_copy_of_the_local_bytes() {
        // Binary on purpose: NUL and invalid UTF-8.
        let local: &[u8] = b"local\0\xff\xfe";
        let (state, vault, _db) = resolve_fixture("todo.bin", Some(local), b"remote").await;

        assert_eq!(
            post_action(&state, "todo.bin", "keep-remote").await,
            StatusCode::OK
        );

        let read = |name: &str| std::fs::read(vault.path().join(name)).unwrap();
        assert_eq!(read("todo.bin"), b"remote");
        assert_eq!(read("remote-copy"), b"remote");
        assert_eq!(copies_of(vault.path(), "todo"), vec![local.to_vec()]);
        assert_eq!(unresolved(&state).await, 0);
    }

    #[tokio::test]
    async fn keep_remote_keeps_a_copy_of_an_empty_local_file() {
        let (state, vault, _db) = resolve_fixture("todo.md", Some(b""), b"remote").await;

        assert_eq!(
            post_action(&state, "todo.md", "keep-remote").await,
            StatusCode::OK
        );

        assert_eq!(copies_of(vault.path(), "todo"), vec![Vec::<u8>::new()]);
    }

    #[tokio::test]
    async fn keep_remote_twice_does_not_overwrite_the_first_copy() {
        let (state, vault, _db) = resolve_fixture("todo.md", Some(b"local"), b"remote").await;
        assert_eq!(
            post_action(&state, "default/todo.md", "keep-remote").await,
            StatusCode::OK
        );

        let db = state.meta_db().unwrap();
        let mut second = sample_conflict_record("todo.md");
        second.fork_path = Some("remote-copy".into());
        db.create_conflict(&second).await.unwrap();

        assert_eq!(
            post_action(&state, "default/todo.md", "keep-remote").await,
            StatusCode::OK
        );

        assert_eq!(
            copies_of(vault.path(), "todo"),
            vec![b"local".to_vec(), b"remote".to_vec()]
        );
    }

    #[tokio::test]
    async fn keep_remote_restores_a_missing_local_file() {
        let (state, vault, _db) = resolve_fixture("todo.md", None, b"remote").await;

        assert_eq!(
            post_action(&state, "todo.md", "keep-remote").await,
            StatusCode::OK
        );

        assert_eq!(
            std::fs::read(vault.path().join("todo.md")).unwrap(),
            b"remote"
        );
        assert!(copies_of(vault.path(), "todo").is_empty());
    }

    /// The live name fits the 255-byte limit, the longer name of its copy does
    /// not, so only the copy fails to be written.
    #[cfg(unix)]
    #[tokio::test]
    async fn keep_remote_leaves_the_local_file_when_the_copy_cannot_be_written() {
        let live = "a".repeat(230);
        let (state, vault, _db) = resolve_fixture(&live, Some(b"local"), b"remote").await;

        let status = post_action(&state, &live, "keep-remote").await;

        assert_eq!(std::fs::read(vault.path().join(&live)).unwrap(), b"local");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(unresolved(&state).await, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn keep_remote_leaves_a_local_file_it_cannot_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let (state, vault, _db) = resolve_fixture("todo.md", Some(b"local"), b"remote").await;
        let live = vault.path().join("todo.md");
        let mode = |bits| std::fs::Permissions::from_mode(bits);
        std::fs::set_permissions(&live, mode(0o000)).unwrap();
        // A privileged user reads it anyway; nothing to test then.
        if std::fs::read(&live).is_ok() {
            return;
        }

        let status = post_action(&state, "todo.md", "keep-remote").await;

        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        std::fs::set_permissions(&live, mode(0o600)).unwrap();
        assert_eq!(std::fs::read(&live).unwrap(), b"local");
        assert_eq!(unresolved(&state).await, 1);
    }

    #[tokio::test]
    async fn fork_local_refuses_when_the_remote_copy_is_missing() {
        let (state, vault, _db) = resolve_fixture("todo.md", Some(b"local"), b"remote").await;
        std::fs::remove_file(vault.path().join("remote-copy")).unwrap();

        let status = post_action(&state, "todo.md", "fork-local").await;

        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            std::fs::read(vault.path().join("todo.md")).unwrap(),
            b"local"
        );
        assert!(copies_of(vault.path(), "todo").is_empty());
        assert_eq!(unresolved(&state).await, 1);
    }

    async fn insert_raw_open_conflict(
        db: &MetaDb,
        vault_id: &str,
        path: &str,
        fork_path: Option<&str>,
    ) {
        sqlx::query(
            r#"
            INSERT INTO conflicts (
                tenant_id, vault_id, path, conflict_type, fork_path, resolved, created_at
            ) VALUES (NULL, ?1, ?2, 'Concurrent', ?3, 0, 100)
            "#,
        )
        .bind(vault_id)
        .bind(path)
        .bind(fork_path)
        .execute(db.pool())
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn unqualified_resolve_succeeds_for_duplicate_open_rows_in_same_share() {
        let (state, _dir) = test_state_with_db().await;
        let db = state.meta_db().unwrap();
        // Two raw duplicate rows naming the SAME saved copy in one share.
        insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork1")).await;
        insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork1")).await;
        assert_eq!(unresolved(&state).await, 2);

        let status = post_action(&state, "notes%2Ftodo.md", "keep-local").await;
        assert_eq!(
            status,
            StatusCode::OK,
            "duplicate open rows for the same copy in one share must resolve without 409"
        );
        assert_eq!(
            unresolved(&state).await,
            0,
            "resolving one copy must close duplicate open rows for that same copy"
        );
    }

    #[tokio::test]
    async fn unqualified_diff_succeeds_for_duplicate_open_rows_in_same_share() {
        let (state, dir) = test_state_with_db().await;
        let db = state.meta_db().unwrap();
        std::fs::create_dir_all(dir.path().join("notes")).unwrap();
        std::fs::write(dir.path().join("notes/todo.md"), b"local text").unwrap();
        std::fs::write(dir.path().join("notes/todo.fork1"), b"remote 1").unwrap();
        std::fs::write(dir.path().join("notes/todo.fork2"), b"remote 2").unwrap();
        insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork1")).await;
        insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork2")).await;

        let req = Request::builder()
            .method(Method::GET)
            .uri("/conflicts/notes%2Ftodo.md/diff")
            .body(Body::empty())
            .unwrap();
        let resp = super::super::router(state.clone())
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "diff for multiple open rows in one share must return 200, not 409"
        );
        let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["vault_id"], "default");
        assert_eq!(json["local_content"], "local text");
        assert_eq!(json["fork_path"], "notes/todo.fork2");
        assert_eq!(json["fork_content"], "remote 2");
        assert_eq!(
            json["other_open_copies"],
            serde_json::json!(["notes/todo.fork1"])
        );

        // Targeting the earlier saved copy explicitly via ?fork_path=...
        let req2 = Request::builder()
            .method(Method::GET)
            .uri("/conflicts/notes%2Ftodo.md/diff?fork_path=notes%2Ftodo.fork1")
            .body(Body::empty())
            .unwrap();
        let resp2 = super::super::router(state).oneshot(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let body2 = axum::body::to_bytes(resp2.into_body(), 65536)
            .await
            .unwrap();
        let json2: serde_json::Value = serde_json::from_slice(&body2).unwrap();
        assert_eq!(json2["fork_path"], "notes/todo.fork1");
        assert_eq!(json2["fork_content"], "remote 1");
        assert_eq!(
            json2["other_open_copies"],
            serde_json::json!(["notes/todo.fork2"])
        );
    }

    #[tokio::test]
    async fn qualified_resolve_closes_only_acted_copy_without_touching_other_copies_or_shares() {
        let db_dir = tempfile::tempdir().unwrap();
        let default_root = tempfile::tempdir().unwrap();
        let team_root = tempfile::tempdir().unwrap();
        let db = MetaDb::open(&db_dir.path().join("meta.db")).await.unwrap();
        let (state, _, _) = DaemonState::new("test-node", "v0");
        let roots = std::collections::HashMap::from([
            ("default".to_string(), default_root.path().to_path_buf()),
            ("team".to_string(), team_root.path().to_path_buf()),
        ]);
        let state = state.with_meta_db(db).with_vault_roots(roots);
        let db = state.meta_db().unwrap();

        insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork1")).await;
        insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork2")).await;
        insert_raw_open_conflict(db, "team", "notes/todo.md", Some("notes/todo.team")).await;

        // Target fork1 explicitly on share 'default'.
        let req = Request::builder()
            .method(Method::POST)
            .uri("/conflicts/default/notes%2Ftodo.md")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"action":"keep-local","fork_path":"notes/todo.fork1"}"#,
            ))
            .unwrap();
        let resp = super::super::router(state.clone())
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["fork_path"], "notes/todo.fork1");
        assert_eq!(
            json["other_open_copies"],
            serde_json::json!(["notes/todo.fork2"])
        );

        let remaining = db.list_unresolved_conflicts().await.unwrap();
        assert_eq!(remaining.len(), 2);
        assert_eq!(remaining[0].vault_id, "default");
        assert_eq!(remaining[0].fork_path.as_deref(), Some("notes/todo.fork2"));
        assert_eq!(remaining[1].vault_id, "team");
        assert_eq!(remaining[1].fork_path.as_deref(), Some("notes/todo.team"));
    }

    #[tokio::test]
    async fn unqualified_diff_and_resolve_return_409_when_rows_span_different_shares() {
        let db_dir = tempfile::tempdir().unwrap();
        let default_root = tempfile::tempdir().unwrap();
        let team_root = tempfile::tempdir().unwrap();
        let db = MetaDb::open(&db_dir.path().join("meta.db")).await.unwrap();
        let (state, _, _) = DaemonState::new("test-node", "v0");
        let roots = std::collections::HashMap::from([
            ("default".to_string(), default_root.path().to_path_buf()),
            ("team".to_string(), team_root.path().to_path_buf()),
        ]);
        let state = state.with_meta_db(db).with_vault_roots(roots);
        let db = state.meta_db().unwrap();

        let mut c1 = sample_conflict_record("notes/todo.md");
        c1.vault_id = "default".into();
        let mut c2 = sample_conflict_record("notes/todo.md");
        c2.vault_id = "team".into();
        db.create_conflict(&c1).await.unwrap();
        db.create_conflict(&c2).await.unwrap();

        let resolve_status = post_action(&state, "notes%2Ftodo.md", "keep-local").await;
        assert_eq!(resolve_status, StatusCode::CONFLICT);

        let diff_req = Request::builder()
            .method(Method::GET)
            .uri("/conflicts/notes%2Ftodo.md/diff")
            .body(Body::empty())
            .unwrap();
        let diff_resp = super::super::router(state).oneshot(diff_req).await.unwrap();
        assert_eq!(diff_resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn repeated_create_conflict_for_same_share_resolves_unqualified_with_no_stale_rows() {
        let (state, _dir) = test_state_with_db().await;
        let db = state.meta_db().unwrap();
        let rec = sample_conflict_record("notes/todo.md");
        db.create_conflict(&rec).await.unwrap();
        db.create_conflict(&rec).await.unwrap();

        let status = post_action(&state, "notes%2Ftodo.md", "keep-local").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(unresolved(&state).await, 0);
    }

    #[tokio::test]
    async fn two_distinct_copies_stay_named_and_resolving_one_leaves_other_open() {
        let (state, dir) = test_state_with_db().await;
        let db = state.meta_db().unwrap();
        std::fs::create_dir_all(dir.path().join("notes")).unwrap();
        std::fs::write(dir.path().join("notes/todo.md"), b"local text").unwrap();
        std::fs::write(dir.path().join("notes/todo.fork1"), b"remote 1").unwrap();
        std::fs::write(dir.path().join("notes/todo.fork2"), b"remote 2").unwrap();

        let mut c1 = sample_conflict_record("notes/todo.md");
        c1.fork_path = Some("notes/todo.fork1".into());
        let mut c2 = sample_conflict_record("notes/todo.md");
        c2.fork_path = Some("notes/todo.fork2".into());
        db.create_conflict(&c1).await.unwrap();
        db.create_conflict(&c2).await.unwrap();

        // Both saved copies appear in GET /conflicts.
        let list_req = Request::builder()
            .method(Method::GET)
            .uri("/conflicts")
            .body(Body::empty())
            .unwrap();
        let list_resp = super::super::router(state.clone())
            .oneshot(list_req)
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_body = axum::body::to_bytes(list_resp.into_body(), 65536)
            .await
            .unwrap();
        let items: Vec<ConflictListItem> = serde_json::from_slice(&list_body).unwrap();
        let forks: Vec<Option<&str>> = items.iter().map(|i| i.fork_path.as_deref()).collect();
        assert_eq!(
            forks,
            vec![Some("notes/todo.fork1"), Some("notes/todo.fork2")],
            "GET /conflicts must name both saved copies"
        );

        // Unqualified resolve returns 200 (not 409) and resolves one copy, keeping the other open & named.
        let req = Request::builder()
            .method(Method::POST)
            .uri("/conflicts/notes%2Ftodo.md")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"action":"keep-local"}"#))
            .unwrap();
        let resp = super::super::router(state.clone())
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["resolved"], true);
        assert_eq!(json["fork_path"], "notes/todo.fork2");
        assert_eq!(
            json["other_open_copies"],
            serde_json::json!(["notes/todo.fork1"])
        );
        assert!(
            json["other_copies_outcome"]
                .as_str()
                .map(|s| s.contains("notes/todo.fork1"))
                .unwrap_or(false),
            "resolve answer must explain what happened to other copies: {json}"
        );

        // The first saved copy is still open in GET /conflicts and untouched on disk.
        let remaining = db.list_unresolved_conflicts().await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].fork_path.as_deref(), Some("notes/todo.fork1"));
        assert_eq!(
            std::fs::read(dir.path().join("notes/todo.fork1")).unwrap(),
            b"remote 1"
        );
        assert_eq!(
            std::fs::read(dir.path().join("notes/todo.fork2")).unwrap(),
            b"remote 2"
        );
    }

    #[tokio::test]
    async fn keep_remote_and_fork_local_keep_other_distinct_copy_open_and_on_disk() {
        for action in ["keep-remote", "fork-local"] {
            let (state, dir) = test_state_with_db().await;
            let db = state.meta_db().unwrap();
            std::fs::create_dir_all(dir.path().join("notes")).unwrap();
            std::fs::write(dir.path().join("notes/todo.md"), b"local text").unwrap();
            std::fs::write(dir.path().join("notes/todo.fork1"), b"remote 1").unwrap();
            std::fs::write(dir.path().join("notes/todo.fork2"), b"remote 2").unwrap();

            insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork1"))
                .await;
            insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork2"))
                .await;

            let req = Request::builder()
                .method(Method::POST)
                .uri("/conflicts/notes%2Ftodo.md")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"action":"{action}","fork_path":"notes/todo.fork2"}}"#
                )))
                .unwrap();
            let resp = super::super::router(state.clone())
                .oneshot(req)
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "{action} on same-share copies must return 200, not 409"
            );
            let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["fork_path"], "notes/todo.fork2");
            assert_eq!(
                json["other_open_copies"],
                serde_json::json!(["notes/todo.fork1"])
            );
            assert!(
                json["other_copies_outcome"]
                    .as_str()
                    .map(|s| s.contains("notes/todo.fork1"))
                    .unwrap_or(false),
                "{action} response must explain what happened to notes/todo.fork1: {json}"
            );

            // Live file now has remote 2; local was saved as a copy; fork1 is untouched on disk and still open.
            assert_eq!(
                std::fs::read(dir.path().join("notes/todo.md")).unwrap(),
                b"remote 2"
            );
            assert_eq!(
                std::fs::read(dir.path().join("notes/todo.fork1")).unwrap(),
                b"remote 1"
            );
            let remaining = db.list_unresolved_conflicts().await.unwrap();
            assert_eq!(
                remaining.len(),
                1,
                "{action} must leave the other distinct copy open"
            );
            assert_eq!(remaining[0].fork_path.as_deref(), Some("notes/todo.fork1"));
        }
    }

    #[tokio::test]
    async fn live_file_actions_without_fork_path_return_409_with_copies_when_multiple_copies_open()
    {
        for action in ["keep-remote", "fork-local", "merge"] {
            for uri in [
                "/conflicts/notes%2Ftodo.md",
                "/conflicts/default/notes%2Ftodo.md",
            ] {
                let (state, dir) = test_state_with_db().await;
                let db = state.meta_db().unwrap();
                std::fs::create_dir_all(dir.path().join("notes")).unwrap();
                std::fs::write(dir.path().join("notes/todo.md"), b"local text").unwrap();
                std::fs::write(dir.path().join("notes/todo.fork1"), b"remote 1").unwrap();
                std::fs::write(dir.path().join("notes/todo.fork2"), b"remote 2").unwrap();

                insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork1"))
                    .await;
                insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork2"))
                    .await;

                let req = Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(format!(r#"{{"action":"{action}"}}"#)))
                    .unwrap();
                let resp = super::super::router(state.clone())
                    .oneshot(req)
                    .await
                    .unwrap();
                assert_eq!(
                    resp.status(),
                    StatusCode::CONFLICT,
                    "{action} without fork_path on {uri} with two distinct copies must return 409"
                );

                let body = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
                let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(json["resolved"], serde_json::json!(false));
                assert_eq!(
                    json["copies"],
                    serde_json::json!(["notes/todo.fork1", "notes/todo.fork2"]),
                    "409 must include the list of open copies: {json}"
                );
                let err_msg = json["error"].as_str().unwrap_or("");
                assert!(
                    !err_msg.is_empty()
                        && err_msg.contains("notes/todo.fork1")
                        && err_msg.contains("notes/todo.fork2"),
                    "409 error must be short and list the open copies: {json}"
                );

                // Nothing written to disk and no conflict row closed.
                assert_eq!(
                    std::fs::read(dir.path().join("notes/todo.md")).unwrap(),
                    b"local text",
                    "live file must remain untouched on 409 for {action}"
                );
                assert!(
                    copies_of(&dir.path().join("notes"), "todo").is_empty(),
                    "no local-fork backup may be written on 409 for {action}"
                );
                assert_eq!(
                    unresolved(&state).await,
                    2,
                    "both conflict rows must remain open on 409 for {action}"
                );
            }
        }
    }

    #[tokio::test]
    async fn live_file_actions_without_fork_path_succeed_for_single_copy_and_duplicates_of_one_copy(
    ) {
        for action in ["keep-remote", "fork-local", "merge"] {
            // Single copy -> 200 OK.
            {
                let (state, dir) = test_state_with_db().await;
                let db = state.meta_db().unwrap();
                std::fs::create_dir_all(dir.path().join("notes")).unwrap();
                std::fs::write(dir.path().join("notes/todo.md"), b"local text").unwrap();
                std::fs::write(dir.path().join("notes/todo.fork1"), b"remote 1").unwrap();
                insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork1"))
                    .await;

                let status = post_action(&state, "default/notes%2Ftodo.md", action).await;
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "{action} without fork_path must succeed with 200 for a single open copy"
                );
                assert_eq!(unresolved(&state).await, 0);
            }

            // Duplicate rows naming the SAME single copy -> 200 OK.
            {
                let (state, dir) = test_state_with_db().await;
                let db = state.meta_db().unwrap();
                std::fs::create_dir_all(dir.path().join("notes")).unwrap();
                std::fs::write(dir.path().join("notes/todo.md"), b"local text").unwrap();
                std::fs::write(dir.path().join("notes/todo.fork1"), b"remote 1").unwrap();
                insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork1"))
                    .await;
                insert_raw_open_conflict(db, "default", "notes/todo.md", Some("notes/todo.fork1"))
                    .await;
                assert_eq!(unresolved(&state).await, 2);

                let status = post_action(&state, "default/notes%2Ftodo.md", action).await;
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "{action} without fork_path must succeed with 200 for duplicates of one copy"
                );
                assert_eq!(unresolved(&state).await, 0);
            }
        }
    }
}

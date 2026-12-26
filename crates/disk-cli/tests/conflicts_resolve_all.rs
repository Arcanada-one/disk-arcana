use std::net::SocketAddr;

use disk_core::types::ConflictRecord;

#[tokio::test]
async fn resolve_all_keep_remote_two_copies_puts_newest_in_live_file_and_states_it() {
    let dir = tempfile::tempdir().unwrap();
    let db = disk_core::MetaDb::open(&dir.path().join("meta.db"))
        .await
        .unwrap();
    std::fs::create_dir_all(dir.path().join("notes")).unwrap();
    std::fs::write(dir.path().join("notes/todo.md"), b"local initial").unwrap();
    std::fs::write(dir.path().join("notes/todo.fork-older"), b"older remote").unwrap();
    std::fs::write(dir.path().join("notes/todo.fork-newer"), b"newer remote").unwrap();

    for fork in ["notes/todo.fork-older", "notes/todo.fork-newer"] {
        let rec = ConflictRecord {
            id: None,
            vault_id: "default".into(),
            path: "notes/todo.md".into(),
            conflict_type: "Concurrent".into(),
            local_hash: None,
            remote_hash: None,
            base_hash: None,
            resolution: None,
            fork_path: Some(fork.into()),
            resolved: false,
            created_at: 0,
            resolved_at: None,
        };
        db.create_conflict(&rec).await.unwrap();
    }
    let db_ref = std::sync::Arc::new(db.clone());

    let (state, _, _) = disk_client::DaemonState::new("test-node", "v0");
    let state = state
        .with_meta_db(db)
        .with_vault_root(dir.path().to_path_buf());
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let shutdown = futures::future::pending::<()>();
    let local_addr = disk_client::serve(state, bind, shutdown).await.unwrap();

    let bin = env!("CARGO_BIN_EXE_disk");
    let addr_arg = local_addr.to_string();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args([
                "conflicts",
                "resolve",
                "--all",
                "--action",
                "keep-remote",
                "--addr",
                &addr_arg,
            ])
            .output()
            .expect("run disk binary")
    })
    .await
    .unwrap();

    assert!(
        output.status.success(),
        "disk conflicts resolve --all failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        std::fs::read(dir.path().join("notes/todo.md")).unwrap(),
        b"newer remote",
        "newest saved copy must end up in the live file"
    );
    assert!(
        db_ref.list_unresolved_conflicts().await.unwrap().is_empty(),
        "all conflict rows must be closed"
    );
    assert!(
        stdout.contains("notes/todo.md") && stdout.contains("notes/todo.fork-newer"),
        "CLI output must state which copy's content is now in the live file; got:\n{stdout}"
    );
}

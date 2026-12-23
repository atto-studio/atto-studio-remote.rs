//! Integration tests for the remote daemon: pinning, fencing, sync and PTYs.

#[cfg(unix)]
use atto_studio_remote::MAX_PTYS_PER_SESSION;
use atto_studio_remote::{
    ConnectRequest, HostId, HostIdentity, HostPin, RemoteDaemon, RemoteError, SessionId,
    SessionTicket, WorkspaceId, MAX_CHUNK_BYTES,
};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;

const TOKEN_A: &str = "remote-token-a-0123456789";
const TOKEN_B: &str = "remote-token-b-0123456789";

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "atto-remote-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::canonicalize(&dir).expect("canonical temp")
}

fn host(id: &str, material: &str) -> HostIdentity {
    HostIdentity::new(HostId::new(id).expect("host id"), material.as_bytes()).expect("host")
}

fn workspace(id: &str) -> WorkspaceId {
    WorkspaceId::new(id).expect("workspace")
}

fn daemon(tag: &str) -> (RemoteDaemon, PathBuf, PathBuf) {
    let root_a = temp_dir(&format!("{tag}-a"));
    let root_b = temp_dir(&format!("{tag}-b"));
    let mut daemon = RemoteDaemon::new(host("host-a", "host-identity-material-a"));
    daemon
        .register_workspace(workspace("ws-a"), &root_a, TOKEN_A)
        .expect("register a");
    daemon
        .register_workspace(workspace("ws-b"), &root_b, TOKEN_B)
        .expect("register b");
    (daemon, root_a, root_b)
}

fn connect(daemon: &mut RemoteDaemon, ws: &WorkspaceId, token: &str) -> SessionTicket {
    let pin = daemon.host().fingerprint().clone();
    let request = ConnectRequest {
        workspace_id: ws,
        token,
        host_pin: &pin,
    };
    daemon.connect(&request, None).expect("connect")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

#[test]
fn host_pin_mismatch_fails_closed() {
    let (mut daemon, _, _) = daemon("pin");
    let other_pin = host("host-b", "completely-different-material")
        .fingerprint()
        .clone();
    let ws = workspace("ws-a");
    let request = ConnectRequest {
        workspace_id: &ws,
        token: TOKEN_A,
        host_pin: &other_pin,
    };
    let error = daemon.connect(&request, None).expect_err("mismatch");
    assert_eq!(error, RemoteError::HostIdentityMismatch);
    assert_eq!(error.code(), "host_identity_mismatch");
    let ws_again = workspace("ws-a");
    let pin_now = daemon.host().fingerprint().clone();
    assert_eq!(
        daemon
            .connect(
                &ConnectRequest {
                    workspace_id: &ws_again,
                    token: TOKEN_A,
                    host_pin: &other_pin,
                },
                None
            )
            .expect_err("mismatch")
            .code(),
        "host_identity_mismatch"
    );
    let _ = pin_now;
    // Pin round-trips through hex and matches only itself.
    let pin = daemon.host().fingerprint().clone();
    assert!(HostPin::from_hex(&pin.to_hex()).expect("hex").matches(&pin));
    assert!(!pin.matches(&other_pin));
    assert!(HostPin::from_hex("not-hex").is_err());
    // Debug output never leaks identity material.
    let debug = format!("{daemon:?}");
    assert!(!debug.contains("host-identity-material"));
    let request_debug = format!(
        "{:?}",
        ConnectRequest {
            workspace_id: &ws,
            token: TOKEN_A,
            host_pin: &pin,
        }
    );
    assert!(!request_debug.contains(TOKEN_A));
}

#[test]
fn authorization_rejects_bad_tokens_and_unknown_workspaces() {
    let (mut daemon, _, _) = daemon("auth");
    let ws = workspace("ws-a");
    let pin = daemon.host().fingerprint().clone();
    for token in [TOKEN_B, "short", "wrong-token-0123456789"] {
        let request = ConnectRequest {
            workspace_id: &ws,
            token,
            host_pin: &pin,
        };
        assert_eq!(
            daemon
                .connect(&request, None)
                .expect_err("bad token")
                .code(),
            "unauthorized"
        );
    }
    let unknown = workspace("ws-missing");
    let request = ConnectRequest {
        workspace_id: &unknown,
        token: TOKEN_A,
        host_pin: &pin,
    };
    assert_eq!(
        daemon.connect(&request, None).expect_err("unknown").code(),
        "unauthorized"
    );
}

#[test]
fn workspace_registration_is_strict() {
    let (mut daemon, root_a, _) = daemon("register");
    assert_eq!(
        daemon
            .register_workspace(workspace("ws-c"), &root_a, "another-token-0123456789")
            .expect_err("same root")
            .code(),
        "conflict"
    );
    let root_c = temp_dir("register-c");
    assert_eq!(
        daemon
            .register_workspace(workspace("ws-a"), &root_c, "another-token-0123456789")
            .expect_err("same id")
            .code(),
        "conflict"
    );
    assert!(daemon
        .register_workspace(workspace("ws-c"), &root_c, "short")
        .is_err());
    assert!(daemon
        .register_workspace(
            workspace("ws-c"),
            root_c.join("missing"),
            "valid-token-0123456789"
        )
        .is_err());
    // Tokens are distinct; a token from one workspace cannot read another.
    let ticket_a = connect(&mut daemon, &workspace("ws-a"), TOKEN_A);
    std::fs::write(root_a.join("file.txt"), b"a-data").expect("write");
    let file = daemon.read_file(&ticket_a, "file.txt").expect("read");
    assert_eq!(file.bytes, b"a-data");
}

#[test]
fn reconnect_advances_epoch_and_fences_stale_tickets() {
    let (mut daemon, root_a, _) = daemon("reconnect");
    let ws = workspace("ws-a");
    let first = connect(&mut daemon, &ws, TOKEN_A);
    assert_eq!(first.epoch, 1);
    std::fs::write(root_a.join("notes.txt"), b"v1").expect("write");
    assert_eq!(
        daemon.read_file(&first, "notes.txt").expect("read").bytes,
        b"v1"
    );

    let pin = daemon.host().fingerprint().clone();
    let request = ConnectRequest {
        workspace_id: &ws,
        token: TOKEN_A,
        host_pin: &pin,
    };
    let second = daemon
        .connect(&request, Some((&first.session_id, first.epoch)))
        .expect("resume");
    assert_eq!(second.session_id, first.session_id);
    assert_eq!(second.epoch, 2);
    assert_eq!(second.workspace_id, ws);
    assert_eq!(
        daemon
            .read_file(&first, "notes.txt")
            .expect_err("fenced")
            .code(),
        "stale_session"
    );
    assert_eq!(
        daemon.read_file(&second, "notes.txt").expect("read").bytes,
        b"v1"
    );
    // Replaying the old epoch to reconnect is also fenced.
    assert_eq!(
        daemon
            .connect(&request, Some((&first.session_id, 1)))
            .expect_err("old reconnect")
            .code(),
        "stale_session"
    );
    // Same session id with a different workspace is rejected.
    let request_b = ConnectRequest {
        workspace_id: &workspace("ws-b"),
        token: TOKEN_B,
        host_pin: &pin,
    };
    assert_eq!(
        daemon
            .connect(&request_b, Some((&first.session_id, second.epoch)))
            .expect_err("cross workspace resume")
            .code(),
        "unknown_session"
    );
    // Resuming an unknown session fails.
    let ghost = SessionId::try_from("sess-999".to_owned()).expect("id");
    assert_eq!(
        daemon
            .connect(&request, Some((&ghost, 1)))
            .expect_err("unknown")
            .code(),
        "unknown_session"
    );
}

#[test]
fn operations_are_scoped_to_the_owning_workspace() {
    let (mut daemon, root_a, root_b) = daemon("scope");
    std::fs::write(root_a.join("shared.txt"), b"workspace-a").expect("write a");
    std::fs::write(root_b.join("shared.txt"), b"workspace-b").expect("write b");
    let ticket_a = connect(&mut daemon, &workspace("ws-a"), TOKEN_A);
    let ticket_b = connect(&mut daemon, &workspace("ws-b"), TOKEN_B);
    assert_eq!(
        daemon.read_file(&ticket_a, "shared.txt").expect("a").bytes,
        b"workspace-a"
    );
    assert_eq!(
        daemon.read_file(&ticket_b, "shared.txt").expect("b").bytes,
        b"workspace-b"
    );
    // A forged ticket that flips the workspace on a valid session is denied.
    let forged = SessionTicket {
        workspace_id: workspace("ws-b"),
        session_id: ticket_a.session_id.clone(),
        epoch: ticket_a.epoch,
    };
    assert_eq!(
        daemon
            .read_file(&forged, "shared.txt")
            .expect_err("forged")
            .code(),
        "unauthorized"
    );
    // Unknown session ids are denied.
    let ghost = SessionTicket {
        workspace_id: workspace("ws-a"),
        session_id: SessionId::try_from("sess-999".to_owned()).expect("id"),
        epoch: 1,
    };
    assert_eq!(
        daemon
            .read_file(&ghost, "shared.txt")
            .expect_err("ghost")
            .code(),
        "unknown_session"
    );
    // A write in workspace A does not affect workspace B.
    let revision = daemon.file_revision(&ticket_a, "shared.txt").expect("rev");
    daemon
        .write_file(&ticket_a, "shared.txt", revision.revision, b"new-a")
        .expect("write");
    assert_eq!(
        std::fs::read(root_b.join("shared.txt")).expect("read b"),
        b"workspace-b"
    );
}

#[test]
fn path_traversal_and_symlink_escapes_are_rejected() {
    let (mut daemon, root_a, root_b) = daemon("paths");
    std::fs::write(root_a.join("inside.txt"), b"inside").expect("write");
    std::fs::write(root_b.join("secret.txt"), b"secret").expect("write");
    let ticket = connect(&mut daemon, &workspace("ws-a"), TOKEN_A);
    for bad in [
        "../secret.txt",
        "sub/../../secret.txt",
        "/etc/passwd",
        "",
        "bad\0name",
        "bad\nname",
    ] {
        let error = daemon.read_file(&ticket, bad).expect_err("escape");
        assert!(
            matches!(
                error,
                RemoteError::PathEscape | RemoteError::InvalidInput { .. }
            ),
            "unexpected error for {bad:?}: {error:?}"
        );
    }
    assert_eq!(
        daemon
            .write_file(&ticket, "../escape.txt", 0, b"x")
            .expect_err("write")
            .code(),
        "path_escape"
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root_b.join("secret.txt"), root_a.join("link.txt"))
            .expect("symlink file");
        assert_eq!(
            daemon
                .read_file(&ticket, "link.txt")
                .expect_err("symlink")
                .code(),
            "path_escape"
        );
        assert_eq!(
            daemon
                .write_file(&ticket, "link.txt", 0, b"overwrite")
                .expect_err("symlink write")
                .code(),
            "path_escape"
        );
        assert_eq!(
            std::fs::read(root_b.join("secret.txt")).expect("secret"),
            b"secret"
        );
        std::os::unix::fs::symlink(&root_b, root_a.join("escape-dir")).expect("symlink dir");
        assert_eq!(
            daemon
                .write_file(&ticket, "escape-dir/evil.txt", 0, b"x")
                .expect_err("symlink dir write")
                .code(),
            "path_escape"
        );
        assert!(!root_b.join("evil.txt").exists());
    }
    // Normal nested path under an existing directory still works.
    std::fs::create_dir_all(root_a.join("nested")).expect("dir");
    daemon
        .write_file(&ticket, "nested/ok.txt", 0, b"ok")
        .expect("nested write");
    assert_eq!(
        daemon
            .read_file(&ticket, "nested/ok.txt")
            .expect("read")
            .bytes,
        b"ok"
    );
}

#[test]
fn file_writes_enforce_compare_and_swap_revisions() {
    let (mut daemon, root_a, _) = daemon("revisions");
    let ticket = connect(&mut daemon, &workspace("ws-a"), TOKEN_A);

    // New file requires expected revision 0.
    let first = daemon
        .write_file(&ticket, "app.txt", 0, b"first")
        .expect("create");
    assert_eq!(first.revision, 1);
    assert_eq!(first.digest_hex(), sha256_hex(b"first"));
    assert_eq!(
        std::fs::read(root_a.join("app.txt")).expect("disk"),
        b"first"
    );

    // Expected 0 again now conflicts.
    let conflict = daemon
        .write_file(&ticket, "app.txt", 0, b"second")
        .expect_err("conflict");
    assert_eq!(
        conflict,
        RemoteError::RevisionConflict {
            expected: 0,
            actual: 1
        }
    );
    assert_eq!(conflict.code(), "revision_conflict");

    let read = daemon.read_file(&ticket, "app.txt").expect("read");
    assert_eq!(read.revision.revision, 1);
    assert_eq!(read.revision.digest_hex(), sha256_hex(b"first"));
    assert_eq!(read.bytes, b"first");

    let second = daemon
        .write_file(&ticket, "app.txt", 1, b"second")
        .expect("update");
    assert_eq!(second.revision, 2);
    assert_eq!(second.digest_hex(), sha256_hex(b"second"));
    assert_eq!(
        daemon
            .file_revision(&ticket, "app.txt")
            .expect("rev")
            .revision,
        2
    );

    // Existing on-disk file discovered on first access starts at revision 1.
    std::fs::write(root_a.join("existing.txt"), b"preexisting").expect("write");
    let rev = daemon.file_revision(&ticket, "existing.txt").expect("rev");
    assert_eq!(rev.revision, 1);
    assert_eq!(rev.digest_hex(), sha256_hex(b"preexisting"));
    assert_eq!(
        daemon
            .write_file(&ticket, "existing.txt", 0, b"nope")
            .expect_err("conflict")
            .code(),
        "revision_conflict"
    );
    // Oversized writes fail closed.
    assert_eq!(
        daemon
            .write_file(
                &ticket,
                "big.bin",
                0,
                &vec![0u8; atto_studio_remote::MAX_FILE_BYTES + 1]
            )
            .expect_err("too big")
            .code(),
        "limit_exceeded"
    );
    assert!(!root_a.join("big.bin").exists());
    // No temporary files left behind after successful writes.
    let leftovers: Vec<_> = std::fs::read_dir(&root_a)
        .expect("read dir")
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains(".atto-tmp-"))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn chunked_transfer_verifies_digest_and_writes_atomically() {
    let (mut daemon, root_a, _) = daemon("transfer");
    let ticket = connect(&mut daemon, &workspace("ws-a"), TOKEN_A);
    std::fs::write(root_a.join("large.bin"), b"old-content").expect("write old");
    let rev = daemon.file_revision(&ticket, "large.bin").expect("rev");
    let payload = vec![7u8; 200_000];
    let digest = sha256_hex(&payload);
    let info = daemon
        .begin_transfer(&ticket, "large.bin", rev.revision, payload.len(), &digest)
        .expect("begin");
    assert_eq!(info.received, 0);
    assert_eq!(daemon.transfer_count(&ticket), 1);
    let mut chunks = 0;
    for chunk in payload.chunks(MAX_CHUNK_BYTES - 1) {
        let progress = daemon
            .append_chunk(&ticket, &info.transfer_id, chunk)
            .expect("chunk");
        chunks += 1;
        assert!(progress.received <= payload.len());
    }
    assert!(chunks > 1);
    // Nothing is written before finish.
    assert_eq!(
        std::fs::read(root_a.join("large.bin")).expect("old"),
        b"old-content"
    );
    let revision = daemon
        .finish_transfer(&ticket, &info.transfer_id)
        .expect("finish");
    assert_eq!(revision.revision, rev.revision + 1);
    assert_eq!(revision.digest_hex(), digest);
    assert_eq!(daemon.transfer_count(&ticket), 0);
    assert_eq!(
        std::fs::read(root_a.join("large.bin")).expect("new"),
        payload
    );
    assert!(
        daemon
            .finish_transfer(&ticket, &info.transfer_id)
            .expect_err("gone")
            .code()
            == "not_found"
    );

    // A brand-new file via transfer works with expected revision 0.
    let second_payload = b"fresh file";
    let info = daemon
        .begin_transfer(
            &ticket,
            "new.txt",
            0,
            second_payload.len(),
            &sha256_hex(second_payload),
        )
        .expect("begin new");
    daemon
        .append_chunk(&ticket, &info.transfer_id, second_payload)
        .expect("append");
    daemon
        .finish_transfer(&ticket, &info.transfer_id)
        .expect("finish new");
    assert_eq!(
        std::fs::read(root_a.join("new.txt")).expect("new"),
        second_payload
    );
}

#[test]
fn interrupted_failed_and_stale_transfers_preserve_existing_files() {
    let (mut daemon, root_a, _) = daemon("interrupted");
    let ticket = connect(&mut daemon, &workspace("ws-a"), TOKEN_A);
    std::fs::write(root_a.join("target.txt"), b"original").expect("write");
    let rev = daemon.file_revision(&ticket, "target.txt").expect("rev");

    // Cancel mid-transfer.
    let digest = sha256_hex(b"replacement-data");
    let info = daemon
        .begin_transfer(&ticket, "target.txt", rev.revision, 16, &digest)
        .expect("begin");
    daemon
        .append_chunk(&ticket, &info.transfer_id, b"replacement")
        .expect("append");
    daemon
        .cancel_transfer(&ticket, &info.transfer_id)
        .expect("cancel");
    assert_eq!(
        daemon
            .append_chunk(&ticket, &info.transfer_id, b"-data")
            .expect_err("cancelled")
            .code(),
        "cancelled"
    );
    assert_eq!(
        daemon
            .finish_transfer(&ticket, &info.transfer_id)
            .expect_err("cancelled")
            .code(),
        "cancelled"
    );
    assert_eq!(
        std::fs::read(root_a.join("target.txt")).expect("disk"),
        b"original"
    );

    // Digest mismatch discards the transfer.
    let info = daemon
        .begin_transfer(&ticket, "target.txt", rev.revision, 4, &sha256_hex(b"good"))
        .expect("begin");
    daemon
        .append_chunk(&ticket, &info.transfer_id, b"evil")
        .expect("append");
    assert_eq!(
        daemon
            .finish_transfer(&ticket, &info.transfer_id)
            .expect_err("digest")
            .code(),
        "digest_mismatch"
    );
    assert_eq!(daemon.transfer_count(&ticket), 0);
    assert_eq!(
        std::fs::read(root_a.join("target.txt")).expect("disk"),
        b"original"
    );

    // Short transfer cannot finish.
    let info = daemon
        .begin_transfer(&ticket, "target.txt", rev.revision, 10, &digest)
        .expect("begin");
    daemon
        .append_chunk(&ticket, &info.transfer_id, b"short")
        .expect("append");
    assert_eq!(
        daemon
            .finish_transfer(&ticket, &info.transfer_id)
            .expect_err("short")
            .code(),
        "invalid_input"
    );
    assert_eq!(daemon.transfer_count(&ticket), 0);

    // Revision conflict at finish leaves the file untouched.
    let payload = b"new contents";
    let info = daemon
        .begin_transfer(
            &ticket,
            "target.txt",
            rev.revision,
            payload.len(),
            &sha256_hex(payload),
        )
        .expect("begin");
    daemon
        .append_chunk(&ticket, &info.transfer_id, payload)
        .expect("append");
    daemon
        .write_file(&ticket, "target.txt", rev.revision, b"concurrent")
        .expect("concurrent write");
    assert_eq!(
        daemon
            .finish_transfer(&ticket, &info.transfer_id)
            .expect_err("conflict")
            .code(),
        "revision_conflict"
    );
    assert_eq!(
        std::fs::read(root_a.join("target.txt")).expect("disk"),
        b"concurrent"
    );
}

#[test]
fn transfer_bounds_and_validation_fail_closed() {
    let (mut daemon, root_a, _) = daemon("bounds");
    let ticket = connect(&mut daemon, &workspace("ws-a"), TOKEN_A);
    let digest = sha256_hex(b"x");
    assert_eq!(
        daemon
            .begin_transfer(
                &ticket,
                "big.bin",
                0,
                atto_studio_remote::MAX_FILE_BYTES + 1,
                &digest
            )
            .expect_err("size")
            .code(),
        "limit_exceeded"
    );
    assert_eq!(
        daemon
            .begin_transfer(&ticket, "x.bin", 0, 1, "not-a-digest")
            .expect_err("digest")
            .code(),
        "invalid_input"
    );
    let mut ids = Vec::new();
    for _ in 0..atto_studio_remote::MAX_TRANSFERS_PER_SESSION {
        let info = daemon
            .begin_transfer(&ticket, "x.bin", 0, 1, &digest)
            .expect("begin");
        ids.push(info.transfer_id);
    }
    assert_eq!(
        daemon
            .begin_transfer(&ticket, "x.bin", 0, 1, &digest)
            .expect_err("transfers")
            .code(),
        "limit_exceeded"
    );
    // Empty and oversized chunks are rejected.
    assert_eq!(
        daemon
            .append_chunk(&ticket, &ids[0], &[])
            .expect_err("empty")
            .code(),
        "invalid_input"
    );
    assert_eq!(
        daemon
            .append_chunk(&ticket, &ids[0], &vec![0u8; MAX_CHUNK_BYTES + 1])
            .expect_err("big chunk")
            .code(),
        "invalid_input"
    );
    assert_eq!(
        daemon
            .append_chunk(&ticket, &ids[0], b"too many bytes")
            .expect_err("overflow")
            .code(),
        "limit_exceeded"
    );
    assert_eq!(
        daemon
            .append_chunk(&ticket, "xfer-missing", b"x")
            .expect_err("missing")
            .code(),
        "not_found"
    );
    assert!(!root_a.join("x.bin").exists());
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    Command::new("ps")
        .args(["-p", &pid.to_string()])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

#[cfg(unix)]
#[test]
fn pty_lifecycle_is_bounded_and_processes_are_reaped() {
    let (mut daemon, _, _) = daemon("pty");
    let ticket = connect(&mut daemon, &workspace("ws-a"), TOKEN_A);
    let program = if Path::new("/bin/sleep").exists() {
        "/bin/sleep"
    } else {
        "sleep"
    };
    let args = vec!["30".to_owned()];
    let pty = daemon.open_pty(&ticket, program, &args).expect("pty");
    assert_eq!(pty.session_id, ticket.session_id);
    assert_eq!(daemon.pty_count(&ticket), 1);
    assert!(process_alive(pty.pid));
    daemon.close_pty(&ticket, &pty.pty_id).expect("close");
    assert_eq!(daemon.pty_count(&ticket), 0);
    assert!(!process_alive(pty.pid));
    // Closing twice or closing another session's PTY is not found.
    assert_eq!(
        daemon
            .close_pty(&ticket, &pty.pty_id)
            .expect_err("gone")
            .code(),
        "not_found"
    );

    // Per-session limit.
    let mut ptys = Vec::new();
    for _ in 0..MAX_PTYS_PER_SESSION {
        ptys.push(daemon.open_pty(&ticket, program, &args).expect("pty"));
    }
    assert_eq!(daemon.pty_count(&ticket), MAX_PTYS_PER_SESSION);
    assert_eq!(
        daemon
            .open_pty(&ticket, program, &args)
            .expect_err("limit")
            .code(),
        "limit_exceeded"
    );

    // Another session cannot close this session's PTY.
    let other = connect(&mut daemon, &workspace("ws-a"), TOKEN_A);
    assert_eq!(
        daemon
            .close_pty(&other, &ptys[0].pty_id)
            .expect_err("not owner")
            .code(),
        "not_found"
    );

    // Reconnect fences the old session and kills its PTYs.
    let pin = daemon.host().fingerprint().clone();
    let request = ConnectRequest {
        workspace_id: &workspace("ws-a"),
        token: TOKEN_A,
        host_pin: &pin,
    };
    let resumed = daemon
        .connect(&request, Some((&ticket.session_id, ticket.epoch)))
        .expect("resume");
    assert_eq!(daemon.pty_count(&ticket), 0);
    assert_eq!(daemon.pty_count(&resumed), 0);
    for pty in &ptys {
        assert!(!process_alive(pty.pid), "pid {} still alive", pty.pid);
    }

    // Disconnect also kills PTYs and fences the ticket.
    let pty = daemon.open_pty(&resumed, program, &args).expect("pty");
    let pid = pty.pid;
    assert!(process_alive(pid));
    daemon.disconnect(&resumed).expect("disconnect");
    assert!(!process_alive(pid));
    assert_eq!(
        daemon
            .open_pty(&resumed, program, &args)
            .expect_err("fenced")
            .code(),
        "stale_session"
    );
    assert_eq!(
        daemon
            .read_file(&resumed, "anything")
            .expect_err("fenced")
            .code(),
        "stale_session"
    );
}

#[test]
fn pty_arguments_are_validated() {
    let (mut daemon, _, _) = daemon("pty-validation");
    let ticket = connect(&mut daemon, &workspace("ws-a"), TOKEN_A);
    assert_eq!(
        daemon
            .open_pty(&ticket, "", &[])
            .expect_err("empty program")
            .code(),
        "invalid_input"
    );
    assert_eq!(
        daemon
            .open_pty(
                &ticket,
                "sleep",
                &vec!["1".to_owned(); atto_studio_remote::MAX_ARGV]
            )
            .expect_err("argc")
            .code(),
        "limit_exceeded"
    );
    assert_eq!(
        daemon
            .open_pty(
                &ticket,
                "sleep",
                &["x".repeat(atto_studio_remote::MAX_ARG_BYTES + 1)]
            )
            .expect_err("arg length")
            .code(),
        "invalid_input"
    );
    assert_eq!(
        daemon
            .open_pty(&ticket, "sleep", &["bad\narg".to_owned()])
            .expect_err("control arg")
            .code(),
        "invalid_input"
    );
    assert_eq!(
        daemon
            .open_pty(&ticket, "/nonexistent/atto-program", &[])
            .expect_err("spawn")
            .code(),
        "io"
    );
    assert_eq!(daemon.pty_count(&ticket), 0);
}

#[test]
fn error_messages_do_not_leak_tokens_or_contents() {
    let (mut daemon, root_a, _) = daemon("errors");
    let ticket = connect(&mut daemon, &workspace("ws-a"), TOKEN_A);
    std::fs::write(root_a.join("secret.txt"), b"top-secret-value").expect("write");
    let _rev = daemon.file_revision(&ticket, "secret.txt").expect("rev");
    let conflict = daemon
        .write_file(&ticket, "secret.txt", 99, b"x")
        .expect_err("conflict");
    assert!(!conflict.to_string().contains("top-secret"));
    assert!(!conflict.to_string().contains(TOKEN_A));
    let stale = daemon
        .read_file(
            &SessionTicket {
                workspace_id: ticket.workspace_id.clone(),
                session_id: ticket.session_id.clone(),
                epoch: 99,
            },
            "secret.txt",
        )
        .expect_err("stale");
    assert_eq!(stale.code(), "stale_session");
    assert!(stale.to_string().contains("stale session"));
    let _ = (root_a, TOKEN_B);
}

//! Additive contract tests for `atto-studio-remote` (public API only).

use atto_studio_remote::{
    ConnectRequest, HostId, HostIdentity, HostPin, RemoteDaemon, RemoteError, WorkspaceId,
};
use std::path::PathBuf;

const TOKEN: &str = "remote-token-additive-0123456789";

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "atto-remote-additive-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::canonicalize(&dir).expect("canonical")
}

fn host() -> HostIdentity {
    HostIdentity::new(
        HostId::new("host-1").expect("host id"),
        b"identity-material-at-least-16-bytes",
    )
    .expect("host")
}

#[test]
fn ids_reject_empty_and_oversized_values() {
    assert!(WorkspaceId::new("ws-1").is_ok());
    assert!(WorkspaceId::new("").is_err());
    assert!(WorkspaceId::new("x".repeat(129)).is_err());
    assert!(HostId::new("host 1").is_err());
    assert_eq!(WorkspaceId::new("ws-1").expect("id").as_str(), "ws-1");
}

#[test]
fn host_identity_requires_sufficient_material_and_pins_are_hex() {
    assert!(HostIdentity::new(HostId::new("h").expect("id"), b"short").is_err());
    let identity = host();
    assert_eq!(identity.id().as_str(), "host-1");
    let hex = identity.fingerprint().to_hex();
    assert_eq!(hex.len(), 64);
    assert_eq!(HostPin::from_hex(&hex).expect("pin").to_hex(), hex);
    assert!(HostPin::from_hex("zz").is_err());
    assert!(HostPin::from_hex(&"a".repeat(62)).is_err());
    assert!(identity
        .fingerprint()
        .matches(&HostPin::from_hex(&hex).expect("pin")));
    assert!(!identity
        .fingerprint()
        .matches(&HostPin::from_hex(&"0".repeat(64)).expect("zero")));
}

#[test]
fn connect_rejects_wrong_pin_and_wrong_token() {
    let mut daemon = RemoteDaemon::new(host());
    let workspace = WorkspaceId::new("ws-1").expect("workspace");
    let root = temp_dir("connect");
    daemon
        .register_workspace(workspace.clone(), &root, TOKEN)
        .expect("register");
    let wrong_pin = HostPin::from_hex(&"0".repeat(64)).expect("pin");
    let request = ConnectRequest {
        workspace_id: &workspace,
        token: TOKEN,
        host_pin: &wrong_pin,
    };
    assert!(matches!(
        daemon.connect(&request, None),
        Err(RemoteError::HostIdentityMismatch)
    ));
    let pin = daemon.host().fingerprint().clone();
    let request = ConnectRequest {
        workspace_id: &workspace,
        token: "wrong-token-0123456789",
        host_pin: &pin,
    };
    assert!(matches!(
        daemon.connect(&request, None),
        Err(RemoteError::Unauthorized)
    ));
    let request = ConnectRequest {
        workspace_id: &workspace,
        token: TOKEN,
        host_pin: &pin,
    };
    let ticket = daemon.connect(&request, None).expect("connect");
    assert_eq!(ticket.epoch, 1);
    assert_eq!(ticket.workspace_id.as_str(), "ws-1");
}

#[test]
fn register_workspace_rejects_weak_tokens_and_duplicates() {
    let mut daemon = RemoteDaemon::new(host());
    let workspace = WorkspaceId::new("ws-1").expect("workspace");
    let root = temp_dir("weak");
    assert!(daemon
        .register_workspace(workspace.clone(), &root, "short")
        .is_err());
    daemon
        .register_workspace(workspace.clone(), &root, TOKEN)
        .expect("register");
    assert!(daemon.register_workspace(workspace, &root, TOKEN).is_err());
}

#[test]
fn connect_request_debug_redacts_token() {
    let workspace = WorkspaceId::new("ws-1").expect("workspace");
    let pin = HostPin::from_hex(&"a".repeat(64)).expect("pin");
    let request = ConnectRequest {
        workspace_id: &workspace,
        token: "super-secret-token-value",
        host_pin: &pin,
    };
    let debug = format!("{request:?}");
    assert!(!debug.contains("super-secret-token-value"), "{debug}");
    assert!(debug.contains("redacted"), "{debug}");
}

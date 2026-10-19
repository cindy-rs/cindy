//! Helpers shared by the e2e harnesses.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

/// `cargo build <args>` in `dir`, returning the last executable cargo
/// reports. Memoised, under a lock held across the build: libtest runs
/// tests concurrently, and two cargos building into one target dir hand
/// out half-linked binaries (`ETXTBSY`).
pub fn cargo_build(dir: &Path, args: &[&str]) -> PathBuf {
    type Build = (PathBuf, Vec<String>);
    static BUILT: Mutex<BTreeMap<Build, PathBuf>> = Mutex::new(BTreeMap::new());
    let mut built = BUILT.lock().unwrap_or_else(|p| p.into_inner());
    let key = (dir.to_owned(), args.iter().map(|a| a.to_string()).collect());
    if let Some(path) = built.get(&key) {
        return path.clone();
    }

    let output = Command::new(env!("CARGO"))
        .current_dir(dir)
        .arg("build")
        .args(args)
        .arg("--message-format=json-render-diagnostics")
        .stderr(Stdio::inherit())
        .output()
        .expect("failed to spawn cargo build");
    assert!(output.status.success(), "cargo build {args:?} failed");
    let path = String::from_utf8(output.stdout)
        .expect("cargo output not utf-8")
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|j| j["executable"].as_str().map(PathBuf::from))
        .next_back()
        .unwrap_or_else(|| panic!("no executable in cargo output for {args:?}"));
    built.insert(key, path.clone());
    path
}

/// A playbook crate built as one half — `orchestrator` or `remote` —
/// the way the CLI builds it. Its own target dir keeps the nested build
/// off the outer cargo's lock.
pub fn build_variant(manifest_dir: &Path, feature: &str) -> PathBuf {
    let target_dir = manifest_dir.join("target-e2e").join(feature);
    cargo_build(
        manifest_dir,
        &[
            "--no-default-features",
            "--features",
            feature,
            "--target-dir",
            target_dir.to_str().expect("utf-8 target dir"),
        ],
    )
}

/// The host context as the CLI hands it to an orchestrator: a file named
/// by `CINDY_HOST_CONTEXT_FILE`. Keep it alive until the orchestrator
/// has read it.
pub fn host_context_file(context: &serde_json::Value) -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().expect("create context file");
    std::fs::write(file.path(), context.to_string()).expect("write host context");
    file
}

/// `value` sealed under `key` as `cindy secret seal` does, as the
/// base64 a `Secret::sealed_b64` site carries.
pub fn seal_b64(
    key: &cindy::secret::crypto::VaultKey,
    value: &impl serde::Serialize,
    source: &str,
) -> String {
    use base64::Engine as _;
    let payload = cindy::secret::SealedPayload {
        value: postcard::to_allocvec(value).expect("serialise the value"),
        source: source.to_owned(),
    };
    let blob =
        cindy::secret::crypto::seal(key, &postcard::to_allocvec(&payload).unwrap()).expect("seal");
    base64::engine::general_purpose::STANDARD.encode(blob)
}

/// The inverse of [`seal_b64`]: what a sealed site holds, if `key` opens it.
pub fn unseal_b64<T: serde::de::DeserializeOwned>(
    key: &cindy::secret::crypto::VaultKey,
    b64: &str,
) -> Result<T, String> {
    use base64::Engine as _;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| e.to_string())?;
    let plaintext = cindy::secret::crypto::unseal(key, &blob).map_err(|e| e.to_string())?;
    let payload: cindy::secret::SealedPayload =
        postcard::from_bytes(&plaintext).map_err(|e| e.to_string())?;
    postcard::from_bytes(&payload.value).map_err(|e| e.to_string())
}

/// A vault key from a key file's bytes.
pub fn vault_key(bytes: &[u8]) -> cindy::secret::crypto::VaultKey {
    cindy::secret::crypto::VaultKey::new(bytes.try_into().expect("a 32-byte vault key"))
}

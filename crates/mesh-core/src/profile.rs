use crate::avatar::{prepare_avatar_bytes, prepare_avatar_from_file, AvatarData};
use crate::storage::{load_existing_identity, load_or_create_identity, MeshDb};
use crate::wire::{hex_encode, QUIC_PORT};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_PROFILE_NAME_LEN: usize = 48;
/// Base UDP port range for deterministic named-profile default QUIC ports (`41780..=42779`).
const PROFILE_PORT_BASE: u16 = 41780;
const PROFILE_PORT_SPAN: u16 = 1000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileMetadata {
    pub name: String,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub quic_port: Option<u16>,
    #[serde(default)]
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub name: String,
    pub is_default: bool,
    pub data_dir: String,
    pub node_id: Option<String>,
    pub alias: Option<String>,
    pub quic_port: Option<u16>,
    pub has_avatar: bool,
    pub avatar_hash: Option<String>,
    pub avatar_mime: Option<String>,
}

/// Validates a named profile slug: `[a-zA-Z0-9_-]{1,48}`.
pub fn validate_profile_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_PROFILE_NAME_LEN {
        bail!(
            "invalid profile name '{name}': must be 1..={MAX_PROFILE_NAME_LEN} characters matching [a-zA-Z0-9_-]"
        );
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("invalid profile name '{name}': only ASCII letters, digits, '_' and '-' are allowed");
    }
    Ok(())
}

/// Resolves the storage directory for an optional named profile.
/// When `profile` is `None`, returns `base_dir` untouched for 100% backwards compatibility.
/// When `profile` is `Some(name)`, returns `<base_dir>/profiles/<name>`.
pub fn resolve_profile_dir(base_dir: &Path, profile: Option<&str>) -> Result<PathBuf> {
    match profile {
        None => Ok(base_dir.to_path_buf()),
        Some(name) => {
            validate_profile_name(name)?;
            Ok(base_dir.join("profiles").join(name))
        }
    }
}

/// Computes a deterministic non-colliding default QUIC UDP port for a named profile.
pub fn default_profile_quic_port(name: &str) -> u16 {
    let hash = blake3::hash(name.as_bytes());
    let b = hash.as_bytes();
    let idx = u16::from_be_bytes([b[0], b[1]]) % PROFILE_PORT_SPAN;
    PROFILE_PORT_BASE + idx
}

/// Resolves the QUIC port to attempt binding for a profile directory.
/// Priority: explicit CLI override > saved `profile.json` port > deterministic port for named
/// profile > default `QUIC_PORT` (41777).
pub fn resolve_profile_quic_port(
    data_dir: &Path,
    profile_name: Option<&str>,
    explicit_port: Option<u16>,
) -> (u16, bool) {
    if let Some(p) = explicit_port {
        return (p, true);
    }
    if let Some(meta) = load_profile_metadata(data_dir) {
        if let Some(saved) = meta.quic_port {
            return (saved, false);
        }
    }
    if let Some(name) = profile_name {
        return (default_profile_quic_port(name), false);
    }
    (QUIC_PORT, false)
}

pub fn load_profile_metadata(data_dir: &Path) -> Option<ProfileMetadata> {
    let path = data_dir.join("profile.json");
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn save_profile_metadata(data_dir: &Path, meta: &ProfileMetadata) -> Result<()> {
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join("profile.json");
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(meta)?)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

/// Reads the persisted active named profile (used by GUI profile switcher).
/// Returns `None` when the default root profile is active.
pub fn get_active_profile(base_dir: &Path) -> Option<String> {
    let path = base_dir.join("active_profile.txt");
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    validate_profile_name(trimmed).ok()?;
    let dir = base_dir.join("profiles").join(trimmed);
    if dir.is_dir() {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Persists the active profile selection (or clears it to select the legacy root default).
/// Returns the resolved profile data directory.
pub fn set_active_profile(base_dir: &Path, profile: Option<&str>) -> Result<PathBuf> {
    fs::create_dir_all(base_dir)?;
    let marker = base_dir.join("active_profile.txt");
    match profile {
        None => {
            if marker.exists() {
                let _ = fs::remove_file(&marker);
            }
            Ok(base_dir.to_path_buf())
        }
        Some(name) => {
            validate_profile_name(name)?;
            let dir = base_dir.join("profiles").join(name);
            if !dir.is_dir() {
                bail!("profile '{name}' does not exist");
            }
            fs::write(&marker, name)?;
            Ok(dir)
        }
    }
}

/// Creates a new named profile under `<base_dir>/profiles/<name>/` with its own identity,
/// `mesh.db`, alias, optional saved QUIC port, and optional avatar.
pub fn create_profile(
    base_dir: &Path,
    name: &str,
    alias: Option<&str>,
    avatar_path: Option<&Path>,
    quic_port: Option<u16>,
) -> Result<ProfileSummary> {
    validate_profile_name(name)?;
    let dir = base_dir.join("profiles").join(name);
    if dir.join("identity.bin").exists() {
        bail!("profile '{name}' already exists at {}", dir.display());
    }
    fs::create_dir_all(&dir)?;

    let _identity = load_or_create_identity(&dir)?;
    let db = MeshDb::open(&dir)?;

    let resolved_alias = alias
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(name)
        .to_string();
    fs::write(dir.join("alias.txt"), &resolved_alias)?;

    let meta = ProfileMetadata {
        name: name.to_string(),
        alias: Some(resolved_alias),
        quic_port,
        created_at_ms: now_ms(),
    };
    save_profile_metadata(&dir, &meta)?;

    if let Some(av_path) = avatar_path {
        let avatar = prepare_avatar_from_file(av_path)?;
        db.set_own_avatar(&avatar)?;
    }

    inspect_profile_dir(&dir, name, false)
}

/// Lists all named profiles under `<base_dir>/profiles/` plus the legacy root profile if
/// `<base_dir>/identity.bin` exists.
pub fn list_profiles(base_dir: &Path) -> Result<Vec<ProfileSummary>> {
    let mut out = Vec::new();
    let profiles_root = base_dir.join("profiles");
    let mut named = Vec::new();

    if profiles_root.is_dir() {
        for entry in fs::read_dir(&profiles_root)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if validate_profile_name(&name).is_err() {
                continue;
            }
            if let Ok(summary) = inspect_profile_dir(&path, &name, false) {
                named.push(summary);
            }
        }
    }
    named.sort_by(|a, b| a.name.cmp(&b.name));

    let has_root = base_dir.join("identity.bin").exists() || base_dir.join("mesh.db").exists();
    if has_root {
        if let Ok(summary) = inspect_profile_dir(base_dir, "default", true) {
            out.push(summary);
        }
    }
    out.extend(named);
    Ok(out)
}

/// Inspects a named profile or, when `name` is `None`, the legacy root data directory.
pub fn show_profile(base_dir: &Path, name: Option<&str>) -> Result<ProfileSummary> {
    match name {
        Some(n) => {
            validate_profile_name(n)?;
            let dir = base_dir.join("profiles").join(n);
            if !dir.is_dir() {
                bail!("profile '{n}' does not exist");
            }
            inspect_profile_dir(&dir, n, false)
        }
        None => inspect_profile_dir(base_dir, "default", true),
    }
}

/// Ingests and saves an avatar from a file path into `data_dir/mesh.db` and `avatar.<ext>`.
pub fn set_profile_avatar_from_file(data_dir: &Path, avatar_path: &Path) -> Result<AvatarData> {
    let avatar = prepare_avatar_from_file(avatar_path)?;
    let db = MeshDb::open(data_dir)?;
    db.set_own_avatar(&avatar)?;
    Ok(avatar)
}

/// Ingests and saves an avatar from raw image bytes into `data_dir/mesh.db` and `avatar.<ext>`.
pub fn set_profile_avatar_bytes(data_dir: &Path, raw_bytes: &[u8]) -> Result<AvatarData> {
    let avatar = prepare_avatar_bytes(raw_bytes)?;
    let db = MeshDb::open(data_dir)?;
    db.set_own_avatar(&avatar)?;
    Ok(avatar)
}

/// Clears the profile's stored avatar from `data_dir/mesh.db` and disk.
pub fn clear_profile_avatar(data_dir: &Path) -> Result<()> {
    let db = MeshDb::open(data_dir)?;
    db.clear_own_avatar()
}

/// Deletes a named profile directory under `<base_dir>/profiles/<name>/`.
pub fn delete_profile(base_dir: &Path, name: &str) -> Result<()> {
    validate_profile_name(name)?;
    let dir = base_dir.join("profiles").join(name);
    if !dir.is_dir() {
        bail!("profile '{name}' does not exist");
    }

    // Refuse to delete a profile whose daemon socket is actively listening.
    #[cfg(unix)]
    {
        let sock = dir.join("aethermeshd.sock");
        if sock.exists() && std::os::unix::net::UnixStream::connect(&sock).is_ok() {
            bail!(
                "profile '{name}' has an active daemon listening at {}; stop it first",
                sock.display()
            );
        }
    }

    fs::remove_dir_all(&dir)?;
    if get_active_profile(base_dir).as_deref() == Some(name) {
        let _ = set_active_profile(base_dir, None);
    }
    Ok(())
}

fn inspect_profile_dir(dir: &Path, name: &str, is_default: bool) -> Result<ProfileSummary> {
    let node_id = load_existing_identity(dir)?.map(|id| hex_encode(&id.node_id()));
    let meta = load_profile_metadata(dir);
    let alias = fs::read_to_string(dir.join("alias.txt"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| meta.as_ref().and_then(|m| m.alias.clone()));

    let quic_port = meta.as_ref().and_then(|m| m.quic_port).or_else(|| {
        if is_default {
            Some(QUIC_PORT)
        } else {
            Some(default_profile_quic_port(name))
        }
    });

    let avatar = if dir.join("mesh.db").exists() {
        MeshDb::open(dir)?.get_own_avatar()?
    } else {
        None
    };

    Ok(ProfileSummary {
        name: name.to_string(),
        is_default,
        data_dir: dir.display().to_string(),
        node_id,
        alias,
        quic_port,
        has_avatar: avatar.is_some(),
        avatar_hash: avatar.as_ref().map(|a| a.avatar_hash.clone()),
        avatar_mime: avatar.as_ref().map(|a| a.mime_type.clone()),
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Rgb};
    use std::io::Cursor;

    fn sample_png() -> Vec<u8> {
        let img = ImageBuffer::from_fn(24, 24, |x, y| Rgb([x as u8 * 8, y as u8 * 8, 200]));
        let mut out = Cursor::new(Vec::new());
        img.write_to(&mut out, image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    #[test]
    fn validates_profile_slugs() {
        assert!(validate_profile_name("alpha").is_ok());
        assert!(validate_profile_name("node_01-west").is_ok());
        assert!(validate_profile_name(&"a".repeat(48)).is_ok());

        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name(&"a".repeat(49)).is_err());
        assert!(validate_profile_name("../escape").is_err());
        assert!(validate_profile_name("has space").is_err());
        assert!(validate_profile_name("bad/slash").is_err());
    }

    #[test]
    fn profile_crud_and_avatar_storage_roundtrip() {
        let base =
            std::env::temp_dir().join(format!("aethermesh-profile-test-{}", rand::random::<u64>()));
        let img_path = base.join("sample.png");
        fs::create_dir_all(&base).unwrap();
        fs::write(&img_path, sample_png()).unwrap();

        let alpha = create_profile(
            &base,
            "alpha",
            Some("Alpha Node"),
            Some(&img_path),
            Some(42001),
        )
        .unwrap();
        assert_eq!(alpha.name, "alpha");
        assert_eq!(alpha.alias.as_deref(), Some("Alpha Node"));
        assert_eq!(alpha.quic_port, Some(42001));
        assert!(alpha.node_id.is_some());
        assert!(alpha.has_avatar);
        assert!(alpha.avatar_hash.as_deref().is_some_and(|h| h.len() == 64));

        let beta = create_profile(&base, "beta", None, None, None).unwrap();
        assert_eq!(beta.name, "beta");
        assert_ne!(alpha.node_id, beta.node_id);
        assert!(!beta.has_avatar);

        let listed = list_profiles(&base).unwrap();
        let names: Vec<&str> = listed.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "beta"]);

        let shown = show_profile(&base, Some("alpha")).unwrap();
        assert_eq!(shown.avatar_hash, alpha.avatar_hash);

        // Clear avatar and verify
        let alpha_dir = resolve_profile_dir(&base, Some("alpha")).unwrap();
        clear_profile_avatar(&alpha_dir).unwrap();
        let cleared = show_profile(&base, Some("alpha")).unwrap();
        assert!(!cleared.has_avatar);
        assert!(cleared.avatar_hash.is_none());

        // Active profile switching
        let switched_dir = set_active_profile(&base, Some("beta")).unwrap();
        assert_eq!(
            switched_dir,
            resolve_profile_dir(&base, Some("beta")).unwrap()
        );
        assert_eq!(get_active_profile(&base).as_deref(), Some("beta"));

        // Delete profile
        delete_profile(&base, "beta").unwrap();
        assert!(show_profile(&base, Some("beta")).is_err());
        assert_eq!(get_active_profile(&base), None);

        let _ = fs::remove_dir_all(&base);
    }
}

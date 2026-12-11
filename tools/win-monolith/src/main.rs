#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use anyhow::{bail, Context, Result};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

const MAGIC: &[u8; 8] = b"AETHRSFX";

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();

    // Build-time packer mode: win-monolith --pack <stub.exe> <bundle.zip> <out.exe>
    if args.get(1).map(String::as_str) == Some("--pack") && args.len() == 5 {
        return pack(
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
        );
    }

    // Runtime self-extracting portable launcher mode
    let exe_path = env::current_exe()?;
    let (payload_offset, payload_len) = read_trailer(&exe_path)?;
    let hash_hex = hash_payload(&exe_path, payload_offset, payload_len)?;

    let cache_root = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir)
        .join("AetherMesh")
        .join("runtime")
        .join(&hash_hex[..16]);

    let target_exe = cache_root.join("aethermesh.exe");

    // AP-09: the cached tree is never trusted on the marker alone. A cached
    // executable is re-verified against the payload embedded in this launcher
    // on every launch; a tampered/missing exe forces a fresh extraction, and
    // a cache that still fails verification afterwards is never launched.
    if !verify_cached_exe(&exe_path, payload_offset, payload_len, &target_exe)? {
        extract_payload(&exe_path, payload_offset, payload_len, &cache_root)?;
        if !verify_cached_exe(&exe_path, payload_offset, payload_len, &target_exe)? {
            bail!("cached AetherMesh payload failed verification after re-extraction; refusing to launch");
        }
    }

    let status = Command::new(&target_exe)
        .current_dir(&cache_root)
        .args(&args[1..])
        .status()
        .with_context(|| format!("failed to launch {}", target_exe.display()))?;

    // AP-33: a child killed by a signal/exception has no exit code
    // (`status.code()` is `None`); that must not be reported as success.
    std::process::exit(exit_code_for_status(&status));
}

/// Maps a child [`std::process::ExitStatus`] to a launcher exit code.
/// `None` (terminated by signal/exception, no exit code) maps to 1, never 0.
fn exit_code_for_status(status: &std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

/// Verifies the cached `aethermesh.exe` against the payload embedded in this
/// launcher: the zip payload is read, the `aethermesh.exe` entry is hashed,
/// and the hash must match the cached file byte-for-byte. Returns `false`
/// (forcing re-extraction) when the cache is missing, unreadable, or the
/// entry/hash does not match — never trusts the `.ready` marker alone.
fn verify_cached_exe(
    exe_path: &Path,
    payload_offset: u64,
    payload_len: u64,
    target_exe: &Path,
) -> Result<bool> {
    let cached = match fs::read(target_exe) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(false),
    };
    let cached_hash = blake3::hash(&cached);
    let expected = match payload_exe_hash(exe_path, payload_offset, payload_len) {
        Ok(hash) => hash,
        Err(_) => return Ok(false),
    };
    Ok(cached_hash == expected)
}

/// BLAKE3 hash of the `aethermesh.exe` entry inside the embedded zip payload.
fn payload_exe_hash(
    exe_path: &Path,
    payload_offset: u64,
    payload_len: u64,
) -> Result<blake3::Hash> {
    let mut file = File::open(exe_path)?;
    file.seek(SeekFrom::Start(payload_offset))?;
    let mut payload_bytes = vec![0u8; payload_len as usize];
    file.read_exact(&mut payload_bytes)?;
    let mut archive = zip::ZipArchive::new(io::Cursor::new(payload_bytes))?;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let name = entry.name().to_string();
        if name == "aethermesh.exe" || name.ends_with("/aethermesh.exe") {
            let mut buf = Vec::with_capacity(entry.size() as usize);
            entry.read_to_end(&mut buf)?;
            return Ok(blake3::hash(&buf));
        }
    }
    bail!("payload zip contains no aethermesh.exe entry");
}

/// Acquires an exclusive extraction lock for `cache_root` (best-effort
/// cross-process mutex via an atomically-created lock file). If another
/// launcher already holds the lock, waits until the cache is ready and
/// verified, then returns `false` (caller should use the existing cache).
/// A lock older than 120 s is treated as stale (crashed holder) and stolen.
/// Returns `true` when this process owns the lock and must extract.
fn acquire_extract_lock(cache_root: &Path, marker: &Path) -> Result<bool> {
    let lock_path = cache_root.with_extension("lock");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                let _ = writeln!(f, "{}", std::process::id());
                return Ok(true);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if marker.exists() {
                    // Another launcher finished (or is finishing) extraction.
                    return Ok(false);
                }
                // Stale lock from a crashed launcher: steal it after 120 s.
                let stale = fs::metadata(&lock_path)
                    .and_then(|m| m.modified())
                    .map(|t| t.elapsed().map(|d| d.as_secs() > 120).unwrap_or(false))
                    .unwrap_or(false);
                if stale {
                    let _ = fs::remove_file(&lock_path);
                    continue;
                }
                if std::time::Instant::now() > deadline {
                    bail!("timed out waiting for another AetherMesh launcher to finish extracting");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn pack(stub: &Path, zip_path: &Path, out_path: &Path) -> Result<()> {
    let stub_bytes = fs::read(stub)?;
    let zip_bytes = fs::read(zip_path)?;
    let offset = stub_bytes.len() as u64;

    let mut out = File::create(out_path)?;
    out.write_all(&stub_bytes)?;
    out.write_all(&zip_bytes)?;
    out.write_all(&offset.to_le_bytes())?;
    out.write_all(MAGIC)?;
    out.flush()?;
    Ok(())
}

fn read_trailer(path: &Path) -> Result<(u64, u64)> {
    let mut file = File::open(path)?;
    let total_len = file.metadata()?.len();
    if total_len < 16 {
        bail!("corrupted monolithic binary");
    }

    file.seek(SeekFrom::End(-16))?;
    let mut footer = [0u8; 16];
    file.read_exact(&mut footer)?;
    if &footer[8..16] != MAGIC {
        bail!("missing AetherMesh SFX trailer");
    }

    let payload_offset = u64::from_le_bytes(footer[0..8].try_into()?);
    if payload_offset > total_len - 16 {
        bail!("invalid SFX payload offset");
    }
    let payload_len = total_len - 16 - payload_offset;
    Ok((payload_offset, payload_len))
}

fn hash_payload(path: &Path, payload_offset: u64, payload_len: u64) -> Result<String> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(payload_offset))?;
    let mut hasher = blake3::Hasher::new();
    let mut remaining = payload_len;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let to_read = remaining.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..to_read])?;
        hasher.update(&buf[..to_read]);
        remaining -= to_read as u64;
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn extract_payload(
    path: &Path,
    payload_offset: u64,
    payload_len: u64,
    cache_root: &Path,
) -> Result<()> {
    let marker = cache_root.join(".ready");
    // AP-09: serialize concurrent launches with a lock file and extract into
    // a per-process temp dir, so two launches can never `remove_dir_all` /
    // `rename` over each other on the same shared `<hash>.tmp` path.
    let own_lock = acquire_extract_lock(cache_root, &marker)?;
    if !own_lock {
        // Another launcher extracted (or is extracting) already; the caller
        // re-verifies the cache before executing.
        return Ok(());
    }
    let lock_path = cache_root.with_extension("lock");
    let result = extract_payload_locked(path, payload_offset, payload_len, cache_root);
    let _ = fs::remove_file(&lock_path);
    result
}

fn extract_payload_locked(
    path: &Path,
    payload_offset: u64,
    payload_len: u64,
    cache_root: &Path,
) -> Result<()> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(payload_offset))?;
    let mut payload_bytes = vec![0u8; payload_len as usize];
    file.read_exact(&mut payload_bytes)?;

    // Per-process temp dir: `<hash>-<pid>.tmp` — never shared with another launcher.
    let tmp_dir = cache_root.with_extension(format!("tmp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)?;

    let mut archive = zip::ZipArchive::new(io::Cursor::new(payload_bytes))?;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let Some(rel) = entry.enclosed_name() else {
            continue;
        };
        let out_path = tmp_dir.join(rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create(&out_path)?;
            io::copy(&mut entry, &mut out)?;
        }
    }
    File::create(tmp_dir.join(".ready"))?;
    // Atomic publish: try the rename first so a concurrently verified cache
    // is never deleted out from under another launcher. Only if the rename
    // fails because a cache already exists do we inspect it: keep the
    // winner's tree when it verifies against this payload, otherwise
    // replace it and retry the rename once.
    match fs::rename(&tmp_dir, cache_root) {
        Ok(()) => Ok(()),
        Err(_) if cache_root.exists() => {
            if verify_cached_exe(
                path,
                payload_offset,
                payload_len,
                &cache_root.join("aethermesh.exe"),
            )? {
                let _ = fs::remove_dir_all(&tmp_dir);
                Ok(())
            } else {
                let _ = fs::remove_dir_all(cache_root);
                fs::rename(&tmp_dir, cache_root)?;
                Ok(())
            }
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("win-monolith-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Builds a real zip (stored, no compression) containing one
    /// `aethermesh.exe` entry with the given bytes.
    fn make_payload_zip(dir: &Path, exe_bytes: &[u8]) -> PathBuf {
        let zip_path = dir.join("payload.zip");
        let file = File::create(&zip_path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file(
            "aethermesh.exe",
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored),
        )
        .unwrap();
        zip.write_all(exe_bytes).unwrap();
        zip.finish().unwrap();
        zip_path
    }

    #[test]
    fn pack_and_read_trailer_roundtrip() {
        let dir = test_dir("roundtrip");
        let stub = dir.join("stub.bin");
        let zip_file = dir.join("payload.zip");
        let out = dir.join("packed.exe");

        fs::write(&stub, b"MZ-FAKE-STUB-BYTES").unwrap();
        fs::write(&zip_file, b"PK\x03\x04FAKE-ZIP-DATA").unwrap();

        pack(&stub, &zip_file, &out).unwrap();
        let (offset, len) = read_trailer(&out).unwrap();
        assert_eq!(offset, 18);
        assert_eq!(len, 17);

        let hash = hash_payload(&out, offset, len).unwrap();
        assert_eq!(
            hash,
            blake3::hash(b"PK\x03\x04FAKE-ZIP-DATA").to_hex().as_str()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_cached_exe_fails_verification() {
        // AP-09: a tampered cached exe must NOT verify against the payload.
        let dir = test_dir("tamper");
        let exe_bytes = b"MZ-PRISTINE-EXE-BYTES";
        let zip_path = make_payload_zip(&dir, exe_bytes);
        let stub = dir.join("stub.bin");
        fs::write(&stub, b"MZ-FAKE-STUB").unwrap();
        let packed = dir.join("packed.exe");
        pack(&stub, &zip_path, &packed).unwrap();
        let (offset, len) = read_trailer(&packed).unwrap();

        let cache_root = dir.join("cache");
        extract_payload(&packed, offset, len, &cache_root).unwrap();
        assert!(cache_root.join(".ready").exists());
        // Untouched cache verifies.
        assert!(
            verify_cached_exe(&packed, offset, len, &cache_root.join("aethermesh.exe")).unwrap()
        );
        // Tamper with the cached exe: verification must now fail.
        fs::write(cache_root.join("aethermesh.exe"), b"MZ-TAMPERED-EXE").unwrap();
        assert!(
            !verify_cached_exe(&packed, offset, len, &cache_root.join("aethermesh.exe")).unwrap()
        );
        // Re-extraction restores the pristine exe and verification passes again.
        extract_payload(&packed, offset, len, &cache_root).unwrap();
        assert!(
            verify_cached_exe(&packed, offset, len, &cache_root.join("aethermesh.exe")).unwrap()
        );
        assert_eq!(
            fs::read(cache_root.join("aethermesh.exe")).unwrap(),
            exe_bytes
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn killed_child_maps_to_nonzero_exit() {
        // AP-33: a child terminated by a signal has `status.code() == None`
        // and must map to a non-zero launcher exit code, never 0.
        let mut child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep binary required for this test");
        child.kill().expect("kill child");
        let status = child.wait().expect("wait child");
        assert_eq!(status.code(), None);
        assert_ne!(exit_code_for_status(&status), 0);
        assert_eq!(exit_code_for_status(&status), 1);
    }
}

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
    let marker = cache_root.join(".ready");

    if !marker.exists() {
        extract_payload(&exe_path, payload_offset, payload_len, &cache_root)?;
    }

    let status = Command::new(&target_exe)
        .current_dir(&cache_root)
        .args(&args[1..])
        .status()
        .with_context(|| format!("failed to launch {}", target_exe.display()))?;

    std::process::exit(status.code().unwrap_or(0));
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
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(payload_offset))?;
    let mut payload_bytes = vec![0u8; payload_len as usize];
    file.read_exact(&mut payload_bytes)?;

    let tmp_dir = cache_root.with_extension("tmp");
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
    let _ = fs::remove_dir_all(cache_root);
    fs::rename(&tmp_dir, cache_root)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_and_read_trailer_roundtrip() {
        let dir = env::temp_dir().join(format!("win-monolith-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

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
}

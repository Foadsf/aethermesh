use crate::wire::hex_encode;
use anyhow::{bail, Result};
use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard wire cap for avatar payloads exchanged between peers (64 KiB).
pub const MAX_AVATAR_WIRE_BYTES: usize = 64 * 1024;
/// Target size when automatically resizing/compressing larger local avatars (48 KiB).
pub const TARGET_AVATAR_BYTES: usize = 48 * 1024;
/// Sanity upper bound on raw input avatar files before decoding (20 MiB).
pub const MAX_AVATAR_INPUT_BYTES: usize = 20 * 1024 * 1024;
/// Maximum avatar dimension (width & height) after automatic thumbnailing.
pub const MAX_AVATAR_DIM: u32 = 192;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AvatarData {
    /// Lowercase 64-character SHA-256 hex digest of `data`.
    pub avatar_hash: String,
    /// Canonical MIME type: `"image/png"`, `"image/jpeg"`, or `"image/webp"`.
    pub mime_type: String,
    /// Encoded image bytes (<= `MAX_AVATAR_WIRE_BYTES`).
    pub data: Vec<u8>,
    /// Unix timestamp in milliseconds when stored/updated.
    pub updated_at_ms: u64,
}

/// Detects PNG, JPEG, or WebP from magic bytes.
pub fn detect_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some("image/png");
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some("image/jpeg");
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

/// Maps a supported avatar MIME type to a canonical file extension.
pub fn extension_for_mime(mime_type: &str) -> &'static str {
    match mime_type {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        _ => "bin",
    }
}

/// Computes lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

/// Loads, validates, and (if needed) resizes/compresses an avatar image from a local file path.
pub fn prepare_avatar_from_file(path: &Path) -> Result<AvatarData> {
    let meta = std::fs::metadata(path)?;
    if meta.len() as usize > MAX_AVATAR_INPUT_BYTES {
        bail!(
            "avatar file exceeds maximum input size ({} MiB)",
            MAX_AVATAR_INPUT_BYTES / (1024 * 1024)
        );
    }
    let raw = std::fs::read(path)?;
    prepare_avatar_bytes(&raw)
}

/// Validates PNG/JPEG/WebP input bytes and ensures the result fits cleanly inside the wire budget.
/// Small valid images (<= 48 KiB and <= 512x512) are preserved verbatim (keeping PNG/WebP alpha);
/// larger images are center-cropped, downscaled, and JPEG-compressed to <= 48 KiB.
pub fn prepare_avatar_bytes(raw: &[u8]) -> Result<AvatarData> {
    if raw.is_empty() {
        bail!("avatar image is empty");
    }
    if raw.len() > MAX_AVATAR_INPUT_BYTES {
        bail!(
            "avatar image exceeds maximum input size ({} MiB)",
            MAX_AVATAR_INPUT_BYTES / (1024 * 1024)
        );
    }
    let detected_mime = detect_image_mime(raw).ok_or_else(|| {
        anyhow::anyhow!("unsupported avatar format (expected PNG, JPEG, or WebP)")
    })?;

    let decoded = image::load_from_memory(raw)
        .map_err(|e| anyhow::anyhow!("failed to decode avatar image: {e}"))?;
    let (w, h) = (decoded.width(), decoded.height());
    if w == 0 || h == 0 {
        bail!("avatar image has zero dimensions");
    }

    let (final_mime, final_bytes) = if raw.len() <= TARGET_AVATAR_BYTES && w <= 512 && h <= 512 {
        (detected_mime.to_string(), raw.to_vec())
    } else {
        let side = w.min(h);
        let x = (w - side) / 2;
        let y = (h - side) / 2;
        let cropped = decoded.crop_imm(x, y, side, side);

        let mut best: Option<Vec<u8>> = None;
        for &(dim, quality) in &[
            (MAX_AVATAR_DIM, 82u8),
            (MAX_AVATAR_DIM, 70),
            (160, 62),
            (128, 55),
            (96, 48),
            (64, 42),
        ] {
            let target_dim = side.min(dim);
            let resized = cropped
                .resize_exact(target_dim, target_dim, FilterType::Triangle)
                .to_rgb8();
            let mut buf = Vec::new();
            let mut enc = JpegEncoder::new_with_quality(&mut buf, quality);
            enc.encode_image(&resized)
                .map_err(|e| anyhow::anyhow!("failed to compress avatar JPEG: {e}"))?;
            if buf.len() <= TARGET_AVATAR_BYTES {
                best = Some(buf);
                break;
            }
            if best.as_ref().is_none_or(|prev| buf.len() < prev.len()) {
                best = Some(buf);
            }
        }
        let compressed = best.ok_or_else(|| anyhow::anyhow!("could not encode avatar"))?;
        if compressed.len() > MAX_AVATAR_WIRE_BYTES {
            bail!(
                "compressed avatar still exceeds wire limit ({} > {} bytes)",
                compressed.len(),
                MAX_AVATAR_WIRE_BYTES
            );
        }
        ("image/jpeg".to_string(), compressed)
    };

    let avatar_hash = sha256_hex(&final_bytes);
    Ok(AvatarData {
        avatar_hash,
        mime_type: final_mime,
        data: final_bytes,
        updated_at_ms: now_ms(),
    })
}

/// Validates an avatar received over the wire from a remote peer.
pub fn validate_wire_avatar(
    mime_type: &str,
    data: &[u8],
    expected_hash: Option<&str>,
) -> Result<AvatarData> {
    if data.is_empty() {
        bail!("received empty avatar payload");
    }
    if data.len() > MAX_AVATAR_WIRE_BYTES {
        bail!(
            "received avatar exceeds wire budget ({} > {} bytes)",
            data.len(),
            MAX_AVATAR_WIRE_BYTES
        );
    }
    let detected = detect_image_mime(data)
        .ok_or_else(|| anyhow::anyhow!("received avatar has unsupported format"))?;
    if detected != mime_type {
        bail!("avatar MIME mismatch: claimed '{mime_type}', detected '{detected}'");
    }
    // Verify image actually parses cleanly so malformed payloads never reach UI decoders.
    let img = image::load_from_memory(data)
        .map_err(|e| anyhow::anyhow!("received avatar failed image decode: {e}"))?;
    if img.width() == 0 || img.height() == 0 {
        bail!("received avatar has zero dimensions");
    }

    let computed = sha256_hex(data);
    if let Some(expected) = expected_hash {
        if !computed.eq_ignore_ascii_case(expected) {
            bail!(
                "avatar SHA-256 mismatch: expected {}, got {}",
                expected,
                computed
            );
        }
    }

    Ok(AvatarData {
        avatar_hash: computed,
        mime_type: detected.to_string(),
        data: data.to_vec(),
        updated_at_ms: now_ms(),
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

    fn make_png(w: u32, h: u32) -> Vec<u8> {
        let img = ImageBuffer::from_fn(w, h, |x, y| {
            Rgb([(x % 255) as u8, (y % 255) as u8, ((x + y) % 255) as u8])
        });
        let mut out = Cursor::new(Vec::new());
        img.write_to(&mut out, image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    #[test]
    fn small_png_is_preserved_and_hashed() {
        let raw = make_png(32, 32);
        assert!(raw.len() < TARGET_AVATAR_BYTES);
        let prepared = prepare_avatar_bytes(&raw).unwrap();
        assert_eq!(prepared.mime_type, "image/png");
        assert_eq!(prepared.data, raw);
        assert_eq!(prepared.avatar_hash, sha256_hex(&raw));
        assert_eq!(prepared.avatar_hash.len(), 64);

        let validated = validate_wire_avatar(
            &prepared.mime_type,
            &prepared.data,
            Some(&prepared.avatar_hash),
        )
        .unwrap();
        assert_eq!(validated.avatar_hash, prepared.avatar_hash);
    }

    #[test]
    fn large_image_is_compressed_under_wire_budget() {
        // High-entropy image > 48 KiB as PNG
        let img = ImageBuffer::from_fn(640, 480, |x, y| {
            let v = ((x.wrapping_mul(37) ^ y.wrapping_mul(91)) & 0xFF) as u8;
            Rgb([v, v.wrapping_mul(3), v.wrapping_add(77)])
        });
        let mut out = Cursor::new(Vec::new());
        img.write_to(&mut out, image::ImageFormat::Png).unwrap();
        let raw = out.into_inner();
        assert!(raw.len() > TARGET_AVATAR_BYTES);

        let prepared = prepare_avatar_bytes(&raw).unwrap();
        assert_eq!(prepared.mime_type, "image/jpeg");
        assert!(prepared.data.len() <= TARGET_AVATAR_BYTES);
        assert!(prepared.data.len() <= MAX_AVATAR_WIRE_BYTES);
    }

    #[test]
    fn rejects_invalid_format_and_hash_mismatch() {
        assert!(prepare_avatar_bytes(b"not an image").is_err());
        let raw = make_png(16, 16);
        assert!(validate_wire_avatar("image/jpeg", &raw, None).is_err());
        assert!(validate_wire_avatar("image/png", &raw, Some(&"0".repeat(64))).is_err());
    }
}

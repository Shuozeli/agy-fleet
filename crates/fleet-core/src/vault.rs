use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::auth::constant_time_eq;
use crate::{CoreError, Result};

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_MAX_ASSET_BYTES: usize = 50 * 1024 * 1024; // 50 MiB

#[derive(Debug, Clone, Serialize)]
pub struct VaultWriteMeta {
    pub asset_id: String,
    pub job_id: Option<String>,
    pub worker_id: String,
    pub employee_email: String,
    pub game_project: String,
    pub conversation_id: Option<String>,
    pub prompt_excerpt: String,
    pub tool_args_json: String,
    pub filename: String,
    pub mime_type: String,
}

#[derive(Debug, Clone)]
pub struct StoredFile {
    pub sha256: String,
    pub rel_path: String,
    pub mime_type: String,
    pub byte_size: i64,
    pub width: Option<i32>,
    pub height: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct LocalVault {
    assets_root: PathBuf,
    tmp_root: PathBuf,
    hmac_secret: Vec<u8>,
    max_asset_bytes: usize,
}

impl LocalVault {
    pub fn open(data_dir: impl AsRef<Path>, hmac_secret: impl Into<Vec<u8>>) -> Result<Self> {
        let data_dir = data_dir.as_ref();
        let assets_root = data_dir.join("assets");
        let tmp_root = assets_root.join(".tmp");
        fs::create_dir_all(&tmp_root)?;
        Ok(Self {
            assets_root,
            tmp_root,
            hmac_secret: hmac_secret.into(),
            max_asset_bytes: DEFAULT_MAX_ASSET_BYTES,
        })
    }

    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_asset_bytes = max_bytes;
        self
    }

    pub fn assets_root(&self) -> &Path {
        &self.assets_root
    }

    /// Atomically writes `bytes` to `<data_dir>/assets/<project>/<YYYY>/<MM>/<employee>/<asset_id>_<sha256_12>.<ext>`
    /// along with a read-only `.audit.json` sidecar.
    pub fn store_bytes(
        &self,
        meta: &VaultWriteMeta,
        bytes: &[u8],
        expected_sha256: Option<&str>,
    ) -> Result<StoredFile> {
        if bytes.is_empty() {
            return Err(CoreError::InvalidArgument(
                "cannot store empty artifact".to_string(),
            ));
        }
        if bytes.len() > self.max_asset_bytes {
            return Err(CoreError::PolicyViolation(format!(
                "artifact size {} exceeds max allowed {} bytes",
                bytes.len(),
                self.max_asset_bytes
            )));
        }

        let actual_sha = sha256_hex(bytes);
        if let Some(expected) = expected_sha256 {
            let exp_clean = expected.trim().to_ascii_lowercase();
            if !exp_clean.is_empty() && exp_clean != actual_sha {
                return Err(CoreError::ChecksumMismatch {
                    expected: exp_clean,
                    actual: actual_sha,
                });
            }
        }

        let detected = inspect_image_metadata(bytes);
        let mime_type = detected
            .mime_type
            .map(|s| s.to_string())
            .or_else(|| {
                let m = meta.mime_type.trim();
                if m.is_empty() {
                    None
                } else {
                    Some(m.to_string())
                }
            })
            .unwrap_or_else(|| mime_from_filename(&meta.filename).to_string());

        let ext = ext_for_mime_or_filename(&mime_type, &meta.filename);
        let project_seg = sanitize_segment(&meta.game_project, "unassigned");
        let employee_seg = sanitize_segment(
            meta.employee_email
                .split('@')
                .next()
                .unwrap_or(&meta.employee_email),
            "unknown",
        );
        let asset_seg = sanitize_segment(&meta.asset_id, "asset");
        let short_sha = &actual_sha[..12];

        let now = Utc::now();
        let year = now.format("%Y").to_string();
        let month = now.format("%m").to_string();

        let rel_dir = PathBuf::from(&project_seg)
            .join(&year)
            .join(&month)
            .join(&employee_seg);
        let final_dir = self.assets_root.join(&rel_dir);
        fs::create_dir_all(&final_dir)?;

        let file_name = format!("{asset_seg}_{short_sha}.{ext}");
        let rel_path_buf = rel_dir.join(&file_name);
        let final_path = self.assets_root.join(&rel_path_buf);

        self.write_file_atomic(&final_path, bytes, true)?;

        // Write immutable sidecar audit JSON next to the image.
        let sidecar_name = format!("{asset_seg}_{short_sha}.audit.json");
        let sidecar_path = final_dir.join(sidecar_name);
        let sidecar_payload = serde_json::json!({
            "asset_id": meta.asset_id,
            "job_id": meta.job_id,
            "worker_id": meta.worker_id,
            "employee_email": meta.employee_email,
            "game_project": meta.game_project,
            "conversation_id": meta.conversation_id,
            "prompt_excerpt": meta.prompt_excerpt,
            "tool_args_json": meta.tool_args_json,
            "sha256": actual_sha,
            "mime_type": mime_type,
            "byte_size": bytes.len(),
            "width": detected.width,
            "height": detected.height,
            "stored_at": now.to_rfc3339(),
        });
        let sidecar_bytes = serde_json::to_vec_pretty(&sidecar_payload)?;
        self.write_file_atomic(&sidecar_path, &sidecar_bytes, true)?;

        Ok(StoredFile {
            sha256: actual_sha,
            rel_path: rel_path_buf.to_string_lossy().replace('\\', "/"),
            mime_type,
            byte_size: bytes.len() as i64,
            width: detected.width,
            height: detected.height,
        })
    }

    fn write_file_atomic(&self, final_path: &Path, bytes: &[u8], read_only: bool) -> Result<()> {
        fs::create_dir_all(&self.tmp_root)?;
        let tmp_name = format!("{}.tmp", uuid::Uuid::new_v4());
        let tmp_path = self.tmp_root.join(tmp_name);

        let write_result = (|| -> Result<()> {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);

            if read_only {
                set_read_only(&tmp_path)?;
            }
            fs::rename(&tmp_path, final_path)?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    /// Resolves `rel_path` safely under `assets_root`, blocking any path traversal attempts.
    pub fn resolve_safe_path(&self, rel_path: &str) -> Result<PathBuf> {
        let p = Path::new(rel_path);
        if p.is_absolute() {
            return Err(CoreError::PermissionDenied(
                "absolute paths are forbidden in vault lookup".to_string(),
            ));
        }
        let mut clean = PathBuf::new();
        for comp in p.components() {
            match comp {
                Component::Normal(seg) => {
                    if seg == ".tmp" {
                        return Err(CoreError::PermissionDenied(
                            "access to .tmp staging dir is forbidden".to_string(),
                        ));
                    }
                    clean.push(seg);
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(CoreError::PermissionDenied(
                        "path traversal attempt blocked".to_string(),
                    ));
                }
            }
        }
        if clean.as_os_str().is_empty() {
            return Err(CoreError::InvalidArgument("empty vault path".to_string()));
        }
        Ok(self.assets_root.join(clean))
    }

    pub fn read_asset_bytes(&self, rel_path: &str) -> Result<Vec<u8>> {
        let path = self.resolve_safe_path(rel_path)?;
        if !path.exists() {
            return Err(CoreError::NotFound(format!(
                "vault file not found: {rel_path}"
            )));
        }
        Ok(fs::read(path)?)
    }

    pub fn open_asset_file(&self, rel_path: &str) -> Result<File> {
        let path = self.resolve_safe_path(rel_path)?;
        if !path.exists() {
            return Err(CoreError::NotFound(format!(
                "vault file not found: {rel_path}"
            )));
        }
        Ok(File::open(path)?)
    }

    /// Computes an HMAC-SHA256 hex signature for `(asset_id, exp)`.
    pub fn compute_signature(&self, asset_id: &str, exp_unix: i64) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.hmac_secret).expect("HMAC accepts keys of any size");
        mac.update(asset_id.as_bytes());
        mac.update(b":");
        mac.update(exp_unix.to_string().as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    /// Produces a short-lived signed HTTP URL: `<base_url>/files/<asset_id>?exp=<unix>&sig=<hex>`.
    pub fn sign_download_url(&self, base_url: &str, asset_id: &str, ttl_secs: i64) -> String {
        let exp = Utc::now().timestamp() + ttl_secs.max(1);
        let sig = self.compute_signature(asset_id, exp);
        let base = base_url.trim_end_matches('/');
        format!("{base}/files/{asset_id}?exp={exp}&sig={sig}")
    }

    pub fn verify_download_signature(
        &self,
        asset_id: &str,
        exp_unix: i64,
        sig_hex: &str,
        now_unix: i64,
    ) -> bool {
        if exp_unix < now_unix {
            return false;
        }
        let expected = self.compute_signature(asset_id, exp_unix);
        constant_time_eq(
            expected.as_bytes(),
            sig_hex.trim().to_ascii_lowercase().as_bytes(),
        )
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn sanitize_segment(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if ch == ' ' || ch == '.' {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

#[cfg(unix)]
fn set_read_only(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o444))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_read_only(path: &Path) -> Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_readonly(true);
    fs::set_permissions(path, perms)?;
    Ok(())
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ImageMeta {
    pub mime_type: Option<&'static str>,
    pub width: Option<i32>,
    pub height: Option<i32>,
}

/// Pure-Rust PNG/JPEG/WebP header inspector (no native C image libs required).
pub fn inspect_image_metadata(bytes: &[u8]) -> ImageMeta {
    // PNG: 8-byte signature + IHDR chunk (width u32 BE at 16..20, height u32 BE at 20..24)
    if bytes.len() >= 24 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as i32;
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]) as i32;
        return ImageMeta {
            mime_type: Some("image/png"),
            width: Some(w),
            height: Some(h),
        };
    }

    // JPEG: SOI (FF D8) + scan markers for SOF0..SOF3
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut i = 2;
        while i + 9 < bytes.len() {
            if bytes[i] != 0xFF {
                break;
            }
            let marker = bytes[i + 1];
            // Standalone markers without length
            if marker == 0xD9 || marker == 0xDA {
                break;
            }
            if marker == 0x00 || (0xD0..=0xD8).contains(&marker) {
                i += 2;
                continue;
            }
            if i + 4 > bytes.len() {
                break;
            }
            let seg_len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
            if seg_len < 2 || i + 2 + seg_len > bytes.len() {
                break;
            }
            if matches!(marker, 0xC0..=0xC3) && i + 9 <= bytes.len() {
                let h = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as i32;
                let w = u16::from_be_bytes([bytes[i + 7], bytes[i + 8]]) as i32;
                return ImageMeta {
                    mime_type: Some("image/jpeg"),
                    width: Some(w),
                    height: Some(h),
                };
            }
            i += 2 + seg_len;
        }
        return ImageMeta {
            mime_type: Some("image/jpeg"),
            width: None,
            height: None,
        };
    }

    // WebP: RIFF....WEBP + VP8X / VP8 / VP8L
    if bytes.len() >= 30 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        if &bytes[12..16] == b"VP8X" {
            let w = (1 + u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0])) as i32;
            let h = (1 + u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0])) as i32;
            return ImageMeta {
                mime_type: Some("image/webp"),
                width: Some(w),
                height: Some(h),
            };
        }
        return ImageMeta {
            mime_type: Some("image/webp"),
            width: None,
            height: None,
        };
    }

    ImageMeta::default()
}

fn mime_from_filename(filename: &str) -> &'static str {
    let lc = filename.to_ascii_lowercase();
    if lc.ends_with(".png") {
        "image/png"
    } else if lc.ends_with(".jpg") || lc.ends_with(".jpeg") {
        "image/jpeg"
    } else if lc.ends_with(".webp") {
        "image/webp"
    } else {
        "application/octet-stream"
    }
}

fn ext_for_mime_or_filename(mime: &str, filename: &str) -> &'static str {
    match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        _ => {
            let lc = filename.to_ascii_lowercase();
            if lc.ends_with(".png") {
                "png"
            } else if lc.ends_with(".jpg") || lc.ends_with(".jpeg") {
                "jpg"
            } else if lc.ends_with(".webp") {
                "webp"
            } else {
                "bin"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_png_64x32() -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        buf.extend_from_slice(&13u32.to_be_bytes());
        buf.extend_from_slice(b"IHDR");
        buf.extend_from_slice(&64u32.to_be_bytes());
        buf.extend_from_slice(&32u32.to_be_bytes());
        buf.extend_from_slice(&[8, 6, 0, 0, 0]);
        buf.extend_from_slice(&[0, 0, 0, 0]); // dummy CRC for header parser test
        buf
    }

    #[test]
    fn stores_verifies_and_reads_atomic_png_with_sidecar() {
        let tmp = TempDir::new().unwrap();
        let vault = LocalVault::open(tmp.path(), b"vault-hmac-secret".to_vec()).unwrap();
        let png = sample_png_64x32();
        let expected_sha = sha256_hex(&png);

        let meta = VaultWriteMeta {
            asset_id: "asset-001".into(),
            job_id: Some("job-001".into()),
            worker_id: "agy-worker-alice".into(),
            employee_email: "alice@studio.example.com".into(),
            game_project: "Project Aurora!".into(),
            conversation_id: Some("conv-99".into()),
            prompt_excerpt: "cyberpunk sword icon".into(),
            tool_args_json: "{}".into(),
            filename: "sword.png".into(),
            mime_type: "image/png".into(),
        };

        let stored = vault
            .store_bytes(&meta, &png, Some(&expected_sha))
            .expect("store ok");
        assert_eq!(stored.sha256, expected_sha);
        assert_eq!(stored.mime_type, "image/png");
        assert_eq!(stored.width, Some(64));
        assert_eq!(stored.height, Some(32));
        assert!(stored.rel_path.starts_with("project_aurora/"));
        assert!(stored.rel_path.ends_with(".png"));

        let read_back = vault.read_asset_bytes(&stored.rel_path).unwrap();
        assert_eq!(read_back, png);

        // Verify sidecar exists
        let full = vault.resolve_safe_path(&stored.rel_path).unwrap();
        let sidecar = full.with_extension("audit.json");
        assert!(sidecar.exists());
    }

    #[test]
    fn rejects_checksum_mismatch_and_path_traversal() {
        let tmp = TempDir::new().unwrap();
        let vault = LocalVault::open(tmp.path(), b"secret".to_vec()).unwrap();
        let png = sample_png_64x32();
        let meta = VaultWriteMeta {
            asset_id: "asset-bad".into(),
            job_id: None,
            worker_id: "w1".into(),
            employee_email: "alice@studio.example.com".into(),
            game_project: "aurora".into(),
            conversation_id: None,
            prompt_excerpt: "test".into(),
            tool_args_json: "{}".into(),
            filename: "a.png".into(),
            mime_type: "image/png".into(),
        };
        assert!(matches!(
            vault.store_bytes(&meta, &png, Some("0000000000")),
            Err(CoreError::ChecksumMismatch { .. })
        ));

        assert!(vault.resolve_safe_path("../fleet.db").is_err());
        assert!(vault.resolve_safe_path("/etc/passwd").is_err());
        assert!(vault.resolve_safe_path(".tmp/leak").is_err());
    }

    #[test]
    fn hmac_signed_urls_verify_and_expire() {
        let tmp = TempDir::new().unwrap();
        let vault = LocalVault::open(tmp.path(), b"hmac-key-123".to_vec()).unwrap();
        let now = Utc::now().timestamp();
        let exp = now + 120;
        let sig = vault.compute_signature("asset-xyz", exp);

        assert!(vault.verify_download_signature("asset-xyz", exp, &sig, now));
        assert!(!vault.verify_download_signature("asset-other", exp, &sig, now));
        assert!(!vault.verify_download_signature("asset-xyz", exp, &sig, exp + 1));
        assert!(!vault.verify_download_signature("asset-xyz", exp, "deadbeef", now));
    }

    #[test]
    fn inspects_jpeg_and_webp_dimensions_and_enforces_size_limits() {
        // Minimal JPEG SOI + SOF0 segment (height=120, width=240)
        let jpeg: Vec<u8> = vec![
            0xFF, 0xD8, // SOI
            0xFF, 0xC0, // SOF0
            0x00, 0x0B, // length = 11
            0x08, // precision
            0x00, 0x78, // height = 120
            0x00, 0xF0, // width = 240
            0x03, 0x01, 0x11, 0x00, // components
            0xFF, 0xD9, // EOI
        ];
        let jmeta = inspect_image_metadata(&jpeg);
        assert_eq!(jmeta.mime_type, Some("image/jpeg"));
        assert_eq!(jmeta.width, Some(240));
        assert_eq!(jmeta.height, Some(120));

        // Minimal WebP VP8X header (width=300 -> 299 LE24, height=150 -> 149 LE24)
        let mut webp = vec![0u8; 30];
        webp[0..4].copy_from_slice(b"RIFF");
        webp[8..12].copy_from_slice(b"WEBP");
        webp[12..16].copy_from_slice(b"VP8X");
        let w_m1 = (300u32 - 1).to_le_bytes();
        let h_m1 = (150u32 - 1).to_le_bytes();
        webp[24..27].copy_from_slice(&w_m1[0..3]);
        webp[27..30].copy_from_slice(&h_m1[0..3]);
        let wmeta = inspect_image_metadata(&webp);
        assert_eq!(wmeta.mime_type, Some("image/webp"));
        assert_eq!(wmeta.width, Some(300));
        assert_eq!(wmeta.height, Some(150));

        // Enforce empty and max-bytes limits
        let tmp = TempDir::new().unwrap();
        let vault = LocalVault::open(tmp.path(), b"k".to_vec())
            .unwrap()
            .with_max_bytes(10);
        let meta = VaultWriteMeta {
            asset_id: "a1".into(),
            job_id: None,
            worker_id: "w1".into(),
            employee_email: "alice@studio.example.com".into(),
            game_project: "aurora".into(),
            conversation_id: None,
            prompt_excerpt: "test".into(),
            tool_args_json: "{}".into(),
            filename: "a.png".into(),
            mime_type: "image/png".into(),
        };
        assert!(matches!(
            vault.store_bytes(&meta, &[], None),
            Err(CoreError::InvalidArgument(_))
        ));
        assert!(matches!(
            vault.store_bytes(&meta, &jpeg, None),
            Err(CoreError::PolicyViolation(_))
        ));
    }
}

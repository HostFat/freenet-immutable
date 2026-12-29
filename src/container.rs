use anyhow::{anyhow, bail, Context, Result};
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use ciborium::{de::from_reader, ser::into_writer};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use tar::{Archive, Builder};
use xz2::read::XzDecoder;
use xz2::write::XzEncoder;

pub const FROZEN_VERSION: u32 = u32::MAX;
pub const MAX_METADATA_SIZE: u64 = 1024;
/// Freenet node hard limit for contract state (50 MiB).
pub const MAX_STATE_SIZE: usize = 50 * 1024 * 1024;

/// Reproducibly compiled content-addressed immutable web container WASM.
pub const BUNDLED_IMMUTABLE_WASM: &[u8] = include_bytes!("../prebuilt/immutable_web_container.wasm");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebContainerMetadata {
    pub version: u32,
    pub signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImmutableWebMetadata {
    pub immutable: bool,
    pub format: u32,
}

#[derive(Debug, Clone)]
pub enum ContainerMetadata {
    Signed(WebContainerMetadata),
    Immutable(ImmutableWebMetadata),
    Unknown,
}

#[derive(Debug, Clone)]
pub struct ParsedWebState {
    pub metadata: WebContainerMetadata,
    pub webapp_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ParsedAnyWebState {
    pub metadata: ContainerMetadata,
    pub metadata_len: usize,
    pub webapp_bytes: Vec<u8>,
    pub raw_state_len: usize,
    pub state_blake3: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct ArchiveSummary {
    pub file_count: usize,
    pub has_index_html: bool,
    pub blake3_hex: String,
    pub compressed_len: usize,
    pub referenced_containers: Vec<String>,
}

impl ParsedWebState {
    pub fn is_frozen(&self) -> bool {
        self.metadata.version == FROZEN_VERSION
    }

    pub fn verify_signature(&self, verifying_key: &VerifyingKey) -> Result<()> {
        let message = signing_message(self.metadata.version, &self.webapp_bytes);
        verifying_key
            .verify_strict(&message, &self.metadata.signature)
            .map_err(|e| anyhow!("Ed25519 signature verification failed: {e}"))
    }
}

pub fn signing_message(version: u32, webapp_bytes: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(4 + webapp_bytes.len());
    message.extend_from_slice(&version.to_be_bytes());
    message.extend_from_slice(webapp_bytes);
    message
}

pub fn parse_state(bytes: &[u8]) -> Result<ParsedWebState> {
    let any = parse_any_state(bytes)?;
    match any.metadata {
        ContainerMetadata::Signed(metadata) => Ok(ParsedWebState {
            metadata,
            webapp_bytes: any.webapp_bytes,
        }),
        ContainerMetadata::Immutable(_) => {
            bail!("State is an immutable content-addressed web container, not an Ed25519-signed site")
        }
        ContainerMetadata::Unknown => {
            bail!("Failed to decode CBOR WebContainerMetadata (unrecognized metadata format)")
        }
    }
}

pub fn parse_any_state(bytes: &[u8]) -> Result<ParsedAnyWebState> {
    let mut cursor = Cursor::new(bytes);

    let metadata_size = cursor
        .read_u64::<BigEndian>()
        .context("Failed to read metadata length (u64 BE)")?;
    if metadata_size > MAX_METADATA_SIZE {
        bail!(
            "Metadata size {} exceeds maximum allowed {} bytes",
            metadata_size,
            MAX_METADATA_SIZE
        );
    }

    let mut metadata_bytes = vec![0u8; metadata_size as usize];
    cursor
        .read_exact(&mut metadata_bytes)
        .context("Failed to read metadata bytes")?;

    let metadata = if let Ok(signed) = from_reader::<WebContainerMetadata, _>(&metadata_bytes[..]) {
        ContainerMetadata::Signed(signed)
    } else if let Ok(imm) = from_reader::<ImmutableWebMetadata, _>(&metadata_bytes[..]) {
        if imm.immutable && imm.format == 1 {
            ContainerMetadata::Immutable(imm)
        } else {
            ContainerMetadata::Unknown
        }
    } else {
        ContainerMetadata::Unknown
    };

    let web_size = cursor
        .read_u64::<BigEndian>()
        .context("Failed to read webapp archive length (u64 BE)")?;
    if web_size as usize > MAX_STATE_SIZE {
        bail!(
            "Web archive size {} exceeds Freenet 50 MiB limit ({} bytes)",
            web_size,
            MAX_STATE_SIZE
        );
    }

    let mut webapp_bytes = vec![0u8; web_size as usize];
    cursor
        .read_exact(&mut webapp_bytes)
        .context("Failed to read webapp archive bytes")?;

    if cursor.position() as usize != bytes.len() {
        bail!(
            "Unexpected trailing bytes in state: parsed {} of {} bytes",
            cursor.position(),
            bytes.len()
        );
    }

    let state_blake3 = *blake3::hash(bytes).as_bytes();

    Ok(ParsedAnyWebState {
        metadata,
        metadata_len: metadata_bytes.len(),
        webapp_bytes,
        raw_state_len: bytes.len(),
        state_blake3,
    })
}

/// Builds a content-addressed immutable web container state and returns `(state_bytes, blake3_hash)`.
pub fn build_immutable_state(webapp_bytes: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    if webapp_bytes.is_empty() {
        bail!("Webapp archive cannot be empty");
    }

    let metadata = ImmutableWebMetadata {
        immutable: true,
        format: 1,
    };
    let mut metadata_bytes = Vec::new();
    into_writer(&metadata, &mut metadata_bytes)
        .map_err(|e| anyhow!("Failed to encode immutable CBOR metadata: {e}"))?;

    let total_len = 8 + metadata_bytes.len() + 8 + webapp_bytes.len();
    if total_len > MAX_STATE_SIZE {
        bail!(
            "Total state size {} bytes exceeds Freenet 50 MiB limit ({} bytes)",
            total_len,
            MAX_STATE_SIZE
        );
    }

    let mut state = Vec::with_capacity(total_len);
    state.write_u64::<BigEndian>(metadata_bytes.len() as u64)?;
    state.extend_from_slice(&metadata_bytes);
    state.write_u64::<BigEndian>(webapp_bytes.len() as u64)?;
    state.extend_from_slice(webapp_bytes);

    let hash = *blake3::hash(&state).as_bytes();
    Ok((state, hash))
}

/// Derives `(contract_instance_id_base58, code_hash_base58)` identically to `freenet-stdlib`.
pub fn derive_contract_id(wasm_bytes: &[u8], params: &[u8]) -> (String, String) {
    let code_hash = blake3::hash(wasm_bytes);
    let mut hasher = blake3::Hasher::new();
    hasher.update(code_hash.as_bytes());
    hasher.update(params);
    let instance_id = hasher.finalize();

    let id_b58 = bs58::encode(instance_id.as_bytes())
        .with_alphabet(bs58::Alphabet::BITCOIN)
        .into_string();
    let code_b58 = bs58::encode(code_hash.as_bytes())
        .with_alphabet(bs58::Alphabet::BITCOIN)
        .into_string();
    (id_b58, code_b58)
}

fn is_b58_char(b: u8) -> bool {
    matches!(
        b,
        b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
    )
}

fn is_web_text_file(rel_unix: &str) -> bool {
    let lower = rel_unix.to_ascii_lowercase();
    lower.ends_with(".html")
        || lower.ends_with(".htm")
        || lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".css")
}

/// Extracts unique Base58 Contract IDs referenced via `/v<N>/contract/web/<ID>` in text assets.
pub fn extract_referenced_web_containers(text: &str, out: &mut BTreeSet<String>) {
    const MARKER: &str = "/contract/web/";
    let bytes = text.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel_idx) = text[search_from..].find(MARKER) {
        let marker_idx = search_from + rel_idx;
        let id_start = marker_idx + MARKER.len();
        let mut id_end = id_start;
        while id_end < bytes.len() && is_b58_char(bytes[id_end]) {
            id_end += 1;
        }
        let id_len = id_end - id_start;
        // Base58-encoded 32-byte BLAKE3 ContractInstanceId is typically 43-44 chars (allow 32..=50)
        if (32..=50).contains(&id_len) {
            out.insert(text[id_start..id_end].to_string());
        }
        search_from = id_end.max(id_start);
    }
}

fn has_external_cdn_asset(rel_unix: &str, text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let is_css = rel_unix.to_ascii_lowercase().ends_with(".css");
    let is_html = {
        let l = rel_unix.to_ascii_lowercase();
        l.ends_with(".html") || l.ends_with(".htm")
    };
    if is_css || is_html {
        for pat in ["url(https://", "url('https://", "url(\"https://", "url(http://", "url('http://", "url(\"http://"] {
            if lower.contains(pat) {
                return true;
            }
        }
    }
    if is_html {
        // Check <script ... src="http(s)://..."> and <link ... href="http(s)://...">
        for tag in ["<script", "<link"] {
            let mut pos = 0usize;
            while let Some(idx) = lower[pos..].find(tag) {
                let start = pos + idx;
                let end = lower[start..].find('>').map(|e| start + e).unwrap_or(lower.len());
                let slice = &lower[start..end];
                if slice.contains("src=\"https://")
                    || slice.contains("src='https://")
                    || slice.contains("src=\"http://")
                    || slice.contains("src='http://")
                    || slice.contains("href=\"https://")
                    || slice.contains("href='https://")
                    || slice.contains("href=\"http://")
                    || slice.contains("href='http://")
                {
                    return true;
                }
                pos = end;
            }
        }
    }
    false
}

fn has_non_blob_worker(text: &str) -> bool {
    let mut pos = 0usize;
    while let Some(idx) = text[pos..].find("new Worker(") {
        let after = text[pos + idx + "new Worker(".len()..].trim_start();
        if after.starts_with('"') || after.starts_with('\'') || after.starts_with('`') {
            return true;
        }
        pos += idx + "new Worker(".len();
    }
    false
}

/// Scans a site directory for common immutability / Freenet-sandbox pitfalls before packing.
pub fn audit_site_directory(dir: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut files = Vec::new();
    if collect_files_sorted(dir, dir, &mut files).is_err() {
        return warnings;
    }

    let mut stale_files = Vec::new();
    let mut cdn_files = Vec::new();
    let mut localhost_files = Vec::new();
    let mut worker_files = Vec::new();
    let mut ref_containers = BTreeSet::new();

    for (abs_path, rel_unix) in &files {
        let fname = rel_unix.rsplit('/').next().unwrap_or(rel_unix);
        let lower_name = fname.to_ascii_lowercase();
        if matches!(
            lower_name.as_str(),
            "webapp-id.txt" | "version.txt" | "version.json"
        ) || lower_name.ends_with(".map")
        {
            stale_files.push(rel_unix.clone());
        }

        if is_web_text_file(rel_unix) {
            if let Ok(meta) = fs::metadata(abs_path) {
                if meta.len() > 4 * 1024 * 1024 {
                    continue;
                }
            }
            if let Ok(text) = fs::read_to_string(abs_path) {
                if has_external_cdn_asset(rel_unix, &text) {
                    cdn_files.push(rel_unix.clone());
                }
                if text.contains("http://127.0.0.1") || text.contains("http://localhost") {
                    localhost_files.push(rel_unix.clone());
                }
                if (rel_unix.to_ascii_lowercase().ends_with(".js")
                    || rel_unix.to_ascii_lowercase().ends_with(".mjs")
                    || rel_unix.to_ascii_lowercase().ends_with(".html"))
                    && has_non_blob_worker(&text)
                {
                    worker_files.push(rel_unix.clone());
                }
                extract_referenced_web_containers(&text, &mut ref_containers);
            }
        }
    }

    if !stale_files.is_empty() {
        warnings.push(format!(
            "Mutable deploy leftover file(s) found in directory ({}) — consider removing stale ID/version/sourcemap files before freezing or publishing immutable.",
            stale_files.join(", ")
        ));
    }
    if !cdn_files.is_empty() {
        warnings.push(format!(
            "External CDN/clearnet asset reference detected in {} — a truly immutable Freenet site should bundle all scripts/CSS/fonts locally (Zero-CDN).",
            cdn_files.join(", ")
        ));
    }
    if !localhost_files.is_empty() {
        warnings.push(format!(
            "Hardcoded http://127.0.0.1 or http://localhost found in {} — prefer relative paths (./... or /v1/contract/web/<ID>/).",
            localhost_files.join(", ")
        ));
    }
    if !worker_files.is_empty() {
        warnings.push(format!(
            "`new Worker(\"...\" )` found in {} — path-based Web Workers fail in Freenet's sandboxed iframe (origin: null); use a Blob Worker (URL.createObjectURL).",
            worker_files.join(", ")
        ));
    }
    if !ref_containers.is_empty() {
        let ids: Vec<String> = ref_containers.into_iter().collect();
        warnings.push(format!(
            "References {} web container ID(s) ({}) — ensure none hardcode this site's own ID, and verify any child code/WASM containers are also immutable.",
            ids.len(),
            ids.join(", ")
        ));
    }

    warnings
}

pub fn build_signed_state(
    version: u32,
    webapp_bytes: &[u8],
    signing_key: &SigningKey,
) -> Result<Vec<u8>> {
    if version == 0 {
        bail!("Version 0 is rejected by WebContainerContract");
    }

    let message = signing_message(version, webapp_bytes);
    let signature = signing_key.sign(&message);

    // Preflight signature check before emitting state
    signing_key
        .verifying_key()
        .verify_strict(&message, &signature)
        .map_err(|e| anyhow!("Preflight signature check failed: {e}"))?;

    let metadata = WebContainerMetadata { version, signature };
    let mut metadata_bytes = Vec::new();
    into_writer(&metadata, &mut metadata_bytes)
        .map_err(|e| anyhow!("Failed to encode CBOR metadata: {e}"))?;

    if metadata_bytes.len() as u64 > MAX_METADATA_SIZE {
        bail!(
            "Encoded metadata ({} bytes) exceeds max {} bytes",
            metadata_bytes.len(),
            MAX_METADATA_SIZE
        );
    }

    let total_len = 8 + metadata_bytes.len() + 8 + webapp_bytes.len();
    if total_len > MAX_STATE_SIZE {
        bail!(
            "Total state size {} bytes exceeds Freenet 50 MiB limit ({} bytes)",
            total_len,
            MAX_STATE_SIZE
        );
    }

    let mut state = Vec::with_capacity(total_len);
    state.write_u64::<BigEndian>(metadata_bytes.len() as u64)?;
    state.extend_from_slice(&metadata_bytes);
    state.write_u64::<BigEndian>(webapp_bytes.len() as u64)?;
    state.extend_from_slice(webapp_bytes);

    Ok(state)
}

pub fn inspect_tar_xz(webapp_bytes: &[u8]) -> Result<ArchiveSummary> {
    let decoder = XzDecoder::new(Cursor::new(webapp_bytes));
    let mut archive = Archive::new(decoder);

    let mut file_count = 0usize;
    let mut has_index_html = false;
    let mut ref_containers = BTreeSet::new();

    for entry in archive
        .entries()
        .context("Failed to open tar.xz entries")?
    {
        let mut entry = entry.context("Failed to read tar entry")?;
        if entry.header().entry_type().is_file() {
            file_count += 1;
            let path = entry.path().context("Invalid UTF-8 path in tar archive")?;
            let normalized = path
                .to_string_lossy()
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string();
            if normalized == "index.html" {
                has_index_html = true;
            }
            if is_web_text_file(&normalized) && entry.header().size().unwrap_or(0) <= 4 * 1024 * 1024
            {
                let mut text = String::new();
                if entry.read_to_string(&mut text).is_ok() {
                    extract_referenced_web_containers(&text, &mut ref_containers);
                }
            }
        }
    }

    let blake3_hex = blake3::hash(webapp_bytes).to_hex().to_string();

    Ok(ArchiveSummary {
        file_count,
        has_index_html,
        blake3_hex,
        compressed_len: webapp_bytes.len(),
        referenced_containers: ref_containers.into_iter().collect(),
    })
}

pub fn pack_directory_tar_xz(dir: &Path) -> Result<Vec<u8>> {
    if !dir.is_dir() {
        bail!("Site directory does not exist or is not a directory: {}", dir.display());
    }
    if !dir.join("index.html").is_file() {
        bail!(
            "Site directory {} must contain an index.html at its root",
            dir.display()
        );
    }

    let mut files = Vec::new();
    collect_files_sorted(dir, dir, &mut files)?;

    let encoder = XzEncoder::new(Vec::new(), 6);
    let mut tar = Builder::new(encoder);

    for (abs_path, rel_unix) in files {
        let data = fs::read(&abs_path)
            .with_context(|| format!("Failed to read file {}", abs_path.display()))?;
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        tar.append_data(&mut header, &rel_unix, Cursor::new(data))
            .with_context(|| format!("Failed to add '{}' to tar archive", rel_unix))?;
    }

    let encoder = tar.into_inner().context("Failed to finish tar stream")?;
    let compressed = encoder.finish().context("Failed to finish xz stream")?;
    Ok(compressed)
}

fn collect_files_sorted(
    root: &Path,
    current: &Path,
    out: &mut Vec<(PathBuf, String)>,
) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(current)
        .with_context(|| format!("Failed to read directory {}", current.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            collect_files_sorted(root, &path, out)?;
        } else if path.is_file() {
            let rel = path.strip_prefix(root)?;
            let rel_unix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((path, rel_unix));
        }
    }
    Ok(())
}

pub fn default_website_keys_dir() -> Result<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var_os("APPDATA")
            .ok_or_else(|| anyhow!("APPDATA environment variable is not set"))?;
        Ok(PathBuf::from(appdata).join("freenet").join("website-keys"))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")
            .ok_or_else(|| anyhow!("HOME environment variable is not set"))?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("freenet")
            .join("website-keys"))
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            Ok(PathBuf::from(xdg).join("freenet").join("website-keys"))
        } else {
            let home = std::env::var_os("HOME")
                .ok_or_else(|| anyhow!("HOME environment variable is not set"))?;
            Ok(PathBuf::from(home)
                .join(".config")
                .join("freenet")
                .join("website-keys"))
        }
    }
}

pub fn resolve_key_path(key_arg: &str) -> Result<PathBuf> {
    let direct = PathBuf::from(key_arg);
    if direct.is_file()
        || key_arg.ends_with(".toml")
        || key_arg.contains('/')
        || key_arg.contains('\\')
    {
        return Ok(direct);
    }

    let keys_dir = default_website_keys_dir()?;
    Ok(keys_dir.join(format!("{key_arg}.toml")))
}

pub fn load_signing_key(key_path: &Path) -> Result<SigningKey> {
    let content = fs::read_to_string(key_path)
        .with_context(|| format!("Failed to read key file: {}", key_path.display()))?;
    parse_signing_key_toml(&content)
        .with_context(|| format!("Invalid key TOML in {}", key_path.display()))
}

pub fn parse_signing_key_toml(content: &str) -> Result<SigningKey> {
    let table: toml::Table = toml::from_str(content).context("Failed to parse TOML")?;
    let keys = table
        .get("keys")
        .and_then(|v| v.as_table())
        .ok_or_else(|| anyhow!("Missing [keys] section in key file"))?;

    let sk_raw = keys
        .get("signing_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("Missing keys.signing_key in key file"))?;

    let sk_bytes = decode_key_32(sk_raw, "river:v1:sk:")?;
    let signing_key = SigningKey::from_bytes(&sk_bytes);

    if let Some(vk_raw) = keys.get("verifying_key").and_then(|v| v.as_str()) {
        let vk_bytes = decode_key_32(vk_raw, "river:v1:vk:")?;
        if signing_key.verifying_key().to_bytes() != vk_bytes {
            bail!("keys.verifying_key does not match keys.signing_key");
        }
    }

    Ok(signing_key)
}

fn decode_key_32(raw: &str, river_prefix: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix(river_prefix).unwrap_or(trimmed);

    // fdev website init writes 64-char hex strings; web-container-tool writes base58.
    if stripped.len() == 64 && stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(stripped).context("Failed to decode hex key")?;
        return bytes
            .try_into()
            .map_err(|_| anyhow!("Hex key must decode to 32 bytes"));
    }

    let bytes = bs58::decode(stripped)
        .into_vec()
        .context("Failed to decode base58 key")?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("Base58 key must decode to 32 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32])
    }

    #[test]
    fn roundtrip_frozen_state_and_verify() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();

        let dir = std::env::temp_dir().join(format!(
            "freenet_site_freeze_unit_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("assets")).unwrap();
        fs::write(dir.join("index.html"), b"<h1>hello</h1>").unwrap();
        fs::write(dir.join("assets").join("app.js"), b"console.log(1);").unwrap();

        let archive = pack_directory_tar_xz(&dir).unwrap();
        let summary = inspect_tar_xz(&archive).unwrap();
        assert_eq!(summary.file_count, 2);
        assert!(summary.has_index_html);

        let state_bytes = build_signed_state(FROZEN_VERSION, &archive, &sk).unwrap();
        let parsed = parse_state(&state_bytes).unwrap();
        assert!(parsed.is_frozen());
        assert_eq!(parsed.metadata.version, u32::MAX);
        assert_eq!(parsed.webapp_bytes, archive);
        parsed.verify_signature(&vk).unwrap();

        // Tampering with archive bytes must fail signature verification
        let mut tampered = parsed.clone();
        tampered.webapp_bytes[0] ^= 0xff;
        assert!(tampered.verify_signature(&vk).is_err());

        // Trailing bytes must be rejected
        let mut with_trailing = state_bytes.clone();
        with_trailing.push(0x00);
        assert!(parse_state(&with_trailing).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_hex_and_base58_and_river_key_formats() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();

        let hex_toml = format!(
            "[keys]\nsigning_key = \"{}\"\nverifying_key = \"{}\"\n",
            hex::encode(sk.to_bytes()),
            hex::encode(vk.to_bytes())
        );
        assert_eq!(
            parse_signing_key_toml(&hex_toml).unwrap().to_bytes(),
            sk.to_bytes()
        );

        let b58_toml = format!(
            "[keys]\nsigning_key = \"{}\"\nverifying_key = \"{}\"\n",
            bs58::encode(sk.to_bytes()).into_string(),
            bs58::encode(vk.to_bytes()).into_string()
        );
        assert_eq!(
            parse_signing_key_toml(&b58_toml).unwrap().to_bytes(),
            sk.to_bytes()
        );

        let river_toml = format!(
            "[keys]\nsigning_key = \"river:v1:sk:{}\"\n",
            bs58::encode(sk.to_bytes()).into_string()
        );
        assert_eq!(
            parse_signing_key_toml(&river_toml).unwrap().to_bytes(),
            sk.to_bytes()
        );

        // Mismatched verifying_key must be rejected
        let bad_toml = format!(
            "[keys]\nsigning_key = \"{}\"\nverifying_key = \"{}\"\n",
            hex::encode(sk.to_bytes()),
            hex::encode([0x11u8; 32])
        );
        assert!(parse_signing_key_toml(&bad_toml).is_err());
    }

    #[test]
    fn matches_live_fdev_cbor_metadata_format() {
        // Exact CBOR bytes captured from `fdev 0.3.340` website publish (version 1798519728)
        let meta_hex = "A26776657273696F6E1A6B333BB0697369676E617475726598401823183C18A2188318F7187918A91218401858189A18F7184D18FA181F186C18871018AD18C20603185D1835189B1846188F18C218E918D6182618EC188718290318F4181A18A3189C0D186F183D07182718D5186E18790218F31832184F183118BA18F70718491818187818FA185818C11876185208";
        let meta_bytes = hex::decode(meta_hex).unwrap();
        let decoded: WebContainerMetadata = from_reader(&meta_bytes[..]).unwrap();
        assert_eq!(decoded.version, 1798519728);

        let mut reencoded = Vec::new();
        into_writer(&decoded, &mut reencoded).unwrap();
        assert_eq!(reencoded, meta_bytes);
    }

    #[test]
    fn roundtrip_immutable_state_and_contract_id() {
        let (state, params) = build_immutable_state(b"fake-tar-xz-data").unwrap();
        let parsed = parse_any_state(&state).unwrap();
        assert_eq!(parsed.state_blake3, params);
        assert!(matches!(
            parsed.metadata,
            ContainerMetadata::Immutable(ImmutableWebMetadata {
                immutable: true,
                format: 1
            })
        ));
        assert_eq!(parsed.webapp_bytes, b"fake-tar-xz-data");

        let (id1, code1) = derive_contract_id(BUNDLED_IMMUTABLE_WASM, &params);
        let (id2, code2) = derive_contract_id(BUNDLED_IMMUTABLE_WASM, &params);
        assert_eq!(id1, id2);
        assert_eq!(code1, code2);
        assert_eq!(bs58::decode(&id1).into_vec().unwrap().len(), 32);
        assert_eq!(bs58::decode(&code1).into_vec().unwrap().len(), 32);
    }

    #[test]
    fn audit_linter_detects_cdn_stale_worker_localhost_and_refs() {
        let dir = std::env::temp_dir().join(format!(
            "freenet_imm_audit_unit_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("index.html"),
            r#"<!doctype html>
            <script src="https://cdn.example.com/lib.js"></script>
            <a href="http://127.0.0.1:7509/v1/contract/web/9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9/">ex</a>
            <script>const w = new Worker("./w.js");</script>"#,
        )
        .unwrap();
        fs::write(dir.join("webapp-id.txt"), b"old-id").unwrap();

        let warnings = audit_site_directory(&dir);
        let joined = warnings.join("\n");
        assert!(joined.contains("webapp-id.txt"), "missing stale file warning: {joined}");
        assert!(joined.contains("External CDN"), "missing CDN warning: {joined}");
        assert!(joined.contains("127.0.0.1"), "missing localhost warning: {joined}");
        assert!(joined.contains("new Worker"), "missing Worker warning: {joined}");
        assert!(
            joined.contains("9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9"),
            "missing referenced container warning: {joined}"
        );

        let archive = pack_directory_tar_xz(&dir).unwrap();
        let summary = inspect_tar_xz(&archive).unwrap();
        assert_eq!(
            summary.referenced_containers,
            vec!["9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9".to_string()]
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

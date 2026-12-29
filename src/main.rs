mod container;
mod fdev;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use container::{
    audit_site_directory, build_immutable_state, build_signed_state, derive_contract_id,
    inspect_tar_xz, load_signing_key, pack_directory_tar_xz, parse_any_state, parse_state,
    resolve_key_path, ContainerMetadata, BUNDLED_IMMUTABLE_WASM, FROZEN_VERSION,
};
use fdev::{
    check_gateway_http, execute_get, execute_publish_contract, execute_update_as_state,
    shred_key_file, FdevOptions,
};

#[derive(Parser)]
#[command(
    name = "freenet-immutable",
    version,
    about = "Publish natively immutable Freenet sites (content-addressed, zero keys) and inspect/freeze existing sites using stock fdev"
)]
struct Cli {
    /// Path or binary name for stock `fdev`
    #[arg(long, global = true, default_value = "fdev")]
    fdev: String,

    /// Freenet node IP address for `fdev execute update`
    #[arg(long, global = true, default_value = "127.0.0.1")]
    address: String,

    /// Gateway host:port used for HTTP readback verification
    #[arg(long, global = true, default_value = "127.0.0.1:7509")]
    gateway: String,

    /// Timeout in seconds passed to `fdev`
    #[arg(long, global = true)]
    timeout: Option<u64>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect whether a published site (or local .state file) is mutable, frozen, or natively immutable
    Inspect {
        /// Contract ID in Base58 (required unless --state-file is provided)
        contract_id: Option<String>,

        /// Inspect a local .state file offline instead of fetching from the node
        #[arg(long)]
        state_file: Option<PathBuf>,

        /// Optional key name (from fdev website) or path to .toml key file to verify Ed25519 signature
        #[arg(long, short)]
        key: Option<String>,

        /// Optional custom immutable-web-container WASM used to verify content-addressed contract IDs
        #[arg(long)]
        contract_wasm: Option<PathBuf>,

        /// Optional vanity nonce string appended to BLAKE3(state) when verifying an immutable contract ID
        #[arg(long)]
        nonce: Option<String>,
    },

    /// Publish a new natively immutable, content-addressed website (zero signing keys, survives eviction)
    PublishImmutable {
        /// Directory containing the static site files (must contain index.html at root)
        dir: PathBuf,

        /// Optional custom immutable-web-container WASM (uses bundled reproducible WASM by default)
        #[arg(long)]
        contract_wasm: Option<PathBuf>,

        /// Optional trailing nonce bytes (UTF-8) appended after the 32-byte BLAKE3 hash in parameters
        #[arg(long)]
        nonce: Option<String>,

        /// Build state & parameters and compute the contract ID locally without publishing
        #[arg(long)]
        dry_run: bool,

        /// Save the generated state file to this path
        #[arg(long)]
        out_state: Option<PathBuf>,

        /// Save the generated parameters file (32-byte BLAKE3 + optional nonce) to this path
        #[arg(long)]
        out_params: Option<PathBuf>,

        /// Skip HTTP 200 gateway check after publishing
        #[arg(long)]
        skip_http_check: bool,
    },

    /// Permanently freeze an existing Ed25519 site at the same URL by publishing version = u32::MAX (4294967295)
    Freeze {
        /// Contract ID in Base58 of the existing site to freeze
        contract_id: String,

        /// Key name (from `fdev website init`) or path to the signing key .toml file
        #[arg(long, short)]
        key: String,

        /// Optional directory with final site files (must contain index.html).
        /// If omitted, freezes the exact archive currently live on the network.
        #[arg(long, short)]
        dir: Option<PathBuf>,

        /// Build and validate frozen.state locally without sending anything to the network
        #[arg(long)]
        dry_run: bool,

        /// Save the generated frozen state file to this path
        #[arg(long, short)]
        out: Option<PathBuf>,

        /// Save the 32-byte Ed25519 verifying key parameters to this path (for re-seeding after --shred-key)
        #[arg(long)]
        out_params: Option<PathBuf>,

        /// Optional archived website_contract.wasm to verify mathematically against <CONTRACT_ID> before freezing/shredding
        #[arg(long)]
        contract_wasm: Option<PathBuf>,

        /// Skip fetching & verifying the existing on-network state before freezing
        #[arg(long)]
        skip_preflight_get: bool,

        /// Skip HTTP 200 gateway check after freezing
        #[arg(long)]
        skip_http_check: bool,

        /// Skip interactive freeze confirmation prompt (use with extreme care!)
        #[arg(long)]
        yes: bool,

        /// Zeroize and delete the local key file AFTER readback verification confirms version == u32::MAX
        #[arg(long)]
        shred_key: bool,

        /// Confirm key deletion non-interactively (only valid together with --shred-key)
        #[arg(long)]
        confirm_shred_key: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let opts = FdevOptions {
        fdev_bin: cli.fdev,
        address: cli.address,
        timeout_secs: cli.timeout,
    };

    match cli.command {
        Commands::Inspect {
            contract_id,
            state_file,
            key,
            contract_wasm,
            nonce,
        } => cmd_inspect(
            &opts,
            contract_id.as_deref(),
            state_file.as_deref(),
            key.as_deref(),
            contract_wasm.as_deref(),
            nonce.as_deref(),
        ),
        Commands::PublishImmutable {
            dir,
            contract_wasm,
            nonce,
            dry_run,
            out_state,
            out_params,
            skip_http_check,
        } => cmd_publish_immutable(
            &opts,
            &cli.gateway,
            PublishImmutableArgs {
                dir,
                contract_wasm,
                nonce,
                dry_run,
                out_state,
                out_params,
                skip_http_check,
            },
        ),
        Commands::Freeze {
            contract_id,
            key,
            dir,
            dry_run,
            out,
            out_params,
            contract_wasm,
            skip_preflight_get,
            skip_http_check,
            yes,
            shred_key,
            confirm_shred_key,
        } => cmd_freeze(
            &opts,
            &cli.gateway,
            FreezeArgs {
                contract_id,
                key,
                dir,
                dry_run,
                out,
                out_params,
                contract_wasm,
                skip_preflight_get,
                skip_http_check,
                yes,
                shred_key,
                confirm_shred_key,
            },
        ),
    }
}

struct PublishImmutableArgs {
    dir: PathBuf,
    contract_wasm: Option<PathBuf>,
    nonce: Option<String>,
    dry_run: bool,
    out_state: Option<PathBuf>,
    out_params: Option<PathBuf>,
    skip_http_check: bool,
}

struct FreezeArgs {
    contract_id: String,
    key: String,
    dir: Option<PathBuf>,
    dry_run: bool,
    out: Option<PathBuf>,
    out_params: Option<PathBuf>,
    contract_wasm: Option<PathBuf>,
    skip_preflight_get: bool,
    skip_http_check: bool,
    yes: bool,
    shred_key: bool,
    confirm_shred_key: bool,
}

fn temp_file_path(label: &str, ext: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "freenet-immutable-{label}-{}-{nanos}.{ext}",
        std::process::id()
    ))
}

fn load_immutable_wasm(custom: Option<&Path>) -> Result<Vec<u8>> {
    match custom {
        Some(path) => fs::read(path)
            .with_context(|| format!("Failed to read contract WASM at {}", path.display())),
        None => Ok(BUNDLED_IMMUTABLE_WASM.to_vec()),
    }
}

fn format_version_hint(version: u32) -> String {
    if version == FROZEN_VERSION {
        return format!("{version} (u32::MAX - FROZEN)");
    }
    if version >= 1_577_836_800 && version <= 4_260_000_000 {
        if let Some(dt) = DateTime::<Utc>::from_timestamp(version as i64, 0) {
            return format!("{version} (~ {})", dt.format("%Y-%m-%d %H:%M:%S UTC"));
        }
    }
    version.to_string()
}

fn cmd_inspect(
    opts: &FdevOptions,
    contract_id: Option<&str>,
    state_file: Option<&Path>,
    key_arg: Option<&str>,
    contract_wasm: Option<&Path>,
    nonce: Option<&str>,
) -> Result<()> {
    let (label, state_bytes) = match (contract_id, state_file) {
        (_, Some(path)) => {
            let bytes = fs::read(path)
                .with_context(|| format!("Failed to read state file {}", path.display()))?;
            (path.display().to_string(), bytes)
        }
        (Some(id), None) => {
            let tmp = temp_file_path("inspect", "state");
            let bytes = execute_get(opts, id, &tmp);
            let _ = fs::remove_file(&tmp);
            (id.to_string(), bytes?)
        }
        (None, None) => bail!("Provide either <CONTRACT_ID> or --state-file <PATH>"),
    };

    let parsed = parse_any_state(&state_bytes)?;
    let archive = inspect_tar_xz(&parsed.webapp_bytes)?;

    println!("Target:        {label}");
    match &parsed.metadata {
        ContainerMetadata::Signed(meta) => {
            if meta.version == FROZEN_VERSION {
                println!("Status:        FROZEN (Ed25519 contract at version == u32::MAX; updates rejected while hosted)");
            } else {
                println!("Status:        MUTABLE (Ed25519 contract)");
            }
            println!("Version:       {}", format_version_hint(meta.version));
        }
        ContainerMetadata::Immutable(imm) => {
            let wasm_bytes = load_immutable_wasm(contract_wasm)?;
            let mut params = parsed.state_blake3.to_vec();
            if let Some(n) = nonce {
                params.extend_from_slice(n.as_bytes());
            }
            let (expected_id, code_hash) = derive_contract_id(&wasm_bytes, &params);

            if let Some(id) = contract_id {
                if id == expected_id {
                    println!(
                        "Status:        IMMUTABLE (VERIFIED content-addressed; zero signing keys, survives eviction)"
                    );
                } else {
                    println!(
                        "Status:        WARNING - UNVERIFIED IMMUTABLE METADATA (contract ID does NOT match immutable-web-container WASM!)"
                    );
                    println!("Expected ID:   {expected_id}");
                }
            } else {
                println!(
                    "Status:        IMMUTABLE (offline state file; format v{})",
                    imm.format
                );
                println!("Derived ID:    {expected_id}");
            }
            println!("CodeHash:      {code_hash}");
            println!("State hash:    blake3:{}", hex::encode(parsed.state_blake3));
        }
        ContainerMetadata::Unknown => {
            println!("Status:        UNKNOWN (non-standard web container metadata)");
            println!("State hash:    blake3:{}", hex::encode(parsed.state_blake3));
        }
    }

    println!(
        "State size:    {} bytes (metadata: {} bytes)",
        parsed.raw_state_len, parsed.metadata_len
    );
    println!(
        "Web archive:   {} bytes ({} files, index.html: {})",
        archive.compressed_len,
        archive.file_count,
        if archive.has_index_html { "yes" } else { "NO!" }
    );
    println!("Archive hash:  blake3:{}", archive.blake3_hex);
    if !archive.referenced_containers.is_empty() {
        println!(
            "Ref contracts: {} web container(s): {} (verify child containers if they load code/WASM)",
            archive.referenced_containers.len(),
            archive.referenced_containers.join(", ")
        );
    }

    if let Some(key_str) = key_arg {
        match &parsed.metadata {
            ContainerMetadata::Signed(meta) => {
                let key_path = resolve_key_path(key_str)?;
                let sk = load_signing_key(&key_path)?;
                let msg = container::signing_message(meta.version, &parsed.webapp_bytes);
                match sk.verifying_key().verify_strict(&msg, &meta.signature) {
                    Ok(()) => println!("Signature:     VALID (matches {})", key_path.display()),
                    Err(e) => {
                        println!("Signature:     INVALID for {} ({e})", key_path.display());
                        bail!("Signature mismatch");
                    }
                }
                if let Some(wasm_path) = contract_wasm {
                    let wasm_bytes = fs::read(wasm_path).with_context(|| {
                        format!("Failed to read contract WASM at {}", wasm_path.display())
                    })?;
                    let (derived_id, code_hash) =
                        derive_contract_id(&wasm_bytes, &sk.verifying_key().to_bytes());
                    if let Some(id) = contract_id {
                        if derived_id == id {
                            println!(
                                "Contract WASM: VERIFIED (CodeHash {code_hash} + verifying key derive {id})"
                            );
                        } else {
                            println!(
                                "Contract WASM: MISMATCH (CodeHash {code_hash} derives {derived_id}, expected {id})"
                            );
                            bail!("Contract WASM does not match contract ID {id}");
                        }
                    } else {
                        println!("Derived ID:    {derived_id} (CodeHash {code_hash})");
                    }
                }
            }
            ContainerMetadata::Immutable(_) => {
                println!("Signature:     N/A (content-addressed immutable site has no signing key)");
            }
            ContainerMetadata::Unknown => {
                println!("Signature:     N/A (metadata format is not Ed25519 WebContainerMetadata)");
            }
        }
    }

    Ok(())
}

fn cmd_publish_immutable(
    opts: &FdevOptions,
    gateway: &str,
    args: PublishImmutableArgs,
) -> Result<()> {
    let warnings = audit_site_directory(&args.dir);
    for w in &warnings {
        eprintln!("Warning: {w}");
    }

    println!("Packing directory {} into .tar.xz...", args.dir.display());
    let webapp_bytes = pack_directory_tar_xz(&args.dir)?;
    let archive_summary = inspect_tar_xz(&webapp_bytes)?;
    if !archive_summary.has_index_html {
        bail!("Archive does not contain index.html at root.");
    }

    let (state_bytes, state_hash) = build_immutable_state(&webapp_bytes)?;
    let mut params = state_hash.to_vec();
    if let Some(ref nonce) = args.nonce {
        params.extend_from_slice(nonce.as_bytes());
    }

    let wasm_bytes = load_immutable_wasm(args.contract_wasm.as_deref())?;
    let (contract_id, code_hash) = derive_contract_id(&wasm_bytes, &params);

    if let Some(ref out_state) = args.out_state {
        fs::write(out_state, &state_bytes)
            .with_context(|| format!("Failed to write state file {}", out_state.display()))?;
        println!("State written to:      {}", out_state.display());
    }
    if let Some(ref out_params) = args.out_params {
        fs::write(out_params, &params)
            .with_context(|| format!("Failed to write params file {}", out_params.display()))?;
        println!("Parameters written to: {}", out_params.display());
    }

    println!();
    println!("=========== IMMUTABLE SITE SUMMARY ===========");
    println!("Mode:          CONTENT-ADDRESSED IMMUTABLE (no signing key)");
    println!("Contract ID:   {contract_id}");
    println!("URL:           http://{gateway}/v1/contract/web/{contract_id}/");
    println!("CodeHash:      {code_hash}");
    println!("State hash:    blake3:{}", hex::encode(state_hash));
    println!(
        "Archive:       {} bytes ({} files, index.html: yes)",
        archive_summary.compressed_len, archive_summary.file_count
    );
    println!("Archive hash:  blake3:{}", archive_summary.blake3_hex);
    println!("State size:    {} bytes", state_bytes.len());
    println!("Params size:   {} bytes", params.len());
    println!("==============================================");

    if args.dry_run {
        println!("Dry run complete. Nothing was published to the Freenet node.");
        return Ok(());
    }

    let tmp_wasm = if args.contract_wasm.is_none() {
        let p = temp_file_path("immutable-contract", "wasm");
        fs::write(&p, &wasm_bytes)?;
        Some(p)
    } else {
        None
    };
    let wasm_path = args
        .contract_wasm
        .as_deref()
        .unwrap_or_else(|| tmp_wasm.as_deref().unwrap());

    let tmp_params = if args.out_params.is_none() {
        let p = temp_file_path("immutable-params", "bin");
        fs::write(&p, &params)?;
        Some(p)
    } else {
        None
    };
    let params_path = args
        .out_params
        .as_deref()
        .unwrap_or_else(|| tmp_params.as_deref().unwrap());

    let tmp_state = if args.out_state.is_none() {
        let p = temp_file_path("immutable-state", "state");
        fs::write(&p, &state_bytes)?;
        Some(p)
    } else {
        None
    };
    let state_path = args
        .out_state
        .as_deref()
        .unwrap_or_else(|| tmp_state.as_deref().unwrap());

    println!();
    println!("Publishing via stock `fdev publish`...");
    let publish_res = execute_publish_contract(opts, wasm_path, params_path, state_path);

    if let Some(p) = tmp_wasm {
        let _ = fs::remove_file(p);
    }
    if let Some(p) = tmp_params {
        let _ = fs::remove_file(p);
    }
    if let Some(p) = tmp_state {
        let _ = fs::remove_file(p);
    }

    let publish_out = publish_res?;
    if !publish_out.is_empty() {
        println!("{publish_out}");
    }

    // Mandatory readback verification
    println!("Verifying on-network state via `fdev execute get`...");
    let verify_tmp = temp_file_path("immutable-verify", "state");
    let verify_bytes = execute_get(opts, &contract_id, &verify_tmp);
    let _ = fs::remove_file(&verify_tmp);
    let verified = parse_any_state(&verify_bytes?)?;

    if verified.state_blake3 != state_hash {
        bail!(
            "Readback state hash mismatch: expected {}, got {}",
            hex::encode(state_hash),
            hex::encode(verified.state_blake3)
        );
    }
    println!(
        "Readback OK: blake3:{} verified on contract {contract_id}.",
        hex::encode(verified.state_blake3)
    );

    if !args.skip_http_check {
        let status = check_gateway_http(gateway, &contract_id)?;
        if status != 200 {
            bail!(
                "Gateway HTTP check at http://{gateway}/v1/contract/web/{contract_id}/ returned HTTP {status} (expected 200)"
            );
        }
        println!("Gateway OK:  http://{gateway}/v1/contract/web/{contract_id}/ -> HTTP 200");
    }

    println!();
    println!("Immutable site published permanently at:");
    println!("  http://{gateway}/v1/contract/web/{contract_id}/");
    Ok(())
}

fn cmd_freeze(opts: &FdevOptions, gateway: &str, args: FreezeArgs) -> Result<()> {
    if args.confirm_shred_key && !args.shred_key {
        bail!("--confirm-shred-key can only be used together with --shred-key");
    }

    let key_path = resolve_key_path(&args.key)?;
    let signing_key = load_signing_key(&key_path)?;
    let verifying_key = signing_key.verifying_key();

    // Optional mathematical verification of archived website_contract.wasm before freezing / shredding key
    let verified_wasm_info = if let Some(ref wasm_path) = args.contract_wasm {
        let wasm_bytes = fs::read(wasm_path).with_context(|| {
            format!("Failed to read contract WASM at {}", wasm_path.display())
        })?;
        let (derived_id, code_hash) = derive_contract_id(&wasm_bytes, &verifying_key.to_bytes());
        if derived_id != args.contract_id {
            bail!(
                "Contract WASM mismatch: {} (CodeHash {}) + verifying key derives {}, expected {}! Refusing to proceed with an unverified re-seeding WASM.",
                wasm_path.display(),
                code_hash,
                derived_id,
                args.contract_id
            );
        }
        Some(code_hash)
    } else {
        None
    };

    // Step 1: Preflight fetch of current live state (unless explicitly skipped)
    let live_state = if args.skip_preflight_get {
        if args.dir.is_none() {
            bail!("--skip-preflight-get requires --dir <PATH> so the site archive can be built");
        }
        None
    } else {
        println!("Fetching current live state for {}...", args.contract_id);
        let tmp = temp_file_path("preflight", "state");
        let bytes = execute_get(opts, &args.contract_id, &tmp);
        let _ = fs::remove_file(&tmp);
        let parsed = parse_state(&bytes?)?;

        parsed.verify_signature(&verifying_key).with_context(|| {
            format!(
                "Key {} does NOT match the live signature on contract {}! Aborting to prevent error.",
                key_path.display(),
                args.contract_id
            )
        })?;

        if parsed.is_frozen() {
            println!(
                "Contract {} is ALREADY frozen at version {} (u32::MAX). Nothing to do.",
                args.contract_id, FROZEN_VERSION
            );
            return Ok(());
        }

        Some(parsed)
    };

    // Step 2: Prepare archive bytes (either from --dir or reusing live bytes)
    let (source_desc, webapp_bytes) = if let Some(ref dir) = args.dir {
        for w in audit_site_directory(dir) {
            eprintln!("Warning: {w}");
        }
        println!("Packing directory {} into .tar.xz...", dir.display());
        let bytes = pack_directory_tar_xz(dir)?;
        (format!("directory {}", dir.display()), bytes)
    } else {
        let live = live_state
            .as_ref()
            .expect("live_state is guaranteed present when --dir is omitted");
        (
            format!("current live archive (version {})", live.metadata.version),
            live.webapp_bytes.clone(),
        )
    };

    let archive_summary = inspect_tar_xz(&webapp_bytes)?;
    if !archive_summary.has_index_html {
        bail!("Archive does not contain an index.html at root; refusing to freeze a broken site.");
    }

    // Step 3: Sign with version = u32::MAX and build frozen state
    let frozen_state_bytes = build_signed_state(FROZEN_VERSION, &webapp_bytes, &signing_key)?;
    let frozen_parsed = parse_state(&frozen_state_bytes)?;
    frozen_parsed.verify_signature(&verifying_key)?;

    if let Some(ref out_path) = args.out {
        fs::write(out_path, &frozen_state_bytes)
            .with_context(|| format!("Failed to write frozen state to {}", out_path.display()))?;
        println!("Frozen state written to: {}", out_path.display());
    }
    if let Some(ref out_params) = args.out_params {
        fs::write(out_params, verifying_key.to_bytes()).with_context(|| {
            format!(
                "Failed to write public verifying key parameters to {}",
                out_params.display()
            )
        })?;
        println!("Parameters written to:   {}", out_params.display());
    }

    println!();
    println!("================ FREEZE SUMMARY ================");
    println!("Contract ID:   {}", args.contract_id);
    if let Some(ref code_hash) = verified_wasm_info {
        println!("Contract WASM: VERIFIED (CodeHash {code_hash} matches Contract ID)");
    }
    println!("Key file:      {}", key_path.display());
    println!("Source:        {source_desc}");
    if let Some(ref live) = live_state {
        println!(
            "Version:       {} -> {} (u32::MAX)",
            format_version_hint(live.metadata.version),
            FROZEN_VERSION
        );
    } else {
        println!("Version:       (preflight skipped) -> {} (u32::MAX)", FROZEN_VERSION);
    }
    println!(
        "Archive:       {} bytes ({} files, index.html: yes)",
        archive_summary.compressed_len, archive_summary.file_count
    );
    println!("Archive hash:  blake3:{}", archive_summary.blake3_hex);
    println!("State size:    {} bytes", frozen_state_bytes.len());
    println!(
        "Shred key:     {}",
        if args.shred_key {
            "YES (after verified readback)"
        } else {
            "no"
        }
    );
    println!("================================================");

    if args.dry_run {
        println!("Dry run complete. Nothing was sent to the Freenet node.");
        return Ok(());
    }

    // Step 4: Explicit confirmation
    if !args.yes {
        let prefix: String = args.contract_id.chars().take(8).collect();
        println!();
        println!("WARNING: Freezing is IRREVERSIBLE while the contract remains hosted on Freenet.");
        println!("No future `fdev website update` will ever be accepted for this contract.");
        print!("Type the first 8 characters of the contract ID ({prefix}) to confirm: ");
        io::stdout().flush()?;

        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        if input.trim() != prefix {
            bail!("Confirmation did not match '{prefix}'. Freeze aborted.");
        }
    }

    // Step 5: Push via stock `fdev execute update --as-state`
    let push_path = if let Some(ref out_path) = args.out {
        out_path.clone()
    } else {
        let tmp = temp_file_path("push", "state");
        fs::write(&tmp, &frozen_state_bytes)?;
        tmp
    };

    println!();
    println!("Sending frozen state via `fdev execute update --as-state`...");
    let update_res = execute_update_as_state(opts, &args.contract_id, &push_path);
    if args.out.is_none() {
        let _ = fs::remove_file(&push_path);
    }
    let update_out = update_res?;
    if !update_out.is_empty() {
        println!("{update_out}");
    }

    // Step 6: Mandatory post-freeze readback verification
    println!("Verifying on-network state via `fdev execute get`...");
    let verify_tmp = temp_file_path("verify", "state");
    let verify_bytes = execute_get(opts, &args.contract_id, &verify_tmp);
    let _ = fs::remove_file(&verify_tmp);
    let verified = parse_state(&verify_bytes?)?;

    if !verified.is_frozen() {
        bail!(
            "Readback verification FAILED: expected version {}, got {}",
            FROZEN_VERSION,
            verified.metadata.version
        );
    }
    verified
        .verify_signature(&verifying_key)
        .context("Readback signature verification failed")?;

    let verified_hash = blake3::hash(&verified.webapp_bytes).to_hex().to_string();
    if verified_hash != archive_summary.blake3_hex {
        bail!(
            "Readback archive hash mismatch: expected {}, got {}",
            archive_summary.blake3_hex,
            verified_hash
        );
    }
    println!(
        "Readback OK: version == {} (u32::MAX), blake3:{} verified.",
        verified.metadata.version, verified_hash
    );

    if !args.skip_http_check {
        let status = check_gateway_http(gateway, &args.contract_id)?;
        if status != 200 {
            bail!(
                "Gateway HTTP check at http://{gateway}/v1/contract/web/{}/ returned HTTP {status} (expected 200)",
                args.contract_id
            );
        }
        println!(
            "Gateway OK:  http://{gateway}/v1/contract/web/{}/ -> HTTP 200",
            args.contract_id
        );
    }

    // Step 7: Optional secure key deletion (ONLY after full readback verification)
    if args.shred_key {
        if !args.confirm_shred_key {
            println!();
            println!(
                "WARNING: About to overwrite with zeroes and DELETE local key file: {}",
                key_path.display()
            );
            print!("Type DELETE KEY to permanently erase the local key file: ");
            io::stdout().flush()?;

            let mut input = String::new();
            io::stdin().read_line(&mut input)?;
            if input.trim() != "DELETE KEY" {
                println!("Key deletion skipped. The site IS frozen on-network, key file left intact.");
                return Ok(());
            }
        }
        shred_key_file(&key_path)?;
        println!("Local key file zeroed and deleted: {}", key_path.display());
    }

    println!();
    println!("Site {} is now FROZEN.", args.contract_id);
    Ok(())
}

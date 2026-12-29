use anyhow::{anyhow, bail, Context, Result};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct FdevOptions {
    pub fdev_bin: String,
    pub address: String,
    pub timeout_secs: Option<u64>,
}

pub fn execute_get(opts: &FdevOptions, contract_id: &str, out_path: &Path) -> Result<Vec<u8>> {
    let mut cmd = Command::new(&opts.fdev_bin);
    cmd.args(["execute", "get", contract_id, "-o"])
        .arg(out_path);
    if let Some(timeout) = opts.timeout_secs {
        cmd.args(["--timeout", &timeout.to_string()]);
    }

    let output = cmd
        .output()
        .with_context(|| format!("Failed to run '{}'", opts.fdev_bin))?;
    if !output.status.success() {
        bail!(
            "fdev execute get failed ({}):\nstdout: {}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    fs::read(out_path)
        .with_context(|| format!("Failed to read state output file {}", out_path.display()))
}

pub fn execute_update_as_state(
    opts: &FdevOptions,
    contract_id: &str,
    state_path: &Path,
) -> Result<String> {
    let mut cmd = Command::new(&opts.fdev_bin);
    cmd.args(["execute", "update", "--as-state", "--address", &opts.address]);
    if let Some(timeout) = opts.timeout_secs {
        cmd.args(["--timeout", &timeout.to_string()]);
    }
    cmd.arg(contract_id).arg(state_path);

    let output = cmd
        .output()
        .with_context(|| format!("Failed to run '{}'", opts.fdev_bin))?;
    if !output.status.success() {
        bail!(
            "fdev execute update --as-state failed ({}):\nstdout: {}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn execute_publish_contract(
    opts: &FdevOptions,
    wasm_path: &Path,
    params_path: &Path,
    state_path: &Path,
) -> Result<String> {
    let mut cmd = Command::new(&opts.fdev_bin);
    cmd.arg("publish")
        .arg("--code")
        .arg(wasm_path)
        .arg("--parameters")
        .arg(params_path);
    if let Some(timeout) = opts.timeout_secs {
        cmd.args(["--timeout", &timeout.to_string()]);
    }
    cmd.arg("contract").arg("--state").arg(state_path);

    let output = cmd
        .output()
        .with_context(|| format!("Failed to run '{}'", opts.fdev_bin))?;
    if !output.status.success() {
        bail!(
            "fdev publish failed ({}):\nstdout: {}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Performs a lightweight HTTP/1.1 GET against the local Freenet gateway and returns the status code.
pub fn check_gateway_http(gateway_host_port: &str, contract_id: &str) -> Result<u16> {
    let mut stream = TcpStream::connect(gateway_host_port)
        .with_context(|| format!("Failed to connect to gateway at {gateway_host_port}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let req = format!(
        "GET /v1/contract/web/{contract_id}/ HTTP/1.1\r\nHost: {gateway_host_port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;

    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf)?;
    if n == 0 {
        bail!("Empty HTTP response from gateway {gateway_host_port}");
    }

    let first_line = std::str::from_utf8(&buf[..n])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let code_str = first_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("Unexpected HTTP status line: '{first_line}'"))?;
    let code: u16 = code_str
        .parse()
        .with_context(|| format!("Invalid HTTP status code in '{first_line}'"))?;
    Ok(code)
}

/// Overwrites the key file with zeroes, syncs it to disk, and deletes it.
pub fn shred_key_file(path: &Path) -> Result<()> {
    let meta = fs::metadata(path)
        .with_context(|| format!("Key file does not exist: {}", path.display()))?;
    let len = meta.len() as usize;

    {
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .with_context(|| format!("Failed to open key file for zeroing: {}", path.display()))?;
        let zeroes = vec![0u8; len.max(256)];
        file.write_all(&zeroes)?;
        file.sync_all()?;
    }

    fs::remove_file(path)
        .with_context(|| format!("Failed to delete zeroed key file: {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shred_key_file_removes_file() {
        let path = std::env::temp_dir().join(format!(
            "freenet_site_freeze_shred_test_{}.toml",
            std::process::id()
        ));
        fs::write(&path, b"[keys]\nsigning_key = \"secret\"\n").unwrap();
        assert!(path.exists());
        shred_key_file(&path).unwrap();
        assert!(!path.exists());
    }
}

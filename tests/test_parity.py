#!/usr/bin/env python3
"""Parity & crypto cross-verification test between Rust CLI and freenet-immutable.py."""

import importlib.util
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PY_CLI = REPO_ROOT / "freenet-immutable.py"
EXAMPLE_DIR = REPO_ROOT / "examples" / "hello-immutable"

def find_rust_bin() -> Path:
    exe = "freenet-immutable.exe" if sys.platform == "win32" else "freenet-immutable"
    for candidate in [
        REPO_ROOT / "target" / "release" / exe,
        REPO_ROOT / "target" / "debug" / exe,
    ]:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"Could not find compiled Rust binary {exe} under target/")


def main() -> None:
    rust_bin = find_rust_bin()
    spec = importlib.util.spec_from_file_location("freenet_immutable", PY_CLI)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        r_state = tmp / "rust.state"
        r_params = tmp / "rust.params"
        p_state = tmp / "py.state"
        p_params = tmp / "py.params"

        # 1. Immutable state & params exact byte-for-byte parity
        r1 = subprocess.run(
            [
                str(rust_bin),
                "publish-immutable",
                str(EXAMPLE_DIR),
                "--dry-run",
                "--out-state",
                str(r_state),
                "--out-params",
                str(r_params),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        r2 = subprocess.run(
            [
                sys.executable,
                str(PY_CLI),
                "publish-immutable",
                str(EXAMPLE_DIR),
                "--dry-run",
                "--out-state",
                str(p_state),
                "--out-params",
                str(p_params),
            ],
            capture_output=True,
            text=True,
            check=True,
        )

        assert r_state.read_bytes() == p_state.read_bytes(), "Immutable state bytes differ!"
        assert r_params.read_bytes() == p_params.read_bytes(), "Immutable params bytes differ!"
        assert "9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9" in r1.stdout
        assert "9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9" in r2.stdout

        # 2. Ed25519 frozen state signed by Python -> verified by Rust CLI (and vice-versa)
        sk = bytes([0x42] * 32)
        pk = mod.ed25519_public_key(sk)
        key_file = tmp / "test-key.toml"
        key_file.write_text(
            f'[keys]\nsigning_key = "{sk.hex()}"\nverifying_key = "{pk.hex()}"\n',
            encoding="utf-8",
        )

        archive = mod.pack_directory_tar_xz(EXAMPLE_DIR)
        py_frozen = tmp / "py-frozen.state"
        py_frozen.write_bytes(mod.build_signed_state(mod.FROZEN_VERSION, archive, sk))

        rust_frozen = tmp / "rust-frozen.state"
        subprocess.run(
            [
                str(rust_bin),
                "freeze",
                "DummyContractId1234567890",
                "--key",
                str(key_file),
                "--dir",
                str(EXAMPLE_DIR),
                "--skip-preflight-get",
                "--dry-run",
                "--out",
                str(rust_frozen),
            ],
            capture_output=True,
            text=True,
            check=True,
        )

        # Deterministic Ed25519 + CBOR + tar.xz -> MUST be 100% byte-identical!
        assert py_frozen.read_bytes() == rust_frozen.read_bytes(), "Ed25519 frozen state bytes differ!"

        # Cross-inspect both ways
        ri = subprocess.run(
            [str(rust_bin), "inspect", "--state-file", str(py_frozen), "--key", str(key_file)],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "FROZEN" in ri.stdout and "Signature:     VALID" in ri.stdout

        pi = subprocess.run(
            [sys.executable, str(PY_CLI), "inspect", "--state-file", str(rust_frozen), "--key", str(key_file)],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "FROZEN" in pi.stdout and "Signature:     VALID" in pi.stdout

        # 3. Verify offline inspect of immutable state on both CLIs
        ri_imm = subprocess.run(
            [str(rust_bin), "inspect", "--state-file", str(p_state)],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9" in ri_imm.stdout

        pi_imm = subprocess.run(
            [sys.executable, str(PY_CLI), "inspect", "--state-file", str(r_state)],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9" in pi_imm.stdout

    print("ALL PARITY & CRYPTO CROSS-VERIFICATION TESTS PASSED!")


if __name__ == "__main__":
    main()

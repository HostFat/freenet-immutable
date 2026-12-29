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
        rust_frozen_params = tmp / "rust-frozen.params"
        py_frozen_params = tmp / "py-frozen.params"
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
                "--out-params",
                str(rust_frozen_params),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [
                sys.executable,
                str(PY_CLI),
                "freeze",
                "DummyContractId1234567890",
                "--key",
                str(key_file),
                "--dir",
                str(EXAMPLE_DIR),
                "--skip-preflight-get",
                "--dry-run",
                "--out-params",
                str(py_frozen_params),
            ],
            capture_output=True,
            text=True,
            check=True,
        )

        # Deterministic Ed25519 + CBOR + tar.xz + 32-byte public params -> MUST be 100% byte-identical!
        assert py_frozen.read_bytes() == rust_frozen.read_bytes(), "Ed25519 frozen state bytes differ!"
        assert rust_frozen_params.read_bytes() == pk, "Rust freeze --out-params mismatch!"
        assert py_frozen_params.read_bytes() == pk, "Python freeze --out-params mismatch!"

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

        # 4. Pre-flight linter & inspect Ref contracts parity on a test site with hazards
        lint_dir = tmp / "lint-site"
        lint_dir.mkdir()
        (lint_dir / "index.html").write_text(
            '<!doctype html><script src="https://cdn.example.com/a.js"></script>'
            '<a href="http://127.0.0.1:7509/v1/contract/web/9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9/">x</a>'
            '<script>new Worker("./w.js")</script>',
            encoding="utf-8",
        )
        (lint_dir / "webapp-id.txt").write_text("old", encoding="utf-8")
        lint_state = tmp / "lint.state"

        r_lint = subprocess.run(
            [str(rust_bin), "publish-immutable", str(lint_dir), "--dry-run", "--out-state", str(lint_state)],
            capture_output=True,
            text=True,
            check=True,
        )
        p_lint = subprocess.run(
            [sys.executable, str(PY_CLI), "publish-immutable", str(lint_dir), "--dry-run"],
            capture_output=True,
            text=True,
            check=True,
        )
        for label, stderr in [("Rust", r_lint.stderr), ("Python", p_lint.stderr)]:
            assert "webapp-id.txt" in stderr, f"{label} missed stale file warning: {stderr}"
            assert "External CDN" in stderr, f"{label} missed CDN warning: {stderr}"
            assert "127.0.0.1" in stderr, f"{label} missed localhost warning: {stderr}"
            assert "new Worker" in stderr, f"{label} missed Worker warning: {stderr}"
            assert "9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9" in stderr, f"{label} missed ref container warning: {stderr}"

        for label, cmd in [
            ("Rust", [str(rust_bin), "inspect", "--state-file", str(lint_state)]),
            ("Python", [sys.executable, str(PY_CLI), "inspect", "--state-file", str(lint_state)]),
        ]:
            ins = subprocess.run(cmd, capture_output=True, text=True, check=True)
            assert "Ref contracts:" in ins.stdout and "9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9" in ins.stdout, (
                f"{label} inspect missed Ref contracts: {ins.stdout}"
            )

        # 5. Way 2 --contract-wasm re-seeding verification (match succeeds, mismatch aborts)
        dummy_wasm = tmp / "dummy-website-contract.wasm"
        dummy_wasm.write_bytes(b"\x00asm\x01\x00\x00\x00fake-ed25519-contract")
        expected_way2_id, expected_way2_code = mod.derive_contract_id(dummy_wasm.read_bytes(), pk)

        for label, base_cmd in [
            ("Rust", [str(rust_bin)]),
            ("Python", [sys.executable, str(PY_CLI)]),
        ]:
            ok = subprocess.run(
                base_cmd + [
                    "freeze", expected_way2_id,
                    "--key", str(key_file),
                    "--dir", str(EXAMPLE_DIR),
                    "--skip-preflight-get",
                    "--dry-run",
                    "--contract-wasm", str(dummy_wasm),
                ],
                capture_output=True, text=True, check=True,
            )
            assert f"Contract WASM: VERIFIED (CodeHash {expected_way2_code}" in ok.stdout, (
                f"{label} freeze --contract-wasm verification missing: {ok.stdout}"
            )
            bad = subprocess.run(
                base_cmd + [
                    "freeze", "WrongContractId1234567890",
                    "--key", str(key_file),
                    "--dir", str(EXAMPLE_DIR),
                    "--skip-preflight-get",
                    "--dry-run",
                    "--contract-wasm", str(dummy_wasm),
                ],
                capture_output=True, text=True,
            )
            assert bad.returncode != 0, f"{label} freeze should fail on mismatched --contract-wasm"

            ins_ok = subprocess.run(
                base_cmd + [
                    "inspect", "--state-file", str(rust_frozen),
                    "--key", str(key_file),
                    "--contract-wasm", str(dummy_wasm),
                ],
                capture_output=True, text=True, check=True,
            )
            assert expected_way2_id in ins_ok.stdout, f"{label} inspect offline Way 2 WASM failed: {ins_ok.stdout}"

    print("ALL PARITY & CRYPTO CROSS-VERIFICATION TESTS PASSED!")


if __name__ == "__main__":
    main()

# freenet-immutable

Publish **permanently immutable** websites on Freenet using **stock `fdev`** (no custom fork required):

1. **Way 1 — Natively Immutable (`publish-immutable`):** Content-addressed web container ([`contracts/immutable-web-container`](contracts/immutable-web-container/src/lib.rs)) where `parameters[0..32] == BLAKE3(state)`. **No signing key ever exists**, immutability is mathematically provable to any visitor, and anyone can republish the exact archive to the exact same URL even after full network eviction.
2. **Way 2 — Freeze Existing Site (`freeze`):** Permanently locks an already-published Ed25519 Freenet website at its **same URL** by signing and pushing `version = 4294967295` (`u32::MAX`) via stock `fdev execute update --as-state`, with mandatory readback + `HTTP 200` verification and optional `--shred-key`.
3. **Inspect (`inspect`):** Detects `MUTABLE`, `FROZEN (u32::MAX)`, or cryptographically `VERIFIED IMMUTABLE` (verifying `<CONTRACT_ID> == BLAKE3(CodeHash(immutable_wasm) || BLAKE3(state))`).

---

## Source Code & Precompiled Binaries

- **Source code** (Rust CLI, WASM contract, single-file zero-dependency [`freenet-immutable.py`](freenet-immutable.py), and 14-language Freenet web app [`site/`](site/)): hosted on **both** Hive and GitHub:
  - **Hive (Freenet):** `hive://EmzTkQsZyjpJASb4RtLkU6XCPcjC7YV6Mw6XBzQLqjUS/freenet-immutable`
  - **GitHub:** `https://github.com/HostFat/freenet-immutable`
- **Precompiled binaries** (Windows, Linux, macOS + `SHA256SUMS.txt` / `BLAKE3SUMS.txt`): built automatically via GitHub Actions and available **only on GitHub Releases** (`https://github.com/HostFat/freenet-immutable/releases`).

---

## Quick Start

### Option A — Single-file Python 3 script (zero `pip install`, readable source)

```bash
# Way 1: publish a new natively immutable website (zero private keys)
python freenet-immutable.py publish-immutable ./dist

# Way 2: freeze an existing Ed25519 website at the same URL
python freenet-immutable.py freeze <CONTRACT_ID> --key <key-name>

# Inspect any site
python freenet-immutable.py inspect <CONTRACT_ID>
```

### Option B — Native Rust CLI (`freenet-immutable`)

Download the binary for your OS from **GitHub Releases**, or build from source:

```bash
cargo build --release
```

```bash
# Way 1: natively immutable site
freenet-immutable publish-immutable ./dist --dry-run
freenet-immutable publish-immutable ./dist

# Way 2: freeze existing Ed25519 site at u32::MAX (same URL)
freenet-immutable freeze <CONTRACT_ID> --key <key-name> --dry-run
freenet-immutable freeze <CONTRACT_ID> --key <key-name>
freenet-immutable freeze <CONTRACT_ID> --key <key-name> --dir ./final-dist --shred-key

# Inspect any published site
freenet-immutable inspect <CONTRACT_ID>
```

*(Both `freenet-immutable` and `freenet-immutable.py` produce **bit-for-bit identical** states and Contract IDs.)*

---

## Live Freenet Sites

- **Interactive Guide & Browser Packager (14 languages):**
  - Contract ID: `C4PHBdjd31UeNS6LCbBAC69wcCrJpxovNi3t4HihJ6p6`
  - Local gateway URL: `http://127.0.0.1:7509/v1/contract/web/C4PHBdjd31UeNS6LCbBAC69wcCrJpxovNi3t4HihJ6p6/`
- **Live Immutable Example (`examples/hello-immutable/`):**
  - Contract ID: `9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9`
  - Contract CodeHash: `HTspBU1eHTeGYqVndGucSQ4ZHnGb1Wv5b6bxWNiqPHH6`
  - Local gateway URL: `http://127.0.0.1:7509/v1/contract/web/9MSy8qhSUWGXvGfPZsjH1WJhSiN8F2GJnzmmmEVaTGk9/`

Reproduce the example's exact Contract ID locally without publishing:

```bash
freenet-immutable publish-immutable examples/hello-immutable --dry-run
python freenet-immutable.py publish-immutable examples/hello-immutable --dry-run
```

---

## Reproducible Contract WASM Build

```powershell
# Windows
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts\build-contract.ps1
```

```bash
# Linux / macOS
./scripts/build-contract.sh
```

## License

Licensed under **GNU Lesser General Public License v3.0 only (`LGPL-3.0-only`)** — matching `freenet-stdlib`. See [`LICENSE`](LICENSE).

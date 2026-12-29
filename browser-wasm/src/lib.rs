//! Minimal zero-bindgen browser WASM helper for `freenet-immutable`:
//! takes raw deterministic `.tar` bytes + `immutable_web_container.wasm` bytes,
//! compresses `.tar` -> standard `.tar.xz` via pure-Rust `lzma-rust2`, wraps in
//! Freenet's immutable WebApp state framing, and returns:
//!   `[state_len: u32 LE][state_bytes][params_32][contract_id_utf8_len: u32 LE][contract_id_utf8][code_hash_utf8_len: u32 LE][code_hash_utf8]`

use lzma_rust2::{XzOptions, XzWriter};
use std::io::Write;
use std::slice;

/// CBOR bytes of `{ "immutable": true, "format": 1 }` (20 bytes, matches Rust `ciborium`).
const IMMUTABLE_META_CBOR: &[u8] = &[
    0xA2, 0x69, b'i', b'm', b'm', b'u', b't', b'a', b'b', b'l', b'e', 0xF5, 0x66, b'f', b'o',
    b'r', b'm', b'a', b't', 0x01,
];

use std::sync::Mutex;

static LAST_RESULT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        unsafe {
            let _ = Vec::from_raw_parts(ptr, 0, len);
        }
    }
}

#[no_mangle]
pub extern "C" fn result_ptr() -> *const u8 {
    LAST_RESULT.lock().map(|v| v.as_ptr()).unwrap_or(std::ptr::null())
}

#[no_mangle]
pub extern "C" fn result_len() -> usize {
    LAST_RESULT.lock().map(|v| v.len()).unwrap_or(0)
}

/// Compresses `tar_bytes` -> `.tar.xz`, builds immutable Freenet state & 32-byte BLAKE3 params,
/// and derives the Base58 Contract ID & CodeHash against `wasm_bytes`. Returns 0 on success.
#[no_mangle]
pub extern "C" fn pack_tar_to_immutable_state(
    tar_ptr: *const u8,
    tar_len: usize,
    wasm_ptr: *const u8,
    wasm_len: usize,
) -> u32 {
    if tar_ptr.is_null() || tar_len == 0 || wasm_ptr.is_null() || wasm_len == 0 {
        return 1;
    }
    let tar_bytes = unsafe { slice::from_raw_parts(tar_ptr, tar_len) };
    let wasm_bytes = unsafe { slice::from_raw_parts(wasm_ptr, wasm_len) };

    let options = XzOptions::with_preset(6);
    let mut xz_bytes = Vec::new();
    let mut writer = match XzWriter::new(&mut xz_bytes, options) {
        Ok(w) => w,
        Err(_) => return 2,
    };
    if writer.write_all(tar_bytes).is_err() {
        return 3;
    }
    if writer.finish().is_err() {
        return 4;
    }

    let total_state_len = 8 + IMMUTABLE_META_CBOR.len() + 8 + xz_bytes.len();
    if total_state_len > 50 * 1024 * 1024 {
        return 5;
    }

    let mut state = Vec::with_capacity(total_state_len);
    state.extend_from_slice(&(IMMUTABLE_META_CBOR.len() as u64).to_be_bytes());
    state.extend_from_slice(IMMUTABLE_META_CBOR);
    state.extend_from_slice(&(xz_bytes.len() as u64).to_be_bytes());
    state.extend_from_slice(&xz_bytes);

    let params = *blake3::hash(&state).as_bytes();
    let code_hash = *blake3::hash(wasm_bytes).as_bytes();

    let mut id_hasher = blake3::Hasher::new();
    id_hasher.update(&code_hash);
    id_hasher.update(&params);
    let instance_id = *id_hasher.finalize().as_bytes();

    let id_str = bs58::encode(instance_id)
        .with_alphabet(bs58::Alphabet::BITCOIN)
        .into_string();
    let code_str = bs58::encode(code_hash)
        .with_alphabet(bs58::Alphabet::BITCOIN)
        .into_string();

    let mut out = Vec::with_capacity(4 + state.len() + 32 + 4 + id_str.len() + 4 + code_str.len());
    out.extend_from_slice(&(state.len() as u32).to_le_bytes());
    out.extend_from_slice(&state);
    out.extend_from_slice(&params);
    out.extend_from_slice(&(id_str.len() as u32).to_le_bytes());
    out.extend_from_slice(id_str.as_bytes());
    out.extend_from_slice(&(code_str.len() as u32).to_le_bytes());
    out.extend_from_slice(code_str.as_bytes());

    if let Ok(mut guard) = LAST_RESULT.lock() {
        *guard = out;
        0
    } else {
        6
    }
}

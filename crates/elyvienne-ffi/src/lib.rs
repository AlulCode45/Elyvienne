pub mod buffer;
pub mod client;
mod config;
pub mod error;

pub use buffer::ElyvienneBuffer;
pub use client::ElyvienneClient;
pub use error::*;

use std::ffi::{CStr, c_char};
use std::fs::File;
use std::io::{BufReader, Cursor};
use std::path::Path;
use std::ptr;

const VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

#[unsafe(no_mangle)]
pub extern "C" fn elyvienne_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}

/// # Safety
/// `config_json` must be a valid NUL-terminated UTF-8 C string, and `out_client` must be a valid
/// writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elyvienne_client_new(
    config_json: *const c_char,
    out_client: *mut *mut ElyvienneClient,
) -> i32 {
    if config_json.is_null() || out_client.is_null() {
        return ELYVIENNE_ERR_NULL_POINTER;
    }
    unsafe {
        *out_client = ptr::null_mut();
    }

    let Ok(cfg_str) = (unsafe { CStr::from_ptr(config_json) }).to_str() else {
        return ELYVIENNE_ERR_INVALID_UTF8;
    };

    match ElyvienneClient::from_config_json(cfg_str) {
        Ok(client) => {
            unsafe {
                *out_client = Box::into_raw(Box::new(client));
            }
            ELYVIENNE_OK
        }
        Err(code) => code,
    }
}

/// # Safety
/// `client` must be a valid pointer returned by `elyvienne_client_new`. `enc_path` must be a
/// valid NUL-terminated UTF-8 path. `expected_resource_id` may be null or a valid UTF-8 string.
/// `out_plaintext` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elyvienne_decrypt_file(
    client: *const ElyvienneClient,
    enc_path: *const c_char,
    expected_resource_id: *const c_char,
    out_plaintext: *mut ElyvienneBuffer,
) -> i32 {
    if client.is_null() || enc_path.is_null() || out_plaintext.is_null() {
        return ELYVIENNE_ERR_NULL_POINTER;
    }
    unsafe {
        *out_plaintext = ElyvienneBuffer::empty();
    }

    let Ok(path_str) = (unsafe { CStr::from_ptr(enc_path) }).to_str() else {
        return ELYVIENNE_ERR_INVALID_UTF8;
    };
    let expected_res = match unsafe { parse_optional_cstr(expected_resource_id) } {
        Ok(v) => v,
        Err(code) => return code,
    };

    let Ok(file) = File::open(Path::new(path_str)) else {
        return ELYVIENNE_ERR_FILE_NOT_FOUND;
    };
    let mut reader = BufReader::new(file);
    let client_ref = unsafe { &*client };

    match client_ref.decrypt_reader(&mut reader, expected_res) {
        Ok(pt) => {
            unsafe {
                *out_plaintext = ElyvienneBuffer::from_vec(pt);
            }
            ELYVIENNE_OK
        }
        Err(code) => code,
    }
}

/// # Safety
/// `client` must be a valid pointer returned by `elyvienne_client_new`. `enc_data` must point to
/// `enc_len` readable bytes. `expected_resource_id` may be null or a valid UTF-8 string.
/// `out_plaintext` must be a valid writable pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elyvienne_decrypt_bytes(
    client: *const ElyvienneClient,
    enc_data: *const u8,
    enc_len: usize,
    expected_resource_id: *const c_char,
    out_plaintext: *mut ElyvienneBuffer,
) -> i32 {
    if client.is_null() || enc_data.is_null() || out_plaintext.is_null() {
        return ELYVIENNE_ERR_NULL_POINTER;
    }
    unsafe {
        *out_plaintext = ElyvienneBuffer::empty();
    }

    let expected_res = match unsafe { parse_optional_cstr(expected_resource_id) } {
        Ok(v) => v,
        Err(code) => return code,
    };

    let slice = unsafe { std::slice::from_raw_parts(enc_data, enc_len) };
    let mut cursor = Cursor::new(slice);
    let client_ref = unsafe { &*client };

    match client_ref.decrypt_reader(&mut cursor, expected_res) {
        Ok(pt) => {
            unsafe {
                *out_plaintext = ElyvienneBuffer::from_vec(pt);
            }
            ELYVIENNE_OK
        }
        Err(code) => code,
    }
}

/// # Safety
/// `client` must be null or a valid pointer returned by `elyvienne_client_new`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elyvienne_cache_clear(client: *const ElyvienneClient) {
    if !client.is_null() {
        let client_ref = unsafe { &*client };
        client_ref.clear_cache();
    }
}

/// # Safety
/// `buf` must have been produced by `elyvienne_decrypt_file` or `elyvienne_decrypt_bytes` and
/// must not be freed more than once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elyvienne_buffer_free(buf: ElyvienneBuffer) {
    unsafe {
        ElyvienneBuffer::zeroize_and_free(buf);
    }
}

/// # Safety
/// `client` must be null or a valid pointer returned by `elyvienne_client_new`, and must not be
/// freed more than once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elyvienne_client_free(client: *mut ElyvienneClient) {
    if !client.is_null() {
        let mut boxed = unsafe { Box::from_raw(client) };
        boxed.abort_sse();
        drop(boxed);
    }
}

unsafe fn parse_optional_cstr<'a>(ptr: *const c_char) -> Result<Option<&'a str>, i32> {
    if ptr.is_null() {
        return Ok(None);
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map(Some)
        .map_err(|_| ELYVIENNE_ERR_INVALID_UTF8)
}

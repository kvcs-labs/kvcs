// SPDX-License-Identifier: Apache-2.0
//! Byte-oriented C ABI. All repository semantics live in kvcs-repo.

use std::{panic::catch_unwind, path::Path, ptr, slice, str};

pub struct KvcsResult {
    status: i32,
    bytes: Vec<u8>,
}

impl KvcsResult {
    fn error(code: &str) -> Self {
        Self {
            status: 1,
            bytes: code.as_bytes().to_vec(),
        }
    }
}

/// Run one repository request. The caller owns the returned handle.
///
/// # Safety
/// The two input ranges must be readable and immutable for this call. A null
/// input is rejected. Pass the returned handle to `kvcs_v1_result_free` once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kvcs_v1_execute(
    path: *const u8,
    path_len: u32,
    input: *const u8,
    input_len: u32,
) -> *mut KvcsResult {
    let result = catch_unwind(|| {
        if path.is_null()
            || input.is_null()
            || path_len == 0
            || input_len == 0
            || path_len as usize > isize::MAX as usize
            || input_len as usize > isize::MAX as usize
        {
            return KvcsResult::error("INVALID_INPUT");
        }
        // Inputs are borrowed only within this call.
        let path = unsafe { slice::from_raw_parts(path, path_len as usize) };
        let input = unsafe { slice::from_raw_parts(input, input_len as usize) };
        let Ok(path) = str::from_utf8(path) else {
            return KvcsResult::error("INVALID_INPUT");
        };
        match kvcs_repo::execute_json(Path::new(path), input) {
            Ok(bytes) if u32::try_from(bytes.len()).is_ok() => KvcsResult { status: 0, bytes },
            Ok(_) => KvcsResult::error("RESPONSE_TOO_LARGE"),
            Err(error) => KvcsResult::error(error.code()),
        }
    })
    .unwrap_or_else(|_| KvcsResult::error("INTERNAL_ERROR"));
    Box::into_raw(Box::new(result))
}

/// # Safety
/// The handle must be null or an unfreed result returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kvcs_v1_result_status(result: *const KvcsResult) -> i32 {
    unsafe { result.as_ref() }.map_or(1, |r| r.status)
}

/// # Safety
/// The handle must be null or an unfreed result. The returned pointer must
/// not be written to or used after the result is freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kvcs_v1_result_data(result: *const KvcsResult) -> *const u8 {
    unsafe { result.as_ref() }.map_or(ptr::null(), |r| r.bytes.as_ptr())
}

/// # Safety
/// The handle must be null or an unfreed result returned by this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kvcs_v1_result_len(result: *const KvcsResult) -> u32 {
    unsafe { result.as_ref() }.map_or(0, |r| r.bytes.len() as u32)
}

/// # Safety
/// The handle must be null or an unfreed result with no active readers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kvcs_v1_result_free(result: *mut KvcsResult) {
    if !result.is_null() {
        drop(unsafe { Box::from_raw(result) });
    }
}

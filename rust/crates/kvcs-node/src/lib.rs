// SPDX-License-Identifier: Apache-2.0
//! Server-side Node-API binding, also usable from Bun.

use std::path::Path;

use napi::bindgen_prelude::{Buffer, Error, Result};
use napi_derive::napi;

#[napi]
pub fn execute_json(path: String, input: Buffer) -> Result<Buffer> {
    kvcs_repo::execute_json(Path::new(&path), &input)
        .map(Buffer::from)
        .map_err(|error| Error::from_reason(error.code()))
}

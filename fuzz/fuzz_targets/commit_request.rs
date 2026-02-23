// SPDX-License-Identifier: MIT

#![no_main]

use clawmesh_types::CommitRequest;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<CommitRequest>(data);
});

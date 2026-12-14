// SPDX-License-Identifier: GPL-2.0-or-later
#![no_std]
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

//! Raw C declarations for the Tiny-Crypto profile selected at build time.
//!
//! Cargo features and target settings determine which symbols exist and how
//! much space each context needs. Use [BUILD_REPORT] to inspect this build.
//! Prefer the safe `tiny-crypto-rust` crate when it covers your operation.
//!
//! # Safety
//!
//! The caller owns the buffers, key schedules and workspaces passed to C.
//! Keep pointers aligned and valid for their declared lengths, including
//! while C holds a borrowed view. Give C exclusive access to mutable storage.
//! Use in-place operations only where the function permits overlap. Check the
//! function's result before reading outputs and call the matching clear
//! function before reusing storage that holds keys.

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
const _: [(); 4] = [(); core::mem::size_of::<TC_status>()];

/// Resolved capabilities and native settings for this build.
pub const BUILD_REPORT: &str = include_str!(concat!(env!("OUT_DIR"), "/build-report.json"));

#[cfg(all(test, feature = "full"))]
mod block_modes;

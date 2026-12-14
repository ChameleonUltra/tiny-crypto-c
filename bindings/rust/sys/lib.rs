// SPDX-License-Identifier: GPL-2.0-or-later
#![no_std]
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
const _: [(); 4] = [(); core::mem::size_of::<TC_status>()];

/// Resolved capabilities and native settings for this build.
pub const BUILD_REPORT: &str = include_str!(concat!(env!("OUT_DIR"), "/build-report.json"));

#[cfg(all(test, feature = "full"))]
mod block_modes;

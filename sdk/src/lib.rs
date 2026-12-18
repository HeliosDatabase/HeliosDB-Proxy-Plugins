//! Ergonomic Rust SDK for HeliosProxy WASM plugins.
//!
//! Wraps [`helios_plugin_abi`] with:
//! - [`#[plugin_hook]`](plugin_hook) to eliminate `extern "C"` packed-`i64`
//!   pointer/length boilerplate,
//! - [`plugin_exports!`] to emit `alloc`, `dealloc`, and `helios_abi_version`,
//! - [`ABI_VERSION`] and [`negotiate_abi_version`] for major.minor ABI negotiation.

#![cfg_attr(not(test), no_std)]
extern crate alloc;

pub use helios_plugin_abi as abi;
pub use helios_plugin_abi::*;
pub use helios_plugin_macros::plugin_hook;
pub use serde_json;

/// Major ABI version. Incompatible changes bump this number.
pub const ABI_VERSION_MAJOR: u16 = 1;
/// Minor ABI version. Backwards-compatible additions bump this number.
pub const ABI_VERSION_MINOR: u16 = 0;

/// Packed `(major << 16) | minor` ABI version advertised by this SDK.
pub const ABI_VERSION: u32 = pack_abi_version(ABI_VERSION_MAJOR, ABI_VERSION_MINOR);

/// Pack `(major, minor)` into a `u32` ABI version word.
pub const fn pack_abi_version(major: u16, minor: u16) -> u32 {
    ((major as u32) << 16) | (minor as u32)
}

/// Unpack a `u32` ABI version word into `(major, minor)`.
pub const fn unpack_abi_version(version: u32) -> (u16, u16) {
    ((version >> 16) as u16, (version & 0xFFFF) as u16)
}

/// Error returned when host and plugin ABI versions cannot negotiate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiNegotiationError {
    /// Major ABI versions differ (breaking change).
    MajorMismatch { host_major: u16, plugin_major: u16 },
}

/// Negotiate the effective ABI version between a proxy host and a plugin.
///
/// Requires identical major versions and selects the lower minor version.
pub fn negotiate_abi_version(
    host_version: u32,
    plugin_version: u32,
) -> Result<u32, AbiNegotiationError> {
    let (host_major, host_minor) = unpack_abi_version(host_version);
    let (plugin_major, plugin_minor) = unpack_abi_version(plugin_version);
    if host_major != plugin_major {
        return Err(AbiNegotiationError::MajorMismatch {
            host_major,
            plugin_major,
        });
    }
    let negotiated_minor = if host_minor < plugin_minor {
        host_minor
    } else {
        plugin_minor
    };
    Ok(pack_abi_version(host_major, negotiated_minor))
}

/// Serialize a hook output as JSON and pack it into the `(ptr << 32) | len` return word.
pub fn write_json_result<T: serde::Serialize>(value: &T) -> i64 {
    match serde_json::to_vec(value) {
        Ok(bytes) => helios_plugin_abi::write_result(&bytes),
        Err(_) => 0,
    }
}

/// Emit the allocator ABI (`alloc`/`dealloc`) and `helios_abi_version() -> u32`.
#[macro_export]
macro_rules! plugin_exports {
    () => {
        $crate::abi::abi_exports!();

        #[no_mangle]
        pub extern "C" fn helios_abi_version() -> u32 {
            $crate::ABI_VERSION
        }
    };
}

#[cfg(test)]
extern crate self as helios_plugin_sdk;

#[cfg(test)]
mod tests {
    use super::*;

    plugin_exports!();

    #[plugin_hook]
    pub fn pre_query(ctx: QueryContext) -> PreQueryResult {
        if ctx.query.trim().eq_ignore_ascii_case("BLOCK") {
            PreQueryResult::Block {
                reason: "blocked-by-sdk-test".into(),
            }
        } else {
            PreQueryResult::Continue
        }
    }

    #[test]
    fn abi_version_pack_and_unpack() {
        let v = pack_abi_version(1, 3);
        assert_eq!(unpack_abi_version(v), (1, 3));
        assert_eq!(helios_abi_version(), ABI_VERSION);
    }

    #[test]
    fn negotiate_abi_version_picks_minimum_minor_for_matching_major() {
        let host = pack_abi_version(1, 4);
        let plugin = pack_abi_version(1, 2);
        assert_eq!(
            negotiate_abi_version(host, plugin),
            Ok(pack_abi_version(1, 2))
        );
        assert_eq!(
            negotiate_abi_version(pack_abi_version(1, 0), pack_abi_version(1, 5)),
            Ok(pack_abi_version(1, 0))
        );
    }

    #[test]
    fn negotiate_abi_version_rejects_incompatible_major() {
        let err =
            negotiate_abi_version(pack_abi_version(2, 0), pack_abi_version(1, 0)).unwrap_err();
        assert_eq!(
            err,
            AbiNegotiationError::MajorMismatch {
                host_major: 2,
                plugin_major: 1,
            }
        );
    }

    #[test]
    fn plugin_hook_macro_generates_typed_fn_and_abi_shim_signature() {
        // Direct typed calls work cleanly in host unit tests:
        let mut ctx = QueryContext::default();
        ctx.query = "SELECT 1".into();
        assert!(matches!(pre_query(ctx), PreQueryResult::Continue));

        let mut blocked_ctx = QueryContext::default();
        blocked_ctx.query = "BLOCK".into();
        assert!(matches!(
            pre_query(blocked_ctx),
            PreQueryResult::Block { ref reason } if reason == "blocked-by-sdk-test"
        ));

        // Generated extern "C" shim has the exact WASM ABI signature `(i32, i32) -> i64`:
        let _shim: extern "C" fn(i32, i32) -> i64 = __helios_hook_export_pre_query::pre_query;
        // Invalid/zero-length input returns 0 (safe default outcome) without dereferencing:
        assert_eq!(_shim(0, 0), 0);
    }
}

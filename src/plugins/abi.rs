//! The C-compatible plugin ABI.
//!
//! # Contract
//!
//! A plugin is a shared library exporting exactly one symbol:
//!
//! - [`INIT_SYMBOL`] (`opencleaner_plugin_init`) with the signature
//!   [`PluginInitFn`]: `unsafe extern "C" fn() -> *const PluginDescriptorV1`.
//!
//! The returned descriptor must stay valid until its `release` callback has
//! been called. The host:
//!
//! 1. loads the library,
//! 2. resolves the init symbol and calls it once,
//! 3. checks [`PluginDescriptorV1::api_version`] against [`ABI_VERSION`],
//! 4. calls `initialize(state)` before use and `cleanup(state)` afterwards,
//! 5. calls `release(state)` exactly once when unloading.
//!
//! String fields are NUL-terminated UTF-8. Operation strings passed to the
//! `handle` callback are NUL-terminated UTF-8 without interior NUL bytes.
//!
//! # Thread safety
//!
//! The host may call the plugin from any thread: all callbacks must be
//! thread-safe.
//!
//! # Safety
//!
//! The descriptor crosses an FFI boundary. Plugin authors must uphold this
//! contract; the loader validates the ABI version, rejects null strings and
//! requires valid UTF-8.
//!
//! A complete plugin-author guide lives in `docs/plugin-development.md` in
//! the repository.
#![allow(unsafe_code)] // The ABI boundary is inherently unsafe; see the module docs.

use std::ffi::{c_char, c_int, c_void};

/// Version of the C ABI described in this module.
///
/// Incompatible changes bump this value.
pub const ABI_VERSION: u32 = 1;

/// Symbol a plugin must export.
pub const INIT_SYMBOL: &[u8] = b"opencleaner_plugin_init\0";

/// Signature of the plugin entry point.
///
/// # Safety
///
/// The returned pointer must be null or point to a descriptor that remains
/// valid until its `release` callback is called.
pub type PluginInitFn = unsafe extern "C" fn() -> *const PluginDescriptorV1;

/// C-compatible descriptor returned by a plugin entry point.
///
/// Return codes of `initialize`, `cleanup` and `handle` are `0` for success
/// and non-zero for failure.
///
/// # Safety
///
/// Every non-null string pointer must reference a valid NUL-terminated UTF-8
/// string for the lifetime of the descriptor, and `state` must be valid for
/// the callbacks.
#[repr(C)]
pub struct PluginDescriptorV1 {
    /// ABI version of this descriptor (see [`ABI_VERSION`]).
    pub api_version: u32,
    /// NUL-terminated plugin ID (e.g. `com.example.plugin`).
    pub id: *const c_char,
    /// NUL-terminated plugin name.
    pub name: *const c_char,
    /// NUL-terminated plugin version.
    pub version: *const c_char,
    /// NUL-terminated description.
    pub description: *const c_char,
    /// Opaque plugin state passed to the callbacks.
    pub state: *mut c_void,
    /// Called before the plugin is used. Returns 0 on success.
    pub initialize: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    /// Called when the host stops using the plugin. Returns 0 on success.
    pub cleanup: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    /// Called for operations; the second argument is an operation string.
    pub handle: Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int>,
    /// Called exactly once when the plugin is unloaded.
    pub release: Option<unsafe extern "C" fn(*mut c_void)>,
}

/// A [`PluginDescriptorV1`] usable in a `static`.
///
/// Raw pointers are not `Sync`, so a descriptor cannot live in a `static`
/// directly. This wrapper asserts the descriptor is immutable and that its
/// callbacks are thread-safe, as the ABI contract requires.
pub struct StaticDescriptor(PluginDescriptorV1);

// SAFETY: the descriptor is never mutated after initialization, and the ABI
// contract requires plugin callbacks to be thread-safe.
unsafe impl Sync for StaticDescriptor {}

impl StaticDescriptor {
    /// Wrap a descriptor for use in a `static`.
    pub const fn new(descriptor: PluginDescriptorV1) -> Self {
        StaticDescriptor(descriptor)
    }

    /// A pointer to the wrapped descriptor.
    pub fn get(&self) -> *const PluginDescriptorV1 {
        std::ptr::from_ref(&self.0)
    }

    /// A reference to the wrapped descriptor.
    pub fn descriptor(&self) -> &PluginDescriptorV1 {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn noop_cleanup(_state: *mut c_void) -> c_int {
        0
    }

    static DESCRIPTOR: StaticDescriptor = StaticDescriptor::new(PluginDescriptorV1 {
        api_version: ABI_VERSION,
        id: c"test".as_ptr(),
        name: c"test".as_ptr(),
        version: c"0.1.0".as_ptr(),
        description: c"test".as_ptr(),
        state: std::ptr::null_mut(),
        initialize: None,
        cleanup: Some(noop_cleanup),
        handle: None,
        release: None,
    });

    #[test]
    fn static_descriptor_exposes_its_contents() {
        let pointer = DESCRIPTOR.get();
        assert!(!pointer.is_null());

        // SAFETY: the pointer references the static descriptor.
        let descriptor = unsafe { &*pointer };
        assert_eq!(descriptor.api_version, ABI_VERSION);
        assert!(descriptor.cleanup.is_some());
    }
}

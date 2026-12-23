# Writing an OpenCleaner plugin

OpenCleaner plugins are native shared libraries loaded in-process by the host.
This guide covers the C ABI contract, a complete Rust example, the host-side
loading API, security, and troubleshooting.

> **Security:** native plugins run in-process and are **not sandboxed**. Only
> load libraries you trust.

## 1. How a plugin is discovered

A plugin is a shared library (`.dll` on Windows, `.so` on Linux, `.dylib` on
macOS) that exports exactly one symbol:

```
opencleaner_plugin_init
```

with the signature

```c
const PluginDescriptorV1 *opencleaner_plugin_init(void);
```

The host loads the library with `LoadLibrary` / `dlopen`, resolves the symbol,
calls it once, and validates the returned descriptor.

## 2. The descriptor contract

The descriptor (`PluginDescriptorV1`, ABI version 1) is a `#[repr(C)]` struct:

| Field | Type | Meaning |
|-------|------|---------|
| `api_version` | `uint32_t` | ABI version, must equal `ABI_VERSION` (1) |
| `id` | `const char *` | NUL-terminated UTF-8, e.g. `com.example.plugin` |
| `name` | `const char *` | NUL-terminated UTF-8 |
| `version` | `const char *` | NUL-terminated UTF-8, e.g. `0.1.0` |
| `description` | `const char *` | NUL-terminated UTF-8 |
| `state` | `void *` | Opaque state passed to every callback (may be `NULL`) |
| `initialize` | `int (*)(void *)` | Optional; called before use, `0` = success |
| `cleanup` | `int (*)(void *)` | Optional; called when the host stops using it |
| `handle` | `int (*)(void *, const char *)` | Optional; operation label, `0` = success |
| `release` | `void (*)(void *)` | Optional; called exactly once on unload |

Call order guaranteed by the host:

1. `opencleaner_plugin_init()` - returns the descriptor
2. `initialize(state)` - before the plugin is used
3. `handle(state, operation)` - zero or more times
4. `cleanup(state)` - when the host stops using the plugin
5. `release(state)` - exactly once, when the library is unloaded

The descriptor must stay valid until `release` has been called.

### Thread safety

The host may call the plugin from any thread. All callbacks must be
thread-safe.

### Operation labels

`handle` receives a NUL-terminated UTF-8 string without interior NUL bytes:

| Label | Origin |
|-------|--------|
| `status` | `PluginOperation::Status` |
| `scan:<path>` | `PluginOperation::ScanDirectory` |
| `cleanup:<path>:<true\|false>` | `PluginOperation::Cleanup` |
| `custom:<name>` | `PluginOperation::Custom` |

Unknown labels must be ignored (return `0`).

## 3. Versioning

| Version | Meaning | Rules |
|---------|---------|-------|
| ABI version | Binary layout of the descriptor | Must match exactly; mismatches are rejected at load |
| API version | Capabilities | Same major, plugin minor ≤ host minor |
| Crate version | Rust API | SemVer from 1.0 |

## 4. Complete Rust example

`Cargo.toml`:

```toml
[package]
name = "hello-plugin"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
opencleaner = "0.1"
```

`src/lib.rs`:

```rust,ignore
use opencleaner::plugins::abi::{ABI_VERSION, PluginDescriptorV1, StaticDescriptor};
use std::ffi::{c_char, c_int, c_void};

unsafe extern "C" fn initialize(_state: *mut c_void) -> c_int {
    // Set up resources; return non-zero on failure.
    0
}

unsafe extern "C" fn cleanup(_state: *mut c_void) -> c_int {
    0
}

unsafe extern "C" fn handle(_state: *mut c_void, _operation: *const c_char) -> c_int {
    0
}

unsafe extern "C" fn release(_state: *mut c_void) {
    // Free anything allocated for `state`.
}

static DESCRIPTOR: StaticDescriptor = StaticDescriptor::new(PluginDescriptorV1 {
    api_version: ABI_VERSION,
    id: c"com.example.hello".as_ptr(),
    name: c"Hello Plugin".as_ptr(),
    version: c"0.1.0".as_ptr(),
    description: c"An example OpenCleaner plugin".as_ptr(),
    state: std::ptr::null_mut(),
    initialize: Some(initialize),
    cleanup: Some(cleanup),
    handle: Some(handle),
    release: Some(release),
});

#[unsafe(no_mangle)]
pub extern "C" fn opencleaner_plugin_init() -> *const PluginDescriptorV1 {
    DESCRIPTOR.get()
}
```

> `#[unsafe(no_mangle)]` is required in Rust 2024; in earlier editions write
> `#[no_mangle]`.

If `state` points to heap data (for example a leaked `Box`), free it in
`release`.

## 5. Host-side loading

```rust,no_run
use opencleaner::plugins::{PluginLoader, PluginRegistry};

fn main() -> Result<(), opencleaner::Error> {
    // Inspect a plugin without keeping it loaded.
    let metadata = PluginLoader::inspect(std::path::Path::new("hello_plugin.dll"))?;
    println!("{} {}", metadata.name, metadata.version);

    // Discover every plugin in the standard directory.
    let outcome = PluginLoader::discover_default()?;
    for plugin in outcome.plugins() {
        println!("found {} at {}", plugin.metadata.id, plugin.path.display());
    }

    // Load and register one plugin.
    let plugin = PluginLoader::load(std::path::Path::new("hello_plugin.dll"))?;
    let mut registry = PluginRegistry::default();
    registry.register(Box::new(plugin))?;
    registry.initialize_all();

    Ok(())
}
```

## 6. Testing your plugin

1. Build the plugin: `cargo build --release` (output in `target/release/`).
2. Inspect it from a host test with `PluginLoader::inspect(&path)`.
3. Exercise callbacks by loading it and calling `initialize`, `handle` and
   `cleanup` through the `NativePlugin` trait.
4. Always unload before asserting on `release` side effects.

## 7. Troubleshooting

| Symptom | Cause |
|---------|-------|
| `missing plugin entry point` | Symbol not exported - check `#[unsafe(no_mangle)]` and `crate-type = ["cdylib"]` |
| `incompatible plugin ABI version` | Descriptor `api_version` does not match the host's `ABI_VERSION` |
| `plugin descriptor has a null <field>` | A string pointer is `NULL` |
| `<field> is not valid UTF-8` | Strings must be NUL-terminated UTF-8 |
| `incompatible plugin API version` | `PluginMetadata::api_version` major does not match the host |

## 8. Safety rules for plugin authors

- Never read or write memory you do not own.
- Keep the descriptor alive until `release` is called.
- Be thread-safe in every callback.
- Never panic across the FFI boundary: a panic in an `extern "C"` callback aborts
  the process. Catch panics inside your callbacks.
- Keep `state` valid for the lifetime of the plugin.

//! Integration test exercising the public API as an external consumer.
//!
//! This test only uses items reachable through the crate's public API,
//! so it catches accidental breaking changes to the exported surface.

use opencleaner::config::CleaningConfig;
use opencleaner::prelude::*;

#[test]
fn engine_can_be_initialized_from_public_api() {
    let engine = Engine::with_defaults().expect("engine initializes");

    assert!(engine.is_dry_run(), "dry-run is the default");
    assert!(engine.requires_approval(), "approval is the default");
    assert_eq!(engine.platform_name(), platform_name());
    assert!(
        !engine.rules().rules().is_empty(),
        "default rule set is loaded"
    );
    assert!(
        engine.plugins().list_ids().is_empty(),
        "no plugins are loaded at startup"
    );
}

#[test]
fn configuration_round_trip_via_public_api() {
    let mut engine = Engine::with_defaults().expect("engine initializes");

    engine.add_exclusion("*.bak").expect("valid pattern");
    engine
        .update_config(|config| config.cleaning.include_logs = false)
        .expect("valid update");

    assert!(
        engine
            .config()
            .cleaning
            .exclusions
            .iter()
            .any(|pattern| pattern == "*.bak")
    );
    assert!(!engine.config().cleaning.include_logs);
}

#[test]
fn builder_accepts_config_conversions() {
    let config: OpenCleanerConfig = CleaningConfig {
        dry_run: false,
        ..CleaningConfig::default()
    }
    .into();

    let engine = Engine::builder()
        .config(config)
        .build()
        .expect("engine initializes");

    assert!(!engine.is_dry_run());
}

#[test]
fn invalid_configuration_returns_config_error() {
    let mut config = OpenCleanerConfig::default();
    config.cleaning.exclusions.push(String::new());

    match Engine::new(config) {
        Ok(_) => panic!("invalid configuration must be rejected"),
        Err(Error::Config(message)) => assert!(message.contains("exclusion")),
        // `Error` is `#[non_exhaustive]`, so a wildcard arm is required.
        Err(other) => panic!("unexpected error: {other}"),
    }
}

#[test]
fn platform_detection_succeeds_on_supported_host() {
    let platform = current_platform().expect("supported host");

    // `Platform` is `#[non_exhaustive]`; matching known variants is fine.
    assert!(matches!(
        platform,
        Platform::Windows | Platform::Linux | Platform::Macos
    ));
}

// SPDX-License-Identifier: MIT
// See LICENSE and NOTICE for copyright notices and Reformed Agent attribution.

use hermes_config::{GatewayConfig, LlmProviderConfig};

use super::tests::EnvGuard;
use super::{hydrate_env_from_config, normalize_env_component};
use crate::test_env_lock;

fn build_provider_fixture() -> GatewayConfig {
    let mut cfg = GatewayConfig::default();
    cfg.llm_providers
        .insert("empty-one".to_string(), LlmProviderConfig::default());
    cfg.llm_providers.insert(
        "empty-two".to_string(),
        LlmProviderConfig {
            model: Some(String::new()),
            base_url: Some(String::new()),
            api_key: Some(String::new()),
            ..LlmProviderConfig::default()
        },
    );
    cfg.llm_providers.insert(
        "---alpha---".to_string(),
        LlmProviderConfig {
            model: Some("alpha-chat".to_string()),
            base_url: Some("https://ignored.invalid/v1".to_string()),
            api_key: Some("example-alpha-val".to_string()),
            ..LlmProviderConfig::default()
        },
    );
    cfg.llm_providers.insert(
        "_beta.v2_".to_string(),
        LlmProviderConfig {
            model: Some(String::new()),
            base_url: Some("https://beta.invalid/v1".to_string()),
            api_key: None,
            ..LlmProviderConfig::default()
        },
    );
    cfg
}

#[test]
fn skips_empty_providers_and_hydrates_populated_fields() {
    let _lock = test_env_lock::lock();
    let keys = [
        "HERMES_MAX_TURNS",
        "HERMES_ALLOW_PRIVATE_URLS",
        "HERMES_PROVIDER_ALPHA_MODEL",
        "HERMES_PROVIDER_ALPHA_BASE_URL",
        "HERMES_PROVIDER_ALPHA_API_KEY",
        "HERMES_PROVIDER_BETA_V2_MODEL",
        "HERMES_PROVIDER_BETA_V2_BASE_URL",
        "HERMES_PROVIDER_BETA_V2_API_KEY",
        "HERMES_PROVIDER_EMPTY_ONE_MODEL",
        "HERMES_PROVIDER_EMPTY_ONE_BASE_URL",
        "HERMES_PROVIDER_EMPTY_ONE_API_KEY",
    ];
    let _guard = EnvGuard::capture(&keys);
    for key in keys {
        std::env::remove_var(key);
    }
    std::env::set_var(
        "HERMES_PROVIDER_ALPHA_BASE_URL",
        "https://preset.invalid/v1",
    );

    let applied = hydrate_env_from_config(&build_provider_fixture());
    assert_eq!(applied, 5);
    assert_eq!(
        std::env::var("HERMES_PROVIDER_ALPHA_MODEL").unwrap(),
        "alpha-chat"
    );
    assert_eq!(
        std::env::var("HERMES_PROVIDER_ALPHA_BASE_URL").unwrap(),
        "https://preset.invalid/v1"
    );
    assert_eq!(
        std::env::var("HERMES_PROVIDER_ALPHA_API_KEY").unwrap(),
        "example-alpha-val"
    );
    assert!(std::env::var_os("HERMES_PROVIDER_BETA_V2_MODEL").is_none());
    assert_eq!(
        std::env::var("HERMES_PROVIDER_BETA_V2_BASE_URL").unwrap(),
        "https://beta.invalid/v1"
    );
    assert!(std::env::var_os("HERMES_PROVIDER_BETA_V2_API_KEY").is_none());
    assert!(std::env::var_os("HERMES_PROVIDER_EMPTY_ONE_MODEL").is_none());
}

#[test]
fn normalizes_leading_trailing_and_non_ascii_env_components() {
    assert_eq!(normalize_env_component(""), "");
    assert_eq!(normalize_env_component("---___---"), "");
    assert_eq!(normalize_env_component("-my-provider-"), "MY_PROVIDER");
    assert_eq!(normalize_env_component("é-lab.v1-é"), "LAB_V1");
}

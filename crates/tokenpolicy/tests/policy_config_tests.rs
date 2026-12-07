use tokenpolicy::policy::{Action, PolicyConfig, PolicyError};

#[test]
fn parses_minimal_json_yaml_toml_with_builtin_rules_off_by_default() {
    let json_cfg = PolicyConfig::from_json_str(r#"{"name":"j"}"#).unwrap();
    assert_eq!(json_cfg.name, "j");
    assert!(!json_cfg.builtin_rules);
    assert!(json_cfg.effective_rules().is_empty());

    let yaml_cfg = PolicyConfig::from_yaml_str("name: y\nmax_tokens: 128\n").unwrap();
    assert_eq!(yaml_cfg.name, "y");
    assert_eq!(yaml_cfg.max_tokens, Some(128));
    assert!(!yaml_cfg.builtin_rules);

    let toml_cfg = PolicyConfig::from_toml_str("name = \"t\"\nmax_bytes = 512\n").unwrap();
    assert_eq!(toml_cfg.name, "t");
    assert_eq!(toml_cfg.max_bytes, Some(512));
    assert!(!toml_cfg.builtin_rules);
}

#[test]
fn builtin_rules_are_opt_in() {
    let cfg = PolicyConfig::from_json_str(r#"{"name":"strict","builtin_rules":true}"#).unwrap();
    let rules = cfg.effective_rules();
    assert!(!rules.is_empty());
    assert!(rules.iter().any(|r| r.action == Action::Block));
}

#[test]
fn invalid_regex_and_unsupported_extension_return_errors() {
    let bad_regex = PolicyConfig::from_json_str(
        r#"{"name":"bad","rules":[{"id":"r1","pattern":"[unclosed","is_regex":true,"action":"block"}]}"#,
    );
    assert!(matches!(bad_regex, Err(PolicyError::InvalidRegex { .. })));

    let bad_ext = PolicyConfig::from_file("/tmp/policy.ini");
    assert!(matches!(bad_ext, Err(PolicyError::UnsupportedFormat(_))));
}

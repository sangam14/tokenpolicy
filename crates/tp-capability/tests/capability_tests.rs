use tp_capability::{CapabilityDecision, CapabilityGuard, CapabilityPolicy, ToolCall, ToolRule};
use tp_provenance::TrustLevel;

#[test]
fn enforces_trust_level_and_denied_argument_patterns() {
    let policy = CapabilityPolicy {
        default_allow: false,
        rules: vec![ToolRule {
            tool: "shell_exec".into(),
            min_trust: TrustLevel::Developer,
            denied_arg_patterns: vec![r"rm\s+-rf".into()],
        }],
    };
    let guard = CapabilityGuard::new(policy).unwrap();

    // Untrusted caller denied.
    let d1 = guard.authorize(
        &ToolCall {
            tool: "shell_exec".into(),
            arguments_json: r#"{"cmd":"ls"}"#.into(),
        },
        TrustLevel::ToolOutput,
    );
    assert!(matches!(d1, CapabilityDecision::Deny { .. }));

    // Trusted caller with denied arg denied.
    let d2 = guard.authorize(
        &ToolCall {
            tool: "shell_exec".into(),
            arguments_json: r#"{"cmd":"rm -rf /"}"#.into(),
        },
        TrustLevel::System,
    );
    assert!(matches!(d2, CapabilityDecision::Deny { .. }));

    // Trusted caller with safe arg allowed.
    let d3 = guard.authorize(
        &ToolCall {
            tool: "shell_exec".into(),
            arguments_json: r#"{"cmd":"ls"}"#.into(),
        },
        TrustLevel::Developer,
    );
    assert_eq!(d3, CapabilityDecision::Allow);
}

#[test]
fn accepts_parsed_objects_and_denies_other_argument_shapes() {
    let guard = CapabilityGuard::new(CapabilityPolicy {
        default_allow: true,
        rules: Vec::new(),
    })
    .unwrap();
    let mut call = ToolCall {
        tool: "read_docs".into(),
        arguments_json: r#"{"document":"guide"}"#.into(),
    };
    let arguments = call.parse_arguments().unwrap();
    assert_eq!(
        guard.authorize_arguments(&call.tool, &arguments, TrustLevel::User),
        CapabilityDecision::Allow
    );

    for json in ["[]", "null", "{"] {
        call.arguments_json = json.into();
        assert!(matches!(
            guard.authorize(&call, TrustLevel::User),
            CapabilityDecision::Deny { .. }
        ));
    }
}

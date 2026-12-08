# tp-policy

Loads JSON, YAML, and TOML policy configuration and evaluates input through
Unicode guards, rules, budgets, and bounded post-sanitization re-evaluation.
Built-in rules are opt-in. Use `PolicyEngine` for the main API.

See [architecture](../../docs/ARCHITECTURE.md) and the
[threat model](../../docs/THREAT_MODEL.md).

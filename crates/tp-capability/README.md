# tp-capability

Authorizes tool calls against configured tool allowlists, minimum trust
levels, and denied-argument patterns. Caller trust is passed separately from
tool-call data and must be derived by the application from a trusted identity
or provenance source. This check is separate from executing a tool;
applications must only execute calls that are allowed.

See the [threat model](../../docs/THREAT_MODEL.md).

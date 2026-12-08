# tp-gateway

Composes policy evaluation, detection, prompt templating, capability checks,
and telemetry into a gateway pipeline. Enable the optional `http` feature to
expose Axum routes. `GatewayRequest` contains only the request ID and untrusted
user prompt; pass system prompts through `TrustedPromptContext` from trusted
application code. Detector blocking is disabled by default and configured on
the server with `GatewayConfig`.

The `pq-tls` feature adds `http::serve_pq_tls`, which serves TLS 1.3 using only
the X25519MLKEM768 hybrid key exchange and AES-256-GCM. It requires a PEM
certificate chain and matching private key, and clients without that hybrid
key exchange cannot connect. Certificate signatures are still classical, so
this does not provide post-quantum authentication. The plain
`http::serve_with_config` API has no TLS or built-in authentication and must
only be used behind a trusted TLS-terminating ingress. HTTP tool requests are
always evaluated at `User` trust.

See [architecture](../../docs/ARCHITECTURE.md) and the
[threat model](../../docs/THREAT_MODEL.md).

The HTTP router runs prompt evaluation and tool authorization on a bounded
blocking pool with up to eight concurrent operations, sized to the available
CPU parallelism. An overloaded policy endpoint returns HTTP `503` without joining
a queue. Health and metrics requests do not use policy worker slots.

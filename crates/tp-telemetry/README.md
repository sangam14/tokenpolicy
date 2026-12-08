# tp-telemetry

Provides consistent snapshots of request, token, and verdict counters and a
bounded in-memory audit event history. `TelemetrySink::new()` retains the most recent 1,024 events;
`with_capacity(0)` disables retention while keeping counters active. This
history is not durable storage.

Export or persist events in the application if retention, access control, or
durability requirements exceed this bounded buffer.

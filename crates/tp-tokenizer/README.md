# tp-tokenizer

Defines the backend-neutral `Tokenizer` interface, model manifests, and the
optional `TueTokenAdapter`. Implementations must preserve model behavior and
return offsets in the original input's UTF-8 byte coordinate space.

See [third-party integration examples](../../docs/TOKENIZER_INTEGRATIONS.md)
and the [API stability policy](../../docs/API_STABILITY.md).

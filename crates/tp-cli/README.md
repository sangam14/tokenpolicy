# tp-cli

The `tokenpolicy` CLI checks prompts against a policy, inspects token IDs and
byte offsets, decodes token IDs, creates tokenizer manifests, compiles policies,
and serves the HTTPS gateway.

Use `--tokenizer` with a local `tokenizer.json` file or a model snapshot
directory. See the [Qwen3-8B walkthrough](../../docs/TOKENIZER_INTEGRATIONS.md#cli-workflows-with-a-real-model)
for a pinned real-model example and the [workspace CLI guide](../../README.md#cli-usage-tokenpolicy)
for fixture commands and exit codes.

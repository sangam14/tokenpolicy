# tp-compiler

Compiles a `PolicyConfig` and tokenizer metadata into validated
`tp-ir::PolicyProgram` bytecode. Invalid patterns and programs are returned as
errors rather than emitted as executable policy.

See [architecture](../../docs/ARCHITECTURE.md).

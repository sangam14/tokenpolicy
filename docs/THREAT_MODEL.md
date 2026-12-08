# TokenPolicy Threat Model

## Purpose and security boundary

TokenPolicy provides input inspection and policy enforcement components for
applications that pass prompts to language models or authorize tools. It can
identify configured patterns, sanitize selected Unicode and text constructs,
track trust provenance, and reject requests according to configured policy.
It does not control the model, the caller, or downstream tools unless the
application routes those operations through the gateway and honors its result.

## Assets

- System and developer instructions, credentials, and other sensitive prompt
  content.
- The integrity of rendered prompts and the trust labels attached to content.
- Tool authorization decisions and tool arguments.
- Policy configuration, tokenizer models, and audit records.

## Adversaries and threats in scope

Assume untrusted users, retrieved documents, and tool outputs may contain
malicious or misleading content. Relevant threats include:

- Prompt-injection and exfiltration attempts expressed using known signatures.
- Unicode invisibles, bidi controls, confusables, and related obfuscation.
- Delimiter injection into the configured chat template.
- Inputs that cross trust boundaries at tokenizer-token boundaries.
- Attempts to exceed configured byte, token, or VM-step budgets.
- Tool calls that violate the configured allowlist, trust requirements, or
  denied-argument rules.

## Enforcement controls

- `tp-policy` applies configured guards, text rules, budgets, and post-
  sanitization re-evaluation.
- `tp-provenance` and `tp-ir` preserve byte spans and trust annotations;
  cross-boundary tokens can be blocked by policy.
- `tp-template` guards untrusted content against template delimiter injection.
- `tp-capability` checks tool permissions and argument rules.
- `tp-gateway` composes those components and emits a decision and audit event.
- The VM validates programs and enforces a configured instruction-step bound.

Controls are only active when the relevant component and rule are configured
and the application uses the result as an enforcement decision. Built-in
policy rules are opt-in. The standalone detector does not itself enforce a
block; a caller must configure and apply an appropriate threshold.

## Assumptions and operator responsibilities

- The application loads the intended policy and tokenizer model and protects
  those files from unauthorized modification.
- The application assigns trust based on verified source and identity.
  System prompts and tool caller trust are not supplied by untrusted clients.
- The tokenizer used by policy evaluation matches the model that will consume
  the rendered prompt. Use a manifest to verify available tokenizer metadata.
- Callers do not treat a `Warn` or `Sanitize` result as an unconditional block.
- Applications protect gateway endpoints, configure transport security and
  authentication, limit request sizes and rates, and restrict access to
  sensitive telemetry.
- The CLI gateway uses TLS 1.3 with X25519MLKEM768 hybrid key exchange and
  AES-256-GCM, with no classical-only key-exchange fallback. Client support is
  required. Certificate signatures remain classical; post-quantum
  authentication is not provided. The library's plaintext HTTP serving API
  must only be used behind a trusted TLS-terminating ingress.
- Tool execution happens only after a successful authorization decision.

## Limitations and out of scope

The detector is heuristic, not a semantic understanding system. Its default
signatures cover a finite set of patterns; paraphrases, novel attacks, context-
dependent instructions, and multilingual or encoded variants may be missed.
Its numeric scores are not calibrated probabilities and should not be
interpreted as confidence that an input is safe. Benign text can also match a
signature or trigger an obfuscation signal. Tune thresholds against the
application's own, representative evaluation data.

TokenPolicy cannot guarantee that a model will follow or ignore particular
instructions, prevent model hallucinations, or discover all secret values.
It does not sandbox tools, validate tool side effects, or secure an
application's credentials and deployment environment. Model-specific token
semantics, templates, and special-token behavior must be validated by the
integrator. The in-memory telemetry history is bounded and is not durable
storage.

Treat TokenPolicy as one defense-in-depth layer. Combine it with least-
privilege tool design, secret isolation, application-level authorization,
monitoring, and testing against realistic attacks.

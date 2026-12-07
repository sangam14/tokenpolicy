// Verus specification for TokenPolicy Stage 3 bounded re-evaluation invariant.
//
// Invariant:
//   forall input, policy:
//     let r = PolicyEngine::evaluate(input);
//     r.verdict == Verdict::Sanitize ==>
//       (let s = r.sanitized_text.unwrap();
//        policy.max_tokens.is_none_or(|m| r.token_count <= m)
//        && policy.max_bytes.is_none_or(|m| s.len() <= m))

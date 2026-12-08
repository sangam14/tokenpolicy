//! Kani bounded model-checking proof harnesses for TokenPolicy invariants.
//! Run with `cargo kani` when Kani is installed.

#[cfg(kani)]
mod proofs {
    use tp_unicode::{run_guards, Action, GuardConfig};

    #[kani::proof]
    fn guard_sanitization_never_exceeds_input_len() {
        let b: [u8; 8] = kani::any();
        if let Ok(s) = std::str::from_utf8(&b) {
            let cfg = GuardConfig {
                zero_width: Action::Sanitize,
                bidi_override: Action::Sanitize,
                control_chars: Action::Sanitize,
                excessive_combining: Action::Sanitize,
                max_combining_marks: 2,
                ..GuardConfig::default()
            };
            let report = run_guards(s, &cfg);
            assert!(report.text.len() <= s.len());
        }
    }
}

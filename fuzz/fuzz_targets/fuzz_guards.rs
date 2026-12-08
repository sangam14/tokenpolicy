#![no_main]
use libfuzzer_sys::fuzz_target;
use tp_unicode::{run_guards, Action, GuardConfig};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let cfg = GuardConfig {
            zero_width: Action::Sanitize,
            bidi_override: Action::Block,
            control_chars: Action::Sanitize,
            excessive_combining: Action::Sanitize,
            max_combining_marks: 4,
            ..GuardConfig::default()
        };
        let _ = run_guards(s, &cfg);
    }
});

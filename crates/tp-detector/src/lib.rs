//! `tp-detector` — TokenPolicy subsystem crate.

pub fn crate_name() -> &'static str {
    "tp-detector"
}

#[cfg(test)]
mod tests {
    #[test]
    fn smoke() {
        assert_eq!(super::crate_name(), "tp-detector");
    }
}

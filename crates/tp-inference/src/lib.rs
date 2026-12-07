//! `tp-inference` — TokenPolicy subsystem crate.

pub fn crate_name() -> &'static str {
    "tp-inference"
}

#[cfg(test)]
mod tests {
    #[test]
    fn smoke() {
        assert_eq!(super::crate_name(), "tp-inference");
    }
}

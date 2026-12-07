//! `tp-vm` — TokenPolicy subsystem crate.

pub fn crate_name() -> &'static str {
    "tp-vm"
}

#[cfg(test)]
mod tests {
    #[test]
    fn smoke() {
        assert_eq!(super::crate_name(), "tp-vm");
    }
}

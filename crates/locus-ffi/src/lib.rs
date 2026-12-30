//! Mobile FFI entrypoints for Locus (UniFFI / Mopro integration target).

/// Returns the semantic version of the shared Locus core crate.
pub fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_package_version() {
        assert_eq!(core_version(), "0.1.0");
    }
}

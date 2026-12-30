//! WebAssembly verifier entrypoints for Locus (wasm-bindgen integration target).

/// Returns the semantic version of the Locus WASM verifier crate.
pub fn verifier_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_package_version() {
        assert_eq!(verifier_version(), "0.1.0");
    }
}

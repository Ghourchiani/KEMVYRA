//! Version information.

/// Workspace version taken from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Envelope format version implemented by this build.
pub const FORMAT_VERSION: u8 = 1;

/// Human-readable product string.
#[must_use]
pub fn product_version() -> String {
    format!("KEMVYRA {VERSION}")
}

/// Short version string used by the CLI and FFI.
#[must_use]
pub fn version_string() -> String {
    format!("kemvyra {VERSION}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_strings_embed_the_package_version() {
        assert!(version_string().ends_with(VERSION));
        assert!(product_version().ends_with(VERSION));
        assert_eq!(version_string(), format!("kemvyra {VERSION}"));
        assert_eq!(product_version(), format!("KEMVYRA {VERSION}"));
    }

    #[test]
    fn format_version_is_one() {
        assert_eq!(FORMAT_VERSION, 1);
    }
}

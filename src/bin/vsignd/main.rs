//! Main entry point for the `vsign` executable

use vsign::application::APP;

/// Boot the `vsign` application
fn main() {
    abscissa_core::boot(&APP);
}

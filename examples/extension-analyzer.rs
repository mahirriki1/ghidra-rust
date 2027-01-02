//! Build with cargo build --locked --example extension-analyzer.
use ghidra_rust::extensions::sdk::{self, Finding, Scope};

fn main() -> Result<(), String> {
    sdk::serve(|request| {
        assert_eq!(request.scope, Scope::Strings);
        request
            .records
            .into_iter()
            .filter(|r| r.text.contains('='))
            .map(|r| Finding {
                address: r.address,
                text: format!("s_assignment_{:x}", r.address),
            })
            .collect()
    })
}

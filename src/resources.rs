//! Per-process limits. Configuration can reduce the image ceiling, never
//! increase the worker's OS limit or its parser/transport allowances.
use std::sync::OnceLock;

const MIB: u64 = 1024 * 1024;
pub(crate) const WORKER_BYTES: u64 = 2048 * MIB;
pub(crate) const COMPANION_BYTES: u64 = 128 * MIB;

// Budget for the input Vec, immutable scanner and engine loader during
// construction. Keep space for a companion, metadata and the engine. This
// is an admission bound, not a promise that every object fits the worker.
const RESERVED_BYTES: u64 = 1152 * MIB + COMPANION_BYTES;
const OPEN_COPIES: u64 = 3;
pub(crate) const IMAGE_BYTES: u64 = (WORKER_BYTES - RESERVED_BYTES) / OPEN_COPIES;
pub(crate) const PROJECT_BYTES: u64 = IMAGE_BYTES + 96 * MIB;
pub(crate) const IMAGE_SETTING: &str = "GHIDRA_RUST_IMAGE_MIB";
pub(crate) const RESULTS_SETTING: &str = "GHIDRA_RUST_RESULTS_MIB";

#[derive(Clone, Copy, Debug)]
pub(crate) struct Budgets {
    pub image: u64,
    pub results: usize,
    pub index: u64,
}

fn setting(value: Option<String>, default: u64, min: u64, max: u64) -> u64 {
    value
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
        .clamp(min, max)
}

impl Budgets {
    fn read(get: impl Fn(&str) -> Option<String>) -> Self {
        let defaults = crate::result_store::RESULT_STORE_BUDGET as u64 / MIB;
        Self {
            image: setting(get(IMAGE_SETTING), IMAGE_BYTES / MIB, 1, IMAGE_BYTES / MIB) * MIB,
            results: (setting(get(RESULTS_SETTING), defaults, 8, 256) * MIB) as usize,
            index: setting(get("GHIDRA_RUST_INDEX_MIB"), 512, 16, 4096) * MIB,
        }
    }

    pub fn listing(&self) -> usize {
        (self.results / 8).min(crate::program_listing::LISTING_CACHE_BUDGET)
    }

    pub fn worker_results(&self) -> usize {
        (self.results / 8).min(crate::analysis::RESULT_CACHE_BYTES)
    }

    pub fn check_image(self, length: u64) -> Result<(), String> {
        if length > self.image
            || length
                .checked_mul(OPEN_COPIES)
                .and_then(|n| n.checked_add(RESERVED_BYTES))
                .is_none_or(|n| n > WORKER_BYTES)
        {
            return Err(format!(
                "Binary exceeds the {} MiB image budget ({IMAGE_SETTING})",
                self.image / MIB
            ));
        }
        Ok(())
    }
}

pub(crate) fn budgets() -> Budgets {
    static BUDGETS: OnceLock<Budgets> = OnceLock::new();
    *BUDGETS.get_or_init(|| Budgets::read(|key| std::env::var(key).ok()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_configuration_reserves_engine_memory_and_separates_disk_from_ram() {
        let default = Budgets::read(|_| None);
        assert_eq!(default.results, crate::result_store::RESULT_STORE_BUDGET);
        assert!(default.check_image(IMAGE_BYTES).is_ok());
        assert!(default.check_image(IMAGE_BYTES + 1).is_err());
        assert!(default.check_image(u64::MAX).is_err());
        let constrained = Budgets::read(|key| {
            Some(
                match key {
                    IMAGE_SETTING => "32",
                    "GHIDRA_RUST_RESULTS_MIB" => "0",
                    "GHIDRA_RUST_INDEX_MIB" => "18446744073709551615",
                    _ => unreachable!(),
                }
                .into(),
            )
        });
        assert!(constrained.check_image(32 * MIB + 1).is_err());
        assert_eq!(constrained.listing(), MIB as usize);
        assert_eq!(constrained.worker_results(), MIB as usize);
        assert_eq!(constrained.index, 4096 * MIB);
        assert_eq!(
            Budgets::read(|_| Some("invalid".into())).image,
            default.image
        );
    }
}

pub mod analysis;
mod annotation_display;
pub mod app;
mod architecture;
mod bounded;
pub mod brand;
pub mod call_analysis;
#[cfg(feature = "capture")]
mod capture;
#[cfg(feature = "capture")]
#[doc(hidden)]
pub use capture::{capture_failed, validate_capture};
pub mod class_tables;
pub mod client;
mod code_pointers;
pub mod crypto;
pub mod data_analysis;
pub mod debug_info;
#[cfg(any(
    feature = "test-hooks",
    all(any(target_os = "linux", windows), target_arch = "x86_64")
))]
pub mod debugger;
pub mod decode;
pub mod decoder_ui;
pub mod decompile;
#[cfg(target_os = "linux")]
pub mod desktop_entry;
pub mod discovery;
mod elf_function_metadata;
mod elf_startup;
mod engine_cleanup;
pub mod extensions;
pub mod file_dialog;
pub mod file_offsets;
pub mod function_patterns;
pub mod function_presentation;
pub mod function_results;
pub mod graph;
pub mod headless;
mod help;
mod hex_ui;
pub mod highlight;
pub mod insights;
pub mod inspection;
mod inventory;
pub mod limits;
pub mod linkage;
mod linkage_ui;
pub mod listing_edits;
pub mod listing_evidence;
pub mod loader;
mod local_symbols;
pub mod model;
mod no_return;
pub mod packing;
mod pe;
mod pe_symbols;
pub mod performance;
mod pointer_discovery;
pub mod program_listing;
pub mod project;
mod replay_frames;
mod resources;
pub mod result_store;
mod save_guards;
pub mod search;
mod search_jobs;
pub mod search_text;
mod search_ui;
pub mod selection;
pub mod semantic;
pub mod session;
mod signature_ui;
pub mod signatures;
mod switch_analysis;
pub mod symbol_names;
mod table_sort;
pub mod theme;
pub mod type_library;
mod type_replay;
pub mod type_store;
mod update_ui;
pub mod updater;
pub mod window_chrome;
#[cfg(windows)]
pub mod windows;
pub mod worker;
pub mod xrefs;

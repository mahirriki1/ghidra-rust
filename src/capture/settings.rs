//! Read the developer-only options once, before starting a renderer or worker.
//! PowerShell can preserve an empty environment variable after a script
//! clears a flag between native checks.
use super::{CacheCheck, Capture, DecompilerCheck, ListingCheck, PdbCheck};
use eframe::egui;
use std::{
    ffi::OsString,
    path::PathBuf,
    sync::{Mutex, OnceLock},
    time::Duration,
};

type Settings = Result<Mutex<Option<Capture>>, &'static str>;

pub(crate) fn configuration() -> &'static Settings {
    static CONFIGURATION: OnceLock<Settings> = OnceLock::new();
    CONFIGURATION.get_or_init(|| parse(|name| std::env::var_os(name)).map(Mutex::new))
}

pub fn validate_capture() -> Result<(), &'static str> {
    configuration().as_ref().map(|_| ()).map_err(|&e| e)
}

fn hex(text: &str) -> Result<u64, &'static str> {
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u64::from_str_radix(text, 16).map_err(|_| "Capture addresses must be hexadecimal")
}

fn dimensions(text: &str) -> Result<egui::Vec2, &'static str> {
    const ERROR: &str = "GHIDRA_RUST_CAPTURE_SIZE needs positive width x height";
    let (width, height) = text.split_once('x').ok_or(ERROR)?;
    let size = egui::vec2(
        width.parse().map_err(|_| ERROR)?,
        height.parse().map_err(|_| ERROR)?,
    );
    if !size.is_finite() || size.x <= 0.0 || size.y <= 0.0 {
        return Err(ERROR);
    }
    Ok(size)
}

fn parse(lookup: impl Fn(&str) -> Option<OsString>) -> Result<Option<Capture>, &'static str> {
    let option = |name| lookup(name).filter(|value| !value.is_empty());
    let Some(path) = option("GHIDRA_RUST_CAPTURE_TO") else {
        return Ok(None);
    };
    let text = |name| {
        option(name)
            .map(|v| v.into_string().map_err(|_| "Invalid capture option text"))
            .transpose()
    };
    let address = |key| text(key)?.as_deref().map(hex).transpose();
    let delay = text("GHIDRA_RUST_CAPTURE_DELAY")?
        .as_deref()
        .unwrap_or("6")
        .parse::<f32>()
        .ok()
        .and_then(|value| Duration::try_from_secs_f32(value).ok())
        .ok_or("GHIDRA_RUST_CAPTURE_DELAY needs finite, nonnegative seconds")?;
    let size = text("GHIDRA_RUST_CAPTURE_SIZE")?
        .as_deref()
        .map(dimensions)
        .transpose()?;
    let project = option("GHIDRA_RUST_CAPTURE_PROJECT").map(PathBuf::from);
    let cache = text("GHIDRA_RUST_CAPTURE_CACHE_CHECK")?;
    let listing = option("GHIDRA_RUST_CAPTURE_LISTING_PROJECT");
    let external = option("GHIDRA_RUST_CAPTURE_LISTING_EXTERNAL");
    let decompiler = option("GHIDRA_RUST_CAPTURE_DECOMPILER");
    let pdb = option("GHIDRA_RUST_CAPTURE_PDB_CHECK");
    if [
        cache.is_some(),
        listing.is_some(),
        decompiler.is_some(),
        pdb.is_some(),
    ]
    .into_iter()
    .filter(|enabled| *enabled)
    .count()
        > 1
    {
        return Err("Choose one native capture check per launch");
    }
    if external.is_some() && listing.is_none() {
        return Err("External listing check needs GHIDRA_RUST_CAPTURE_LISTING_PROJECT");
    }
    let cache_check = if let Some(value) = cache {
        let (a, b) = value
            .split_once(',')
            .ok_or("Cache check needs A,B hexadecimal function addresses")?;
        Some(CacheCheck {
            a: hex(a)?,
            b: hex(b)?,
            step: 0,
            epoch: 0,
            pc: 0,
            graph: None,
            code: None,
            project: project.clone(),
        })
    } else {
        None
    };
    let pdb_check = if let Some(pdb) = pdb {
        Some(PdbCheck {
            pdb: pdb.into(),
            project: project.ok_or("PDB check needs a new GHIDRA_RUST_CAPTURE_PROJECT")?,
            ..Default::default()
        })
    } else {
        None
    };
    Ok(Some(Capture {
        path: path.into(),
        listing_check: listing.map(|project| ListingCheck {
            project: project.into(),
            external: external.map(Into::into),
            located: false,
            step: 0,
        }),
        decompiler_check: decompiler.map(|project| DecompilerCheck {
            project: project.into(),
            step: 0,
            pc: 0,
        }),
        cache_check,
        pdb_check,
        delay,
        size,
        goto: address("GHIDRA_RUST_CAPTURE_GOTO")?,
        select: address("GHIDRA_RUST_CAPTURE_SELECT")?,
        tab: text("GHIDRA_RUST_CAPTURE_TAB")?,
        analyze: option("GHIDRA_RUST_CAPTURE_ANALYZE").is_some(),
        updates: option("GHIDRA_RUST_CAPTURE_UPDATES").is_some(),
        idle_since: None,
        requested: false,
        fixture_frame: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(values: &[(&str, &str)]) -> Result<Option<Capture>, &'static str> {
        parse(|key| {
            let short = key.strip_prefix("GHIDRA_RUST_CAPTURE_")?;
            values
                .iter()
                .find(|(name, _)| *name == short)
                .map(|(_, value)| OsString::from(*value))
        })
    }

    #[test]
    fn a_cleared_cache_check_cannot_start_or_break_the_next_listing_check() {
        let check = options(&[
            ("TO", "frame.ppm"),
            ("LISTING_PROJECT", "project.grproj"),
            ("LISTING_EXTERNAL", ""),
            ("CACHE_CHECK", ""),
            ("UPDATES", ""),
            ("ANALYZE", ""),
            ("GOTO", ""),
            ("PDB_CHECK", ""),
            ("DECOMPILER", ""),
            ("SIZE", "1220x800"),
            ("DELAY", "0.4"),
        ])
        .unwrap()
        .unwrap();
        let listing = check.listing_check.unwrap();
        assert_eq!(listing.project, PathBuf::from("project.grproj"));
        assert!(listing.external.is_none());
        assert!(check.cache_check.is_none() && check.pdb_check.is_none());
        assert!(check.decompiler_check.is_none() && check.goto.is_none());
        assert!(!check.updates && !check.analyze);
        assert_eq!(check.size, Some(egui::vec2(1220.0, 800.0)));
        assert!((check.delay.as_secs_f32() - 0.4).abs() < 0.0001);
    }

    #[test]
    fn invalid_or_conflicting_checks_stop_before_a_window_or_worker_is_started() {
        for option in [
            ("DELAY", "NaN"),
            ("DELAY", "-1"),
            ("DELAY", "inf"),
            ("SIZE", "999xNaN"),
            ("SIZE", "0x1"),
            ("GOTO", "oops"),
            ("CACHE_CHECK", "a"),
            ("CACHE_CHECK", "0x1,?"),
            ("SELECT", "0x0x1"),
            ("PDB_CHECK", "only.pdb"),
            ("LISTING_EXTERNAL", "missing-project.exe"),
        ] {
            assert!(
                options(&[("TO", "frame.ppm"), option]).is_err(),
                "{option:?}"
            );
            assert!(options(&[option]).unwrap().is_none());
        }
        assert!(
            options(&[
                ("TO", "frame.ppm"),
                ("CACHE_CHECK", "1,2"),
                ("DECOMPILER", "project.grproj"),
            ])
            .is_err()
        );
        let check = options(&[("TO", "frame.ppm"), ("CACHE_CHECK", "0x10,2b")])
            .unwrap()
            .unwrap()
            .cache_check
            .unwrap();
        assert_eq!((check.a, check.b), (16, 43));
    }
}

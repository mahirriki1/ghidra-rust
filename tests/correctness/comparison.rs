//! Source-level relationships shared by the worker assertions and an
//! optional Ghidra run. The reference tool never sees the expected facts.
use ghidra_rust::model::{CallAnalysis, DataAccess, FunctionInfo};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Default, Deserialize)]
pub(super) struct Facts {
    pub entries: BTreeSet<u64>,
    pub calls: BTreeSet<(u64, u64)>,
    /// (function entry, target address, write)
    pub accesses: BTreeSet<(u64, u64, bool)>,
}

impl Facts {
    fn worker(functions: &[FunctionInfo], analysis: &CallAnalysis) -> Self {
        Self {
            entries: functions.iter().map(|f| f.address).collect(),
            calls: analysis
                .references
                .iter()
                .map(|r| (r.caller, r.target))
                .collect(),
            accesses: analysis
                .data
                .iter()
                .flat_map(|d| &d.references)
                .map(|r| (r.function, r.target, r.access == DataAccess::Write))
                .collect(),
        }
    }
}

#[derive(Deserialize)]
struct Export {
    version: String,
    language: String,
    sha256: String,
    facts: Facts,
    sites: BTreeSet<(u64, u64)>,
}

struct Case {
    label: String,
    sha256: String,
    expected: Facts,
    worker: Facts,
    sites: Vec<(u64, u64, u64)>,
}

#[derive(Default)]
pub(super) struct Batch {
    inputs: Option<(PathBuf, tempfile::TempDir)>,
    cases: Vec<Case>,
}

impl Batch {
    /// Verify the worker always. Only stage the small, original positive
    /// fixtures for Ghidra when its separate installation was selected.
    pub fn check(
        &mut self,
        label: String,
        path: &Path,
        sha256: &str,
        functions: &[FunctionInfo],
        analysis: &CallAnalysis,
        expected: Facts,
    ) {
        let actual = Facts::worker(functions, analysis);
        assert!(
            expected.entries.is_subset(&actual.entries)
                && expected.calls.is_subset(&actual.calls)
                && expected.accesses.is_subset(&actual.accesses),
            "{label} expected {expected:x?}, obtained {actual:x?}"
        );
        let Some(home) = std::env::var_os("GHIDRA_RUST_CORRECTNESS_GHIDRA_HOME") else {
            return;
        };
        let (_, root) = self.inputs.get_or_insert_with(|| {
            let launcher = PathBuf::from(home)
                .join("support/analyzeHeadless")
                .canonicalize()
                .expect("Set GHIDRA_RUST_CORRECTNESS_GHIDRA_HOME to a Ghidra installation");
            let root = tempfile::Builder::new()
                .prefix("ghidra-correctness-")
                .tempdir()
                .unwrap();
            fs::create_dir(root.path().join("inputs")).unwrap();
            (launcher, root)
        });
        fs::copy(path, root.path().join("inputs").join(&label)).unwrap();
        let sites = analysis
            .references
            .iter()
            .filter(|r| expected.calls.contains(&(r.caller, r.target)))
            .map(|r| (r.caller, r.address, r.target))
            .collect();
        self.cases.push(Case {
            label,
            sha256: sha256.into(),
            expected,
            worker: actual,
            sites,
        });
    }

    /// One fresh project per group. No shared Java preferences, projects
    /// or library loading. Require one completed, hash-bound export per input.
    pub fn compare(self) {
        let Some((launcher, root)) = self.inputs else {
            return;
        };
        let dir = root.path().canonicalize().unwrap();
        assert!(
            !dir.to_string_lossy().contains(char::is_whitespace),
            "Ghidra launcher requires a temporary path without spaces"
        );
        let [project, results, settings, cache, tmp, config, xdg_cache] = [
            "project",
            "results",
            "settings",
            "cache",
            "tmp",
            "config",
            "xdg-cache",
        ]
        .map(|name| {
            let path = dir.join(name);
            fs::create_dir(&path).unwrap();
            path
        });
        let scripts = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/correctness/ghidra");
        let mut command = Command::new("timeout");
        command.args(["--kill-after=10s", "360s"]).arg(launcher);
        for key in [
            "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS",
            "JDK_JAVA_OPTIONS",
            "GHIDRA_JAVA_OPTIONS",
            "GHIDRA_MAXMEM",
        ] {
            command.env_remove(key);
        }
        let log = fs::File::create(dir.join("headless.log")).unwrap();
        let status = command
            .env("XDG_CONFIG_HOME", config)
            .env("XDG_CACHE_HOME", xdg_cache)
            .env("GHIDRA_HEADLESS_MAXMEM", "2G")
            .env("GHIDRA_HEADLESS_JAVA_OPTIONS", format!(
                "-Dapplication.settingsdir={} -Dapplication.cachedir={} -Dapplication.tempdir={} -Djava.io.tmpdir={}",
                settings.display(), cache.display(), tmp.display(), tmp.display()))
            .arg(project).args(["correctness", "-import"]).arg(dir.join("inputs"))
            .args(["-loader", "ElfLoader", "-loader-loadLibraries", "false", "-scriptPath"])
            .arg(scripts).args(["-postScript", "CollectFacts.java"]).arg(&results)
            .args(["-analysisTimeoutPerFile", "60", "-max-cpu", "1", "-deleteProject"])
            .stdout(log.try_clone().unwrap()).stderr(log).status().unwrap();
        if !status.success() || self.cases.iter().any(|c| !results.join(&c.label).is_file()) {
            let log = fs::read(dir.join("headless.log")).unwrap();
            panic!(
                "Ghidra run incomplete ({status}): {}",
                String::from_utf8_lossy(&log[log.len().saturating_sub(8192)..])
            );
        }
        for case in self.cases {
            let file = fs::File::open(results.join(&case.label)).unwrap();
            assert!(file.metadata().unwrap().len() <= 1024 * 1024);
            let export: Export = serde_json::from_reader(file).unwrap();
            assert_eq!(
                export.sha256, case.sha256,
                "image mismatch for {}",
                case.label
            );
            let expected = case.expected;
            let actual = export.facts;
            // A missing owner-to-target pair need not imply a missing
            // instruction. These PCs diagnose differences, never set truth.
            let other_owner: Vec<_> = case
                .sites
                .into_iter()
                .filter(|&(caller, pc, target)| {
                    !actual.calls.contains(&(caller, target))
                        && export.sites.contains(&(pc, target))
                })
                .collect();
            fn score<T: Ord + serde::Serialize>(
                truth: &BTreeSet<T>,
                worker: &BTreeSet<T>,
                observed: &BTreeSet<T>,
            ) -> serde_json::Value {
                let missing: Vec<_> = truth.difference(observed).collect();
                json!({"expected":truth.len(),"rust":truth.intersection(worker).count(),
                    "ghidra":truth.len()-missing.len(),"ghidra_missing":missing})
            }
            eprintln!(
                "CORRECTNESS {}",
                json!({
                    "case":case.label, "sha256":case.sha256, "ghidra_version":export.version,
                    "language":export.language,
                    "ghidra_site_without_expected_owner":other_owner,
                    "entries":score(&expected.entries,&case.worker.entries,&actual.entries),
                    "calls":score(&expected.calls,&case.worker.calls,&actual.calls),
                    "accesses":score(&expected.accesses,&case.worker.accesses,&actual.accesses),
                })
            );
        }
    }
}

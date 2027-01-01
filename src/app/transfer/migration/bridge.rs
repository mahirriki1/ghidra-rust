//! Explicit opt-in conversion using only a configured Ghidra and JDK. The
//! child sees fixed names in a private working directory, never the original
//! project path. No shell, linked projects, tools or project-supplied scripts.
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MAX_DATA: u64 = 512 * 1024 * 1024;
const MAX_FILES: usize = 8192;
const JAVA: &str = include_str!("../../../../scripts/ghidra/GhidraMigration.java");

fn err(e: io::Error) -> String {
    format!("Ghidra conversion: {e}")
}
fn check(stop: &AtomicBool) -> Result<(), String> {
    if stop.load(Ordering::Relaxed) {
        Err("Migration canceled".into())
    } else {
        Ok(())
    }
}
fn real(path: &Path) -> Result<fs::Metadata, String> {
    #[cfg(windows)]
    crate::windows::validate_local_path(path).map_err(err)?;
    let meta = fs::symlink_metadata(path).map_err(err)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err("Project contains a reparse point".into());
        }
    }
    if meta.is_symlink() || !(meta.is_dir() || meta.is_file()) {
        return Err("Project contains a link or special file".into());
    }
    Ok(meta)
}
fn copy(from: &Path, to: &Path, stop: &AtomicBool) -> Result<(), String> {
    let mut queue = vec![(from.to_path_buf(), to.to_path_buf(), 0)];
    let mut left = MAX_DATA;
    let mut count = 0;
    while let Some((path, dest, depth)) = queue.pop() {
        check(stop)?;
        if depth > 16 {
            return Err("Project nesting exceeds 16".into());
        }
        let meta = real(&path)?;
        if meta.is_dir() {
            fs::create_dir(&dest).map_err(err)?;
            for entry in fs::read_dir(&path).map_err(err)? {
                count += 1;
                if count > MAX_FILES {
                    return Err("Project exceeds 8,192 files and folders".into());
                }
                let entry = entry.map_err(err)?;
                queue.push((entry.path(), dest.join(entry.file_name()), depth + 1));
            }
        } else {
            let mut source = crate::session::open_regular_file(&path, left)?;
            let mut file = fs::File::create_new(&dest).map_err(err)?;
            let mut actual = 0;
            loop {
                check(stop)?;
                let n = io::copy(
                    &mut (&mut source).take((left + 1).min(1024 * 1024)),
                    &mut file,
                )
                .map_err(err)?;
                if n == 0 {
                    break;
                }
                actual += n;
                left = left.checked_sub(n).ok_or("Conversion exceeds 512 MiB")?;
            }
            if actual != meta.len()
                || source.metadata().map_err(err)?.modified().ok() != meta.modified().ok()
            {
                return Err("Source changed during copy. Close Ghidra and retry.".into());
            }
        }
    }
    Ok(())
}

fn configured(key: &str) -> Result<PathBuf, String> {
    let path = std::env::var_os(key)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| format!("Set {key} to an absolute trusted installation path"))?;
    #[cfg(windows)]
    crate::windows::validate_local_path(&path).map_err(err)?;
    if !path.is_dir() {
        return Err(format!("Missing installation for {key}"));
    }
    Ok(path)
}
fn argument(s: &str) -> Result<String, String> {
    if s.contains(['\n', '\r', '"']) {
        return Err("Invalid installation path".into());
    }
    Ok(format!("\"{}\"\n", s.replace('\\', "\\\\")))
}

pub(super) struct Project {
    dir: Option<tempfile::TempDir>,
    pub names: Vec<String>,
    install: PathBuf,
    jdk: PathBuf,
}
impl Drop for Project {
    fn drop(&mut self) {
        if let Some(dir) = self.dir.take() {
            // A chooser can be canceled on the UI thread. Dispose of the
            // copied database away from painting and input handling.
            if cfg!(test) {
                drop(dir);
                return;
            }
            let _ = std::thread::Builder::new()
                .name("dispose-migration".into())
                .spawn(move || drop(dir));
        }
    }
}
impl Project {
    fn root(&self) -> &Path {
        self.dir.as_ref().unwrap().path()
    }
    fn run(&self, mode: &str, stop: &AtomicBool) -> Result<(), String> {
        let root = self.root();
        let compile = mode == "compile";
        let tool = if compile { "javac" } else { "java" };
        let mut cmd = Command::new(
            self.jdk
                .join("bin")
                .join(format!("{tool}{}", std::env::consts::EXE_SUFFIX)),
        );
        cmd.env_clear();
        for key in ["SystemRoot", "WINDIR", "LANG", "LC_ALL", "SystemDrive"] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        for key in [
            "HOME",
            "TMP",
            "TEMP",
            "TMPDIR",
            "APPDATA",
            "LOCALAPPDATA",
            "USERPROFILE",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
        ] {
            cmd.env(key, root);
        }
        cmd.current_dir(root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if compile {
            cmd.args([
                "-J-Xmx384m",
                "-J-XX:ActiveProcessorCount=1",
                "-proc:none",
                "-encoding",
                "UTF-8",
                "-d",
                "classes",
                "@classpath",
                "GhidraMigration.java",
            ]);
        } else {
            cmd.args([
                "-Xmx768m",
                "-XX:ActiveProcessorCount=1",
                "-XX:MaxMetaspaceSize=384m",
                "-Djava.awt.headless=true",
                &format!("-Djava.io.tmpdir={}", root.display()),
                &format!("-Duser.home={}", root.display()),
                "-Dfile.encoding=UTF-8",
                "@classpath",
                "GhidraMigration",
            ])
            .arg(&self.install)
            .arg(mode);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        check(stop)?;
        let mut child = cmd.spawn().map_err(err)?;
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return check(stop),
                Ok(Some(status)) => {
                    return Err(format!(
                        "Ghidra 12.2 helper failed ({mode}, {status}). Check JDK 25+, program version, database integrity, recorded SHA-256 and export limits."
                    ));
                }
                Ok(None)
                    if !stop.load(Ordering::Relaxed)
                        && start.elapsed() < Duration::from_secs(120) =>
                {
                    std::thread::sleep(Duration::from_millis(50))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    check(stop)?;
                    return Err("Conversion timed out or stopped".into());
                }
            }
        }
    }
    pub fn open(path: &Path, packed: bool, stop: &AtomicBool) -> Result<Self, String> {
        let install = configured("GHIDRA_RUST_GHIDRA_HOME")?;
        let jdk = configured("JAVA_HOME")?;
        let base = install.join("Ghidra");
        if !fs::read_to_string(base.join("application.properties"))
            .map_err(err)?
            .lines()
            .any(|l| l == "application.version=12.2")
        {
            return Err("Choose a trusted Ghidra 12.2 installation".into());
        }
        let dir = tempfile::tempdir().map_err(err)?;
        let root = dir.path();
        let classes = root.join("classes");
        fs::create_dir(&classes).map_err(err)?;
        let mut jars = vec![classes];
        for section in ["Framework", "Features", "Processors"] {
            for module in fs::read_dir(base.join(section)).map_err(err)? {
                let lib = module.map_err(err)?.path().join("lib");
                if !lib.is_dir() {
                    continue;
                }
                for file in fs::read_dir(lib).map_err(err)? {
                    let path = file.map_err(err)?.path();
                    if path.extension().is_some_and(|e| e == "jar") {
                        jars.push(path);
                    }
                }
            }
        }
        jars[1..].sort();
        let classpath = std::env::join_paths(&jars).map_err(|e| e.to_string())?;
        let value = argument(classpath.to_str().ok_or("Invalid classpath")?)?;
        fs::write(root.join("classpath"), format!("-classpath\n{value}")).map_err(err)?;
        fs::write(root.join("GhidraMigration.java"), JAVA).map_err(err)?;
        if packed {
            if !real(path)?.is_file() {
                return Err("Choose a packed program".into());
            }
            copy(path, &root.join("program.gzf"), stop)?;
        } else {
            crate::session::open_regular_file(path, 1024 * 1024)?;
            let repo = path.with_extension("rep");
            if !real(&repo)?.is_dir() {
                return Err("Missing local .rep directory".into());
            }
            copy(&repo.join("idata"), &root.join("idata"), stop)?;
        }
        let mut project = Self {
            dir: Some(dir),
            names: vec![],
            install,
            jdk,
        };
        project.run("compile", stop)?;
        if !packed {
            project.run("list", stop)?;
            let mut text = String::new();
            crate::session::open_regular_file(
                &project.root().join("programs.txt"),
                2 * 1024 * 1024,
            )?
            .take(2 * 1024 * 1024 + 1)
            .read_to_string(&mut text)
            .map_err(err)?;
            if text.len() > 2 * 1024 * 1024 || !(1..=512).contains(&text.lines().count()) {
                return Err("Expected 1–512 local programs".into());
            }
            project.names = text.lines().map(String::from).collect();
        }
        Ok(project)
    }
    pub fn convert(&self, index: Option<usize>, stop: &AtomicBool) -> Result<PathBuf, String> {
        let mode = match index {
            Some(i) if i < self.names.len() => i.to_string(),
            None if self.names.is_empty() => "packed".into(),
            _ => return Err("Select a listed program".into()),
        };
        self.run(&mode, stop)?;
        Ok(self.root().join("result.xml"))
    }
}

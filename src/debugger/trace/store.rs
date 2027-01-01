//! Portable, data-only stop histories. SQLite only sees private files, never a
//! user-selected path or its neighboring journals. Run both operations off the GUI.
use super::{MAX_HEADER_BYTES, MAX_STOP_BYTES, MAX_STOPS, MAX_TRACE_BYTES, Trace};
use crate::session::{self, BinaryProtection};
use flate2::{Compression, Decompress, FlushDecompress, Status, write::ZlibEncoder};
use rusqlite::{Connection, OpenFlags, limits::Limit, params, types::ValueRef};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::{NamedTempFile, TempDir};

#[cfg(all(windows, target_arch = "x86_64"))]
mod isolated;
#[cfg(all(windows, target_arch = "x86_64"))]
pub use isolated::load_with_executable;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use isolated::read_isolated;

const APPLICATION_ID: i64 = 0x47525443; // GRTC
const VERSION: i64 = 1;
const CHECKPOINT: usize = 64;
// Allow room for SQLite pages and expansion of incompressible zlib streams.
const MAX_FILE_BYTES: u64 = (MAX_TRACE_BYTES * 2) as u64;
const MAX_PAYLOAD: usize = MAX_STOP_BYTES + 4096;
const SCHEMA: [(&str, &str); 2] = [
    (
        "trace",
        "CREATE TABLE trace (header BLOB NOT NULL, compressed INTEGER NOT NULL, stop_count INTEGER NOT NULL, digest BLOB NOT NULL)",
    ),
    (
        "stops",
        "CREATE TABLE stops (seq INTEGER PRIMARY KEY, prefix INTEGER NOT NULL, suffix INTEGER NOT NULL, raw_len INTEGER NOT NULL, payload BLOB NOT NULL)",
    ),
];

/// Publish only to an unused name. A race after the last check must still
/// leave the competing file (including a new alias of a protected input) intact.
pub fn save(
    path: &Path,
    trace: &Trace,
    compressed: bool,
    guards: &[BinaryProtection],
) -> Result<(), String> {
    save_with_guards(
        path,
        trace,
        compressed,
        guards,
        &crate::save_guards::Guards::default(),
    )
}

pub(crate) fn save_with_guards(
    path: &Path,
    trace: &Trace,
    compressed: bool,
    guards: &[BinaryProtection],
    other: &crate::save_guards::Guards,
) -> Result<(), String> {
    trace.validate()?;
    let destination = new_destination(path, guards)?;
    other.check(&destination)?;
    let parent = destination.parent().ok_or("Missing trace directory")?;
    let staging = private_directory(parent)?;
    let file = NamedTempFile::new_in(staging.path()).map_err(io_error)?;
    write_database(file.path(), trace, compressed)?;
    file.as_file().sync_all().map_err(io_error)?;
    let length = file.as_file().metadata().map_err(io_error)?.len();
    // Check the committed file with the reader's schema and size constraints.
    drop(open_database(file.path(), length)?);
    if new_destination(path, guards)? != destination {
        return Err("Trace destination changed while saving".into());
    }
    other.check(&destination)?;
    file.persist_noclobber(&destination)
        .map_err(|e| io_error(e.error))?;
    if let Ok(directory) = File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

fn new_destination(path: &Path, guards: &[BinaryProtection]) -> Result<PathBuf, String> {
    #[cfg(windows)]
    crate::windows::validate_local_path(path).map_err(io_error)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().ok_or("Trace path must name a new file")?;
    let destination = fs::canonicalize(parent).map_err(io_error)?.join(name);
    #[cfg(windows)]
    crate::windows::validate_local_path(&destination).map_err(io_error)?;
    for guard in guards {
        if session::safe_destination(&destination, guard)? != destination {
            return Err("Trace destination changed during validation".into());
        }
    }
    match fs::symlink_metadata(&destination) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(destination),
        Err(e) => Err(io_error(e)),
        Ok(_) => Err("Choose a new trace file. Existing files cannot be replaced.".into()),
    }
}

fn private_directory(parent: &Path) -> Result<TempDir, String> {
    #[cfg(windows)]
    crate::windows::validate_local_path(parent).map_err(io_error)?;
    let parent = fs::canonicalize(parent).map_err(io_error)?;
    #[cfg(windows)]
    crate::windows::validate_local_path(&parent).map_err(io_error)?;
    let mut builder = tempfile::Builder::new();
    builder.prefix(".grtrace-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder.tempdir_in(parent).map_err(io_error)
}

fn io_error(error: io::Error) -> String {
    format!("Trace file error: {error}")
}

fn sql_error(error: rusqlite::Error) -> String {
    format!("Trace database error: {error}")
}

fn configure(db: &Connection, read_only: bool) -> Result<(), String> {
    // Share the desktop's defensive mode, compiler limits, query deadline and
    // VM budget. A trace record is much smaller than an embedded program.
    crate::project::configure(db, read_only)?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, (MAX_PAYLOAD + 1024) as i32)
        .map_err(sql_error)?;
    Ok(())
}

fn write_database(path: &Path, trace: &Trace, compressed: bool) -> Result<(), String> {
    let mut db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(sql_error)?;
    configure(&db, false)?;
    db.execute_batch("PRAGMA journal_mode=MEMORY; PRAGMA synchronous=FULL;")
        .map_err(sql_error)?;
    let tx = db.transaction().map_err(sql_error)?;
    tx.pragma_update(None, "application_id", APPLICATION_ID)
        .map_err(sql_error)?;
    tx.pragma_update(None, "user_version", VERSION)
        .map_err(sql_error)?;
    for (_, sql) in SCHEMA {
        tx.execute_batch(sql).map_err(sql_error)?;
    }
    let header = serde_json::to_vec(&trace.header).map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    hash_frame(&mut hash, &header);
    let mut previous = Vec::new();
    let mut insert = tx
        .prepare("INSERT INTO stops (seq,prefix,suffix,raw_len,payload) VALUES (?1,?2,?3,?4,?5)")
        .map_err(sql_error)?;
    for (index, stop) in trace.stops.iter().enumerate() {
        let raw = serde_json::to_vec(stop.as_ref()).map_err(|e| e.to_string())?;
        hash_frame(&mut hash, &raw);
        let (prefix, suffix) = shared_ends(index, &previous, &raw);
        let changed = &raw[prefix..raw.len() - suffix];
        let encoded = compressed.then(|| compress(changed)).transpose()?;
        let payload = encoded.as_deref().unwrap_or(changed);
        if payload.len() > MAX_PAYLOAD {
            return Err("Encoded trace stop exceeds its size limit".into());
        }
        // Trace::validate bounded all sequence numbers and byte counts.
        insert
            .execute(params![
                stop.seq as i64,
                prefix as i64,
                suffix as i64,
                raw.len() as i64,
                payload
            ])
            .map_err(sql_error)?;
        previous = raw;
    }
    drop(insert);
    let digest: [u8; 32] = hash.finalize().into();
    tx.execute(
        "INSERT INTO trace (header,compressed,stop_count,digest) VALUES (?1,?2,?3,?4)",
        params![header, compressed, trace.stops.len() as i64, digest],
    )
    .map_err(sql_error)?;
    tx.commit().map_err(sql_error)?;
    db.close().map_err(|(_, e)| sql_error(e))
}

// The digest detects accidental corruption, including a valid JSON edit.
// It is never evidence of authenticity. Lengths delimit the original records.
fn hash_frame(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
}

fn shared_ends(index: usize, previous: &[u8], current: &[u8]) -> (usize, usize) {
    if index.is_multiple_of(CHECKPOINT) {
        return (0, 0);
    }
    let prefix = previous
        .iter()
        .zip(current)
        .take_while(|(a, b)| a == b)
        .count();
    let suffix = previous[prefix..]
        .iter()
        .rev()
        .zip(current[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    (prefix, suffix)
}

fn compress(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(bytes).map_err(io_error)?;
    encoder.finish().map_err(io_error)
}

/// In-process reader for trusted files. The Windows desktop uses
/// `load_with_executable` for both Open and Compare.
pub fn load(path: &Path) -> Result<Trace, String> {
    let source = session::open_regular_file(path, MAX_FILE_BYTES)?;
    let staging = private_directory(&std::env::temp_dir())?;
    let mut snapshot = NamedTempFile::new_in(staging.path()).map_err(io_error)?;
    let copied =
        io::copy(&mut source.take(MAX_FILE_BYTES + 1), snapshot.as_file_mut()).map_err(io_error)?;
    snapshot.flush().map_err(io_error)?;
    load_snapshot(snapshot.path(), copied)
}

fn load_snapshot(path: &Path, copied: u64) -> Result<Trace, String> {
    let db = open_database(path, copied)?;
    let (header, compressed, count, digest) = db
        .query_one(
            "SELECT CASE WHEN length(header)<=?1 THEN header END,
                    compressed, stop_count, digest FROM trace LIMIT 2",
            [MAX_HEADER_BYTES as i64],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, u8>(1)?,
                    row.get::<_, u32>(2)? as usize,
                    row.get::<_, [u8; 32]>(3)?,
                ))
            },
        )
        .map_err(sql_error)?;
    if compressed > 1 || !(1..=MAX_STOPS).contains(&count) {
        return Err("Invalid trace compression or stop count".into());
    }
    let mut hash = Sha256::new();
    hash_frame(&mut hash, &header);
    let mut trace = Trace::new(decode(&header, MAX_HEADER_BYTES)?)?;
    trace.stops.reserve(count);
    let mut previous = Vec::new();
    // Bound the original JSON before allocating, then apply live capture's
    // validation and independent canonical JSON budget as each stop is admitted.
    let mut remaining = MAX_TRACE_BYTES;
    let mut used = 0;
    let mut stmt = db
        .prepare("SELECT seq,prefix,suffix,raw_len,payload FROM stops ORDER BY seq LIMIT ?1")
        .map_err(sql_error)?;
    let mut rows = stmt.query([count as i64 + 1]).map_err(sql_error)?;
    while let Some(row) = rows.next().map_err(sql_error)? {
        let seq = row.get::<_, u32>(0).map_err(sql_error)? as usize;
        let index = trace.stops.len();
        if seq != index + 1 || seq > count {
            return Err("Missing, extra or out-of-order trace stop".into());
        }
        let prefix = row.get::<_, u32>(1).map_err(sql_error)? as usize;
        let suffix = row.get::<_, u32>(2).map_err(sql_error)? as usize;
        let length = row.get::<_, u32>(3).map_err(sql_error)? as usize;
        remaining = remaining
            .checked_sub(length)
            .ok_or("Trace exceeds its expanded size limit")?;
        let payload = row
            .get_ref(4)
            .map_err(sql_error)?
            .as_blob()
            .map_err(|_| "Expected a trace payload blob")?;
        let raw = restore(
            index,
            &previous,
            prefix,
            suffix,
            length,
            compressed == 1,
            payload,
        )?;
        hash_frame(&mut hash, &raw);
        trace.push(decode(&raw, MAX_STOP_BYTES)?, &mut used)?;
        previous = raw;
    }
    if trace.stops.len() != count || <[u8; 32]>::from(hash.finalize()) != digest {
        return Err("Incomplete trace or mismatched trace checksum".into());
    }
    Ok(trace)
}

fn open_database(path: &Path, length: u64) -> Result<Connection, String> {
    if length == 0 || length > MAX_FILE_BYTES {
        return Err("Empty or oversized trace database".into());
    }
    let db = Connection::open_with_flags(
        crate::project::immutable_uri(path)?,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(sql_error)?;
    configure(&db, true)?;
    let pragma = |name: &str| {
        db.pragma_query_value(None, name, |row| row.get::<_, i64>(0))
            .map_err(sql_error)
    };
    if pragma("application_id")? != APPLICATION_ID || pragma("user_version")? != VERSION {
        return Err("Unsupported trace format or version".into());
    }
    if pragma("page_count")?.checked_mul(pragma("page_size")?) != Some(length as i64) {
        return Err("Invalid trace database length".into());
    }
    // Match both ordinary tables before any application query. Reject extra
    // objects, views, virtual tables, generated columns, indexes and triggers.
    {
        let mut stmt = db
            .prepare("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY rowid LIMIT 3")
            .map_err(sql_error)?;
        let mut rows = stmt.query([]).map_err(sql_error)?;
        for (name, sql) in SCHEMA {
            let row = rows
                .next()
                .map_err(sql_error)?
                .ok_or("Missing trace table")?;
            for (i, expected) in ["table", name, name, sql].into_iter().enumerate() {
                if row.get_ref(i).map_err(sql_error)? != ValueRef::Text(expected.as_bytes()) {
                    return Err("Unexpected trace database schema".into());
                }
            }
        }
        if rows.next().map_err(sql_error)?.is_some() {
            return Err("Unexpected extra trace database object".into());
        }
    }
    Ok(db)
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8], maximum: usize) -> Result<T, String> {
    if bytes.len() > maximum {
        return Err("Trace record exceeds its size limit".into());
    }
    crate::bounded::check_json(bytes, 8192, super::MAX_TEXT)?;
    serde_json::from_slice(bytes).map_err(|e| format!("Invalid trace record: {e}"))
}

fn restore(
    index: usize,
    previous: &[u8],
    prefix: usize,
    suffix: usize,
    length: usize,
    compressed: bool,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let reused = prefix
        .checked_add(suffix)
        .ok_or("Invalid trace delta length")?;
    if length == 0
        || length > MAX_STOP_BYTES
        || payload.len() > MAX_PAYLOAD
        || reused > previous.len()
        || reused > length
        || (index.is_multiple_of(CHECKPOINT) && reused != 0)
    {
        return Err("Invalid trace stop length or delta".into());
    }
    let changed = length - reused;
    let mut raw = Vec::with_capacity(length + 1);
    raw.extend_from_slice(&previous[..prefix]);
    if compressed {
        // A one-byte overrun slot detects excess output. Require exactly one
        // complete zlib stream, including its trailer, with no trailing bytes.
        raw.resize(prefix + changed + 1, 0);
        let mut decoder = Decompress::new(true);
        let status = decoder
            .decompress(payload, &mut raw[prefix..], FlushDecompress::Finish)
            .map_err(|_| "Invalid compressed trace stop")?;
        if status != Status::StreamEnd
            || decoder.total_in() != payload.len() as u64
            || decoder.total_out() != changed as u64
        {
            return Err("Compressed trace stop has an invalid length or trailer".into());
        }
        raw.truncate(prefix + changed);
    } else if payload.len() == changed {
        raw.extend_from_slice(payload);
    } else {
        return Err("Invalid trace payload length".into());
    }
    raw.extend_from_slice(&previous[previous.len() - suffix..]);
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debugger::trace::sample_trace;

    #[test]
    fn portable_round_trip_ignores_journals_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let trace = sample_trace();
        for compressed in [false, true] {
            let name = format!("trace % # λ {compressed}.grtrace");
            let path = dir.path().join(&name);
            let sidecar = dir.path().join(format!("{name}-journal"));
            fs::write(&sidecar, b"unrelated file").unwrap();
            save(&path, &trace, compressed, &[]).unwrap();
            let original = fs::read(&path).unwrap();
            assert!(original.starts_with(b"SQLite format 3\0"));
            assert!(save(&path, &trace, !compressed, &[]).is_err());
            assert_eq!(load(&path).unwrap(), trace);
            assert_eq!(fs::read(&path).unwrap(), original);
            assert_eq!(fs::read(&sidecar).unwrap(), b"unrelated file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
            }
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 4);
    }

    #[test]
    fn full_recording_and_wide_snapshot_fit_the_reader_budgets() {
        use crate::debugger::trace::{
            MAX_FRAMES, MAX_MODULES, MAX_RANGE_BYTES, MAX_RANGES, MAX_REGISTERS, MAX_TEXT,
            MemoryRange, TraceFrame, TraceMemory, TraceModule,
        };
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("complete.grtrace");
        let mut trace = sample_trace();
        trace.header.config.max_stops = MAX_STOPS;
        let mut row = trace.stops.last().unwrap().as_ref().clone();
        while trace.stops.len() < MAX_STOPS {
            row.seq += 1;
            row.stop += 1;
            row.elapsed_us += 100;
            trace.stops.push(Arc::new(row.clone()));
        }
        save(&path, &trace, false, &[]).unwrap();
        assert_eq!(load(&path).unwrap(), trace);
        #[cfg(all(windows, target_arch = "x86_64"))]
        assert_eq!(
            load_with_executable(&path, &crate::app::test_worker().unwrap()).unwrap(),
            trace
        );

        // All independent collection limits can be reached together. A
        // valid stop from the recorder must fit the JSON reader's node limit.
        trace.stops.truncate(1);
        let first = Arc::make_mut(&mut trace.stops[0]);
        trace.header.config.ranges.clear();
        first.memory.clear();
        for i in 0..MAX_RANGES {
            let address = 0x7000 + (i * MAX_RANGE_BYTES) as u64;
            trace.header.config.ranges.push(MemoryRange {
                address: Some(address),
                length: MAX_RANGE_BYTES,
            });
            first.memory.push(TraceMemory {
                address,
                bytes: Some(vec![0xff; MAX_RANGE_BYTES]),
            });
        }
        for i in first.registers.len()..MAX_REGISTERS {
            first.registers.push((format!("r{i}"), "0".repeat(32)));
        }
        first.frames = (0..MAX_FRAMES)
            .map(|i| TraceFrame {
                level: i as u32,
                address: Some(i as u64),
                function: "λ".repeat(MAX_TEXT / 2),
                module: "fixture".into(),
            })
            .collect();
        first.modules = (0..MAX_MODULES)
            .map(|i| TraceModule {
                base: i as u64,
                name: "x".repeat(MAX_TEXT),
            })
            .collect();
        let wide = dir.path().join("wide.grtrace");
        save(&wide, &trace, true, &[]).unwrap();
        assert_eq!(load(&wide).unwrap(), trace);
        #[cfg(all(windows, target_arch = "x86_64"))]
        assert_eq!(
            load_with_executable(&wide, &crate::app::test_worker().unwrap()).unwrap(),
            trace
        );
    }

    #[test]
    fn concurrent_exports_publish_one_complete_recording() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.grtrace");
        let first = sample_trace();
        let mut second = first.clone();
        second.header.pid += 1;
        let start = std::sync::Barrier::new(2);
        let (a, b) = std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                start.wait();
                save(&path, &first, true, &[])
            });
            start.wait();
            let other = save(&path, &second, false, &[]);
            (writer.join().unwrap(), other)
        });
        assert_ne!(a.is_ok(), b.is_ok(), "{a:?} {b:?}");
        assert_eq!(load(&path).unwrap(), if a.is_ok() { first } else { second });
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn checkpoints_are_independently_readable_and_cannot_become_deltas() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("long.grtrace");
        let mut trace = sample_trace();
        let mut stop = trace.stops.last().unwrap().as_ref().clone();
        while trace.stops.len() < CHECKPOINT + 2 {
            stop.seq += 1;
            stop.stop += 1;
            stop.elapsed_us += 1;
            trace.stops.push(std::sync::Arc::new(stop.clone()));
        }
        save(&path, &trace, false, &[]).unwrap();
        assert_eq!(load(&path).unwrap(), trace);
        let db = Connection::open(&path).unwrap();
        let checkpoint: Vec<u8> = db
            .query_one(
                "SELECT payload FROM stops WHERE seq=?1",
                [CHECKPOINT as i64 + 1],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            checkpoint,
            serde_json::to_vec(trace.stops[CHECKPOINT].as_ref()).unwrap()
        );
        // Reusing the previous JSON's opening brace preserves the checksum
        // while violating the bound on the number of dependent records.
        db.execute(
            "UPDATE stops SET prefix=1, payload=substr(payload,2) WHERE seq=?1",
            [CHECKPOINT as i64 + 1],
        )
        .unwrap();
        drop(db);
        assert!(load(&path).is_err());
    }

    #[test]
    fn all_protected_paths_survive_renames_and_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first");
        let original = dir.path().join("second");
        let renamed = dir.path().join("renamed");
        let alias = dir.path().join("alias.grtrace");
        fs::write(&first, b"one").unwrap();
        fs::write(&original, b"two").unwrap();
        let guards = [
            BinaryProtection::open(&first).unwrap(),
            BinaryProtection::open(&original).unwrap(),
        ];
        fs::rename(&original, &renamed).unwrap();
        fs::hard_link(&renamed, &alias).unwrap();
        let trace = sample_trace();
        for path in [&first, &original, &renamed, &alias] {
            assert!(save(path, &trace, false, &guards).is_err());
        }
        assert!(!original.exists());
        assert_eq!(fs::read(&first).unwrap(), b"one");
        assert_eq!(fs::read(&renamed).unwrap(), b"two");
        assert_eq!(fs::read(&alias).unwrap(), b"two");
        #[cfg(unix)]
        {
            let symlink = dir.path().join("dangling");
            std::os::unix::fs::symlink(&original, &symlink).unwrap();
            assert!(save(&symlink, &trace, true, &[]).is_err());
            assert_eq!(fs::read_link(&symlink).unwrap(), original);
            assert!(!original.exists());
        }
    }

    #[test]
    fn rejects_incompatible_schema_bad_metadata_and_corrupt_stop_sequences() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tampered.grtrace");
        let clean = dir.path().join("clean.grtrace");
        save(&clean, &sample_trace(), false, &[]).unwrap();
        for sql in [
            "PRAGMA application_id=0",
            "PRAGMA user_version=999",
            "CREATE VIEW extra AS SELECT * FROM stops",
            "ALTER TABLE stops ADD COLUMN x INTEGER",
            "INSERT INTO trace SELECT * FROM trace",
            "UPDATE trace SET header=zeroblob(4097)",
            "UPDATE trace SET compressed=2",
            "UPDATE trace SET stop_count=9223372036854775807",
            "UPDATE trace SET stop_count=1",
            "UPDATE trace SET digest=zeroblob(32)",
            "DELETE FROM stops WHERE seq=2",
            "UPDATE stops SET seq=99 WHERE seq=3",
            "UPDATE stops SET prefix=1 WHERE seq=1",
            "UPDATE stops SET suffix=-1 WHERE seq=2",
            "UPDATE stops SET prefix=9223372036854775807 WHERE seq=2",
            "UPDATE stops SET raw_len=9223372036854775807 WHERE seq=2",
            "UPDATE stops SET raw_len=0 WHERE seq=2",
            "UPDATE stops SET payload='text' WHERE seq=2",
            "UPDATE stops SET payload=zeroblob(300000) WHERE seq=2",
        ] {
            fs::copy(&clean, &path).unwrap();
            Connection::open(&path).unwrap().execute_batch(sql).unwrap();
            assert!(load(&path).is_err(), "accepted {sql}");
        }
        let mut truncated = fs::read(&clean).unwrap();
        truncated.pop();
        fs::write(&path, &truncated).unwrap();
        assert!(load(&path).is_err());
        File::create(&path)
            .unwrap()
            .set_len(MAX_FILE_BYTES + 1)
            .unwrap();
        assert!(load(&path).is_err());
    }

    #[test]
    fn delta_handles_insert_delete_identical_and_multibyte_boundaries() {
        for (before, after) in [
            ("abc", "abxc"),
            ("abxc", "abc"),
            ("abc", "abc"),
            ("héllo", "hèllo"),
        ] {
            let previous = before.as_bytes();
            let current = after.as_bytes();
            let (prefix, suffix) = shared_ends(1, previous, current);
            let changed = &current[prefix..current.len() - suffix];
            assert!(changed.len() < current.len());
            for compressed in [false, true] {
                let payload = if compressed {
                    compress(changed).unwrap()
                } else {
                    changed.to_vec()
                };
                let decoded = restore(
                    1,
                    previous,
                    prefix,
                    suffix,
                    current.len(),
                    compressed,
                    &payload,
                )
                .unwrap();
                assert_eq!(decoded, current);
                assert!(
                    restore(
                        CHECKPOINT,
                        previous,
                        prefix,
                        suffix,
                        current.len(),
                        compressed,
                        &payload
                    )
                    .is_err()
                );
            }
        }
        assert!(restore(1, b"abc", 2, 2, 4, false, &[]).is_err());
    }

    #[test]
    fn zlib_requires_exact_bounded_output_and_a_complete_single_stream() {
        let full = vec![0u8; MAX_STOP_BYTES];
        let mut packed = compress(&full).unwrap();
        let decode = |length, data: &[u8]| restore(0, &[], 0, 0, length, true, data);
        assert_eq!(decode(full.len(), &packed).unwrap(), full);
        assert!(decode(1, &packed).is_err());
        assert!(decode(full.len() + 1, &packed).is_err());
        assert!(decode(full.len(), &packed[..packed.len() - 1]).is_err());
        packed.extend_from_within(..);
        assert!(decode(full.len(), &packed).is_err());
    }
}

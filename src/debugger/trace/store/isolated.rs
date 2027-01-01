//! A single trace per private pipe. The host never opens the selected
//! database with SQLite or inflates records supplied by the file.
use super::*;

const MAGIC: &[u8; 8] = b"GRTRACE1";

/// Use a trusted ghidra-rust desktop or console executable as the parser.
/// No in-process retry is performed if isolation or verification fails.
pub fn load_with_executable(path: &Path, executable: &Path) -> Result<Trace, String> {
    let source = session::open_regular_file(path, MAX_FILE_BYTES)?;
    crate::windows::isolation::parse(
        executable,
        source,
        MAX_FILE_BYTES,
        crate::worker::TRACE_ARGUMENT,
        None,
        |pipe| receive(io::BufReader::new(pipe)),
    )
}

pub(crate) fn read_isolated() -> Result<(), String> {
    let snapshot = crate::windows::isolation::snapshot()?;
    let length = fs::metadata(&snapshot).map_err(io_error)?.len();
    let trace = load_snapshot(&snapshot, length)?;
    let mut output = io::BufWriter::new(io::stdout().lock());
    publish(&trace, &mut output)?;
    output.flush().map_err(io_error)
}

fn publish(trace: &Trace, mut output: impl Write) -> Result<(), String> {
    output.write_all(MAGIC).map_err(io_error)?;
    output
        .write_all(&(trace.stops.len() as u32).to_le_bytes())
        .map_err(io_error)?;
    let mut hash = Sha256::new();
    let mut frame = |bytes: Vec<u8>| -> Result<(), String> {
        hash_frame(&mut hash, &bytes);
        output
            .write_all(&(bytes.len() as u32).to_le_bytes())
            .map_err(io_error)?;
        output.write_all(&bytes).map_err(io_error)
    };
    frame(serde_json::to_vec(&trace.header).map_err(|e| e.to_string())?)?;
    for stop in &trace.stops {
        frame(serde_json::to_vec(stop.as_ref()).map_err(|e| e.to_string())?)?;
    }
    output.write_all(&hash.finalize()).map_err(io_error)
}

fn number(reader: &mut impl Read) -> Result<usize, String> {
    let mut bytes = [0; 4];
    reader.read_exact(&mut bytes).map_err(io_error)?;
    Ok(u32::from_le_bytes(bytes) as usize)
}

fn receive(mut input: impl Read) -> Result<Trace, String> {
    let mut magic = [0; 8];
    input.read_exact(&mut magic).map_err(io_error)?;
    let count = number(&mut input)?;
    if &magic != MAGIC || !(1..=MAX_STOPS).contains(&count) {
        return Err("Invalid isolated trace reply".into());
    }
    let mut hash = Sha256::new();
    let mut frame = |limit| -> Result<Vec<u8>, String> {
        let length = number(&mut input)?;
        if length == 0 || length > limit {
            return Err("Invalid isolated trace record size".into());
        }
        let mut bytes = vec![0; length];
        input.read_exact(&mut bytes).map_err(io_error)?;
        hash_frame(&mut hash, &bytes);
        Ok(bytes)
    };
    let mut trace = Trace::new(decode(&frame(MAX_HEADER_BYTES)?, MAX_HEADER_BYTES)?)?;
    let mut remaining = MAX_TRACE_BYTES;
    let mut used = 0;
    for _ in 0..count {
        let bytes = frame(remaining.min(MAX_STOP_BYTES))?;
        remaining -= bytes.len();
        trace.push(decode(&bytes, MAX_STOP_BYTES)?, &mut used)?;
    }
    let mut digest = [0; 32];
    input.read_exact(&mut digest).map_err(io_error)?;
    if digest != <[u8; 32]>::from(hash.finalize()) || input.read(&mut [0]).map_err(io_error)? != 0 {
        return Err("Isolated trace reply checksum or framing mismatch".into());
    }
    Ok(trace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debugger::trace::sample_trace;

    #[test]
    fn isolated_trace_rechecks_framing_and_semantics() {
        let trace = sample_trace();
        let mut bytes = Vec::new();
        publish(&trace, &mut bytes).unwrap();
        assert_eq!(receive(&bytes[..]).unwrap(), trace);
        for end in [0, 13, bytes.len() - 1] {
            assert!(receive(&bytes[..end]).is_err());
        }
        bytes.push(0);
        assert!(receive(&bytes[..]).is_err());
        bytes.pop();
        bytes[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(receive(&bytes[..]).is_err());
        let mut bad = trace;
        bad.header.config.max_stops = 0;
        bytes.clear();
        publish(&bad, &mut bytes).unwrap();
        assert!(receive(&bytes[..]).is_err());
    }

    #[test]
    fn isolated_trace_roundtrip_and_failed_launch() {
        let directory = tempfile::tempdir().unwrap();
        let worker = crate::app::test_worker().unwrap();
        let trace = sample_trace();
        for compressed in [false, true] {
            let path = directory
                .path()
                .join(format!("sample λ {compressed}.grtrace"));
            save(&path, &trace, compressed, &[]).unwrap();
            let original = fs::read(&path).unwrap();
            assert!(load_with_executable(&path, &directory.path().join("missing.exe")).is_err());
            assert_eq!(load_with_executable(&path, &worker).unwrap(), trace);
            assert_eq!(fs::read(&path).unwrap(), original);
            fs::write(&path, &original[..original.len() / 2]).unwrap();
            assert!(load_with_executable(&path, &worker).is_err());
        }
    }
}

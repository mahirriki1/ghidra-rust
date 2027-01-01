//! API v1 queries and opted-in v2 editing through the real console and
//! worker. Check valid requests and every reply against their schema.
#![cfg(any(target_os = "linux", windows))]
#[allow(dead_code)]
mod common;
#[path = "support/debug_image.rs"]
mod debug_image;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

const SCHEMA: &str = include_str!("../docs/headless-v1.schema.json");
const SCHEMA_V2: &str = include_str!("../docs/headless-v2.schema.json");
const GUIDE: &str = include_str!("../docs/headless.md");

/// The subset of JSON Schema 2020-12 the published schema uses. Any other
/// keyword fails, so the schema cannot silently rely on unchecked rules.
struct Schema(Value);

impl Schema {
    fn load() -> Self {
        Self(serde_json::from_str(SCHEMA).expect("schema is JSON"))
    }

    fn extensions() -> Self {
        Self(
            serde_json::from_str(include_str!("../docs/desktop-extensions-v1.schema.json"))
                .expect("extension schema is JSON"),
        )
    }

    fn v2() -> Self {
        Self(serde_json::from_str(SCHEMA_V2).expect("v2 schema is JSON"))
    }

    fn check(&self, definition: &str, value: &Value) -> Result<(), String> {
        let reference = json!({ "$ref": format!("#/$defs/{definition}") });
        self.validate(&reference, value, "$")
    }

    fn assert(&self, definition: &str, value: &Value) {
        if let Err(error) = self.check(definition, value) {
            panic!("{definition} does not match the schema: {error}\n{value}");
        }
    }

    /// The mathematical integer value of a JSON number, as Draft 2020-12
    /// compares numbers: `1`, `1.0` and `1e0` are the same integer. Exact
    /// `u64`/`i64` tokens keep every bit; other spellings are accepted only
    /// for the small, exactly represented whole values this corpus uses.
    /// This helper is scoped to the checked subset and its test corpus; it
    /// is not a general JSON Schema numeric model.
    fn integer(value: &Value) -> Option<i128> {
        if let Some(exact) = value
            .as_u64()
            .map(i128::from)
            .or_else(|| value.as_i64().map(i128::from))
        {
            return Some(exact);
        }
        const EXACT: f64 = 9_007_199_254_740_992.0; // 2^53
        let float = value.as_f64()?;
        (float.is_finite() && float.fract() == 0.0 && float.abs() <= EXACT).then_some(float as i128)
    }

    /// Schema equality: numbers compare by value, everything else exactly.
    fn equal(a: &Value, b: &Value) -> bool {
        match (a, b) {
            (Value::Number(_), Value::Number(_)) => match (Self::integer(a), Self::integer(b)) {
                (Some(a), Some(b)) => a == b,
                (None, None) => a.as_f64() == b.as_f64(),
                _ => false,
            },
            (Value::Array(a), Value::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(a, b)| Self::equal(a, b))
            }
            (Value::Object(a), Value::Object(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|(k, v)| b.get(k).is_some_and(|w| Self::equal(v, w)))
            }
            _ => a == b,
        }
    }

    fn validate(&self, schema: &Value, value: &Value, path: &str) -> Result<(), String> {
        let Some(rules) = schema.as_object() else {
            return Err(format!("{path}: schema is not an object"));
        };
        for (keyword, rule) in rules {
            match keyword.as_str() {
                "$ref" => {
                    if let Some(reference) = rule
                        .as_str()
                        .unwrap()
                        .strip_prefix("headless-v1.schema.json")
                    {
                        Self::load().validate(&json!({"$ref": reference}), value, path)?;
                        continue;
                    }
                    let pointer = rule.as_str().unwrap().trim_start_matches('#');
                    let target = self
                        .0
                        .pointer(pointer)
                        .ok_or_else(|| format!("missing {pointer}"))?;
                    self.validate(target, value, path)?;
                }
                "type" => {
                    let ok = match rule.as_str().unwrap() {
                        "object" => value.is_object(),
                        "array" => value.is_array(),
                        "string" => value.is_string(),
                        "boolean" => value.is_boolean(),
                        "null" => value.is_null(),
                        "integer" => Self::integer(value).is_some(),
                        other => panic!("unsupported type {other}"),
                    };
                    if !ok {
                        return Err(format!("{path}: expected {rule}"));
                    }
                }
                "const" if !Self::equal(value, rule) => {
                    return Err(format!("{path}: expected {rule}"));
                }
                "const" => {}
                "enum" => {
                    if !rule
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|v| Self::equal(v, value))
                    {
                        return Err(format!("{path}: {value} is not one of {rule}"));
                    }
                }
                "minimum" | "maximum" => {
                    let (Some(actual), Some(bound)) = (Self::integer(value), Self::integer(rule))
                    else {
                        continue;
                    };
                    if (keyword == "minimum" && actual < bound)
                        || (keyword == "maximum" && actual > bound)
                    {
                        return Err(format!("{path}: {actual} violates {keyword} {bound}"));
                    }
                }
                "minLength" | "maxLength" => {
                    let Some(text) = value.as_str() else { continue };
                    let (count, bound) = (text.chars().count() as u64, rule.as_u64().unwrap());
                    if (keyword == "minLength" && count < bound)
                        || (keyword == "maxLength" && count > bound)
                    {
                        return Err(format!("{path}: length {count} violates {keyword}"));
                    }
                }
                "minItems" | "maxItems" => {
                    let Some(items) = value.as_array() else {
                        continue;
                    };
                    let (count, bound) = (items.len() as u64, rule.as_u64().unwrap());
                    if (keyword == "minItems" && count < bound)
                        || (keyword == "maxItems" && count > bound)
                    {
                        return Err(format!("{path}: {count} items violates {keyword}"));
                    }
                }
                "items" => {
                    for (index, item) in value.as_array().into_iter().flatten().enumerate() {
                        self.validate(rule, item, &format!("{path}[{index}]"))?;
                    }
                }
                "required" => {
                    let Some(object) = value.as_object() else {
                        continue;
                    };
                    for name in rule.as_array().unwrap() {
                        if !object.contains_key(name.as_str().unwrap()) {
                            return Err(format!("{path}: missing {name}"));
                        }
                    }
                }
                "properties" => {
                    let Some(object) = value.as_object() else {
                        continue;
                    };
                    for (name, property) in rule.as_object().unwrap() {
                        if let Some(field) = object.get(name) {
                            self.validate(property, field, &format!("{path}.{name}"))?;
                        }
                    }
                }
                "additionalProperties" => {
                    let Some(object) = value.as_object() else {
                        continue;
                    };
                    assert_eq!(rule, &Value::Bool(false), "only `false` is used");
                    let known = rules.get("properties").and_then(Value::as_object);
                    for name in object.keys() {
                        if !known.is_some_and(|known| known.contains_key(name)) {
                            return Err(format!("{path}: unexpected field {name}"));
                        }
                    }
                }
                "oneOf" | "anyOf" => {
                    let errors: Vec<String> = rule
                        .as_array()
                        .unwrap()
                        .iter()
                        .filter_map(|branch| self.validate(branch, value, path).err())
                        .collect();
                    let matched = rule.as_array().unwrap().len() - errors.len();
                    if matched == 0 || (keyword == "oneOf" && matched != 1) {
                        return Err(format!(
                            "{path}: {matched} branches of {keyword} matched ({})",
                            errors.join("; ")
                        ));
                    }
                }
                "contains" => {
                    let Some(items) = value.as_array() else {
                        continue;
                    };
                    if !items
                        .iter()
                        .any(|item| self.validate(rule, item, path).is_ok())
                    {
                        return Err(format!("{path}: no item matches {rule}"));
                    }
                }
                "pattern" => {
                    // Match only the three published patterns. A new one must
                    // have an independent check before a test can use it.
                    let Some(text) = value.as_str() else { continue };
                    let valid = match rule.as_str().unwrap() {
                        r"^[\x00-\x7F]+$" => !text.is_empty() && text.is_ascii(),
                        "^[a-z][a-z0-9_.-]*$" => {
                            let mut chars = text.chars();
                            matches!(chars.next(), Some('a'..='z'))
                                && chars
                                    .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_' | '.' | '-'))
                        }
                        "^[!-~](?:[ -~]*[!-~])?$" => {
                            !text.is_empty()
                                && !text.starts_with(' ')
                                && !text.ends_with(' ')
                                && text.chars().all(|c| (' '..='~').contains(&c))
                        }
                        other => panic!("unsupported pattern {other}"),
                    };
                    if !valid {
                        return Err(format!("{path}: {text:?} violates {rule}"));
                    }
                }
                "$schema" | "$id" | "$defs" | "title" | "description" => {}
                other => panic!("unsupported schema keyword {other}"),
            }
        }
        Ok(())
    }
}

/// One minimal valid command of every kind, as a client would send it.
fn examples() -> Vec<Value> {
    vec![
        json!({"kind":"hello"}),
        json!({"kind":"info"}),
        json!({"kind":"annotations"}),
        json!({"kind":"function","address":4198400}),
        json!({"kind":"discover"}),
        json!({"kind":"strings","minimum_length":4}),
        json!({"kind":"crypto"}),
        json!({"kind":"bytes","address":4198400,"length":16}),
        json!({"kind":"linkage","cursor":0}),
        json!({"kind":"save_project"}),
        json!({"kind":"functions"}),
        json!({"kind":"symbols","limit":10}),
        json!({"kind":"xrefs","address":4198400,"direction":"to"}),
        json!({"kind":"search_memory","pattern":{"kind":"hex","bytes":[85,0],"mask":[255,0]}}),
        json!({"kind":"search_text","query":"main","sources":["names","labels"]}),
        json!({"kind":"listing","address":4198400,"length":256}),
        json!({"kind":"data","address":4198400}),
        json!({"kind":"debug_info","start":4198400,"limit":20}),
        json!({"kind":"debug_types","source":"companion","selected":[1,7]}),
    ]
}

#[test]
fn schema_commands_serde_and_documented_examples_agree() {
    let schema = Schema::load();
    let v2 = Schema::v2();
    let import = json!({"kind":"import_debug_types","token":"3-0123456789abcdef"});
    assert!(schema.check("command", &import).is_err());
    v2.assert("command", &import);
    serde_json::from_value::<ghidra_rust::headless::Command>(import).unwrap();
    for invalid in [
        json!({"kind":"import_debug_types","token":"x","path":"a.pdb"}),
        json!({"kind":"import_debug_types","token":""}),
        json!({"kind":"import_debug_types","token":"A".repeat(65)}),
    ] {
        assert!(v2.check("command", &invalid).is_err());
    }
    let listed: Vec<String> = schema.0["$defs"]["command"]["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            v["$ref"]
                .as_str()
                .unwrap()
                .trim_start_matches("#/$defs/command_")
                .to_owned()
        })
        .collect();
    assert_eq!(listed, ghidra_rust::headless::queries::COMMANDS);
    let examples = examples();
    assert_eq!(examples.len(), listed.len());
    for (command, kind) in examples.iter().zip(&listed) {
        assert_eq!(command["kind"], kind.as_str());
        schema.assert("command", command);
        v2.assert("command", command);
        serde_json::from_value::<ghidra_rust::headless::Command>(command.clone())
            .unwrap_or_else(|e| panic!("{command}: {e}"));
    }
    // Both the schema and the server reject these.
    for command in [
        json!({"kind":"functions","limit":0}),
        json!({"kind":"functions","path":"/etc/passwd"}),
        json!({"kind":"xrefs","address":1,"direction":"sideways"}),
        json!({"kind":"search_memory","pattern":{"kind":"regex","text":"a+"}}),
        json!({"kind":"search_text","query":"","sources":["names"]}),
        json!({"kind":"search_text","query":"x","sources":["files"]}),
        json!({"kind":"listing","address":1,"length":65537}),
        json!({"kind":"debug_info","path":"a.pdb"}),
        json!({"kind":"debug_types","source":"auto"}),
        json!({"kind":"debug_types","source":"embedded","selected":[0]}),
        json!({"kind":"import_debug_types","token":"","file":"a.pdb"}),
        json!({"kind":"open","path":"/etc/passwd"}),
    ] {
        assert!(schema.check("command", &command).is_err(), "{command}");
    }
    for command in [
        json!({"kind":"debug_info","path":"a.pdb"}),
        json!({"kind":"debug_types","source":"auto"}),
        json!({"kind":"import_debug_types","token":"test","file":"a.pdb"}),
        json!({"kind":"functions","path":"/etc/passwd"}),
        json!({"kind":"xrefs","address":1,"direction":"sideways"}),
        json!({"kind":"search_memory","pattern":{"kind":"regex","text":"a+"}}),
        json!({"kind":"search_text","query":"x","sources":["files"]}),
        json!({"kind":"open","path":"/etc/passwd"}),
    ] {
        assert!(serde_json::from_value::<ghidra_rust::headless::Command>(command).is_err());
    }
    // Every documented example must match the version it uses.
    let documented: Vec<&str> = GUIDE
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("{\"api_version\""))
        .collect();
    assert!(documented.len() >= 8);
    for line in documented {
        let value: Value = serde_json::from_str(line).unwrap();
        let schema = if value["api_version"] == 2 {
            &v2
        } else {
            &schema
        };
        if value.get("command").is_some() {
            schema.assert("request", &value);
        } else {
            schema.assert("reply", &value);
        }
    }
    // A reply with an undocumented field, or a wrong type, is rejected.
    let reply = json!({"api_version":1,"id":1,"result":{"kind":"functions","functions":[],
        "next":null,"total":0,"truncated":false}});
    schema.assert("reply", &reply);
    let mut extra = reply.clone();
    extra["result"]["extra"] = json!(1);
    assert!(schema.check("reply", &extra).is_err());
    let mut wrong = reply;
    wrong["result"]["total"] = json!(-1);
    assert!(schema.check("reply", &wrong).is_err());
}

#[test]
fn listing_schema_keeps_edits_out_of_v1_and_checks_the_published_examples() {
    let read = Schema::load();
    let edits = Schema::v2();
    let mut documented = 0;
    for line in include_str!("../docs/headless-listing.md")
        .lines()
        .filter(|s| s.starts_with("{\"api_version\""))
    {
        let value: Value = serde_json::from_str(line).unwrap();
        if let Some(command) = value.get("command") {
            edits.assert("request", &value);
            serde_json::from_value::<ghidra_rust::headless::Command>(command.clone()).unwrap();
            if matches!(
                command["kind"].as_str(),
                Some("preview_data" | "edit_listing")
            ) {
                assert!(read.check("command", command).is_err());
            }
        } else {
            edits.assert("reply", &value);
        }
        documented += 1;
    }
    assert!(documented >= 10);
    for malformed in [
        json!({"operation":"define","item":{"span":{"start":12,"end":20},"format":{"kind":"pointer","width":3,"order":"little"}}}),
        json!({"operation":"array","span":{"start":4,"end":8},"element":{"builtin":"uint8_t"},"dimensions":[2,0]}),
        json!({"operation":"undo","path":"untrusted"}),
    ] {
        assert!(edits.check("edit", &malformed).is_err());
    }
    read.assert(
        "xref_row",
        &json!({"kind":"pointer","source":4198400,"target":4210688}),
    );
    read.assert(
        "data_definition",
        &json!({
            "base":4198400,"size":4,"name":"uint32_t",
            "format":{"kind":"pointer","width":4,"order":"big"},
            "pointer":{"source":4198400,"value":4210688,"mapped":true}
        }),
    );
}

struct Fixture {
    _directory: tempfile::TempDir,
    /// A folder whose name has spaces and non-ASCII characters; the binary
    /// and every project live in it.
    folder: PathBuf,
    path: PathBuf,
    /// `branch_loop`, a leaf called once from `main`.
    function: u64,
    /// `base64_message`, a constant string.
    message: u64,
}

fn fixture() -> Option<Fixture> {
    use object::{Object, ObjectSymbol};
    let directory = tempfile::tempdir().unwrap();
    let folder = directory.path().join("query fixture é ü");
    std::fs::create_dir(&folder).unwrap();
    #[cfg(target_os = "linux")]
    let path = {
        let path = folder.join("fixture");
        let output = Command::new("gcc")
            .args(["-O0", "-g", "-fno-pie", "-no-pie"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/sample.c"
            ))
            .arg("-o")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        path
    };
    #[cfg(windows)]
    let path = {
        let Some(source) = std::env::var_os("GHIDRA_RUST_TEST_PE") else {
            eprintln!("Set GHIDRA_RUST_TEST_PE using scripts/build-windows.ps1");
            return None;
        };
        let path = folder.join("fixture.exe");
        std::fs::copy(source, &path).unwrap();
        path
    };
    let bytes = std::fs::read(&path).unwrap();
    let image = object::File::parse(bytes.as_slice()).unwrap();
    let find = |name: &[u8]| {
        image
            .symbols()
            .find(|s| s.name_bytes().ok() == Some(name))
            .map(|s| s.address())
            .or_else(|| {
                image
                    .exports()
                    .unwrap()
                    .iter()
                    .find(|s| s.name() == name)
                    .map(|s| s.address())
            })
            .unwrap()
    };
    Some(Fixture {
        function: find(b"branch_loop"),
        message: find(b"base64_message"),
        path,
        folder,
        _directory: directory,
    })
}

/// One console session with interactive JSON-lines framing.
struct Console {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    id: u64,
    schema: Schema,
}

impl Console {
    fn start(args: &[&std::ffi::OsStr]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ghidra-rust-headless"))
            .args(args)
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        Self {
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
            id: 0,
            schema: Schema::load(),
        }
    }

    fn binary(f: &Fixture, extra: &[&std::ffi::OsStr]) -> Self {
        Self::path(&f.path, extra)
    }

    fn path(binary: &std::path::Path, extra: &[&std::ffi::OsStr]) -> Self {
        let mut args = vec![std::ffi::OsStr::new("--binary"), binary.as_os_str()];
        args.extend_from_slice(extra);
        Self::start(&args)
    }

    /// Writes `line` verbatim with LF and returns its schema-checked reply.
    /// The caller states the reply's expected `id`.
    fn raw(&mut self, line: &str, id: Value) -> Value {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        self.reply(id)
    }

    fn reply(&mut self, id: Value) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        assert!(line.ends_with('\n') && !line.ends_with("\r\n"));
        let reply: Value = serde_json::from_str(&line).unwrap();
        self.schema.assert("reply", &reply);
        assert_eq!(reply["id"], id, "{reply}");
        reply
    }

    /// Writes one frame with `ending` and returns its schema-checked reply.
    /// Requests meant to be rejected may fall outside the schema.
    fn frame(&mut self, command: Value, ending: &str, valid: bool) -> Value {
        self.id += 1;
        let version = &self.schema.0["$defs"]["request"]["properties"]["api_version"]["const"];
        let request = json!({"api_version": version, "id": self.id, "command": command});
        if valid {
            self.schema.assert("request", &request);
        }
        let stdin = self.stdin.as_mut().unwrap();
        write!(stdin, "{request}{ending}").unwrap();
        stdin.flush().unwrap();
        self.reply(json!(self.id))
    }

    fn ok(&mut self, command: Value) -> Value {
        let reply = self.frame(command.clone(), "\n", true);
        assert!(reply["error"].is_null(), "{command}: {reply}");
        reply["result"].clone()
    }

    fn error(&mut self, command: Value) -> String {
        let reply = self.frame(command.clone(), "\n", false);
        reply["error"]["code"]
            .as_str()
            .unwrap_or_else(|| panic!("{command} succeeded: {reply}"))
            .to_owned()
    }

    /// Follows `next` continuations from a first page without `cursor` and
    /// returns every `field` record.
    fn indexed(&mut self, mut command: Value, field: &str) -> Vec<Value> {
        let mut records = Vec::new();
        loop {
            let page = self.ok(command.clone());
            assert_eq!(page["offset"].as_u64().unwrap() as usize, records.len());
            records.extend(page[field].as_array().unwrap().iter().cloned());
            match page["next"].as_str() {
                Some(next) => command["cursor"] = json!(next),
                None => {
                    assert!(page["next"].is_null());
                    assert_eq!(page["total"].as_u64().unwrap() as usize, records.len());
                    return records;
                }
            }
        }
    }

    /// The `next` continuation of one page.
    fn next(&mut self, command: Value) -> String {
        let page = self.ok(command.clone());
        page["next"]
            .as_str()
            .unwrap_or_else(|| panic!("{command}: no next page: {page}"))
            .to_owned()
    }

    /// Every inventory function, by address.
    fn functions(&mut self) -> Vec<Value> {
        // MSVC fixtures carry the CRT and exceed one default page.
        let mut functions = Vec::new();
        let mut start = 0;
        loop {
            let page = self.ok(json!({"kind":"functions","start":start}));
            functions.extend(page["functions"].as_array().unwrap().iter().cloned());
            match page["next"].as_u64() {
                Some(next) => start = next,
                None => {
                    assert!(page["next"].is_null());
                    assert_eq!(page["total"].as_u64().unwrap() as usize, functions.len());
                    return functions;
                }
            }
        }
    }

    fn discover_all(&mut self) {
        for _ in 0..512 {
            if self.ok(json!({"kind":"discover"}))["complete"] == true {
                return;
            }
        }
        panic!("discovery did not complete");
    }

    fn finish(mut self) {
        drop(self.stdin.take());
        let status = self.child.wait().unwrap();
        assert!(status.success());
    }
}

/// Follows a listing range's `next` verbatim and checks the positional
/// contract: a fixed exclusive end, every row starting inside the range,
/// strictly increasing (address, rank) positions with `length` measured to
/// that end, and termination. Returns the rows and whether some page stayed
/// at its address (`kept`) or moved past it (`advanced`).
fn walk_listing(
    console: &mut Console,
    address: u64,
    length: u64,
    limit: u64,
) -> (Vec<Value>, bool, bool) {
    let end = address + length;
    let rank = |value: &Value| match value.as_str() {
        None | Some("section") => 0,
        Some("function") => 1,
        Some("body") => 2,
        Some(other) => panic!("unknown rank {other}"),
    };
    let mut request = json!({"kind":"listing","address":address,"length":length,"limit":limit});
    let (mut walked, mut kept, mut advanced) = (Vec::new(), false, false);
    // Bounded independently of the rows, so empty pages cannot loop.
    for _ in 0..=length.saturating_mul(4) {
        let page = console.ok(request.clone());
        assert_eq!(page["end"], end);
        let rows = page["rows"].as_array().unwrap();
        assert!(rows.len() as u64 <= limit);
        for row in rows {
            let start = row["address"].as_u64().unwrap();
            assert!((address..end).contains(&start), "{row} outside the range");
        }
        walked.extend(rows.iter().cloned());
        let next = &page["next"];
        if next.is_null() {
            return (walked, kept, advanced);
        }
        let at = next["address"].as_u64().unwrap();
        assert!((address..end).contains(&at));
        assert_eq!(next["length"].as_u64().unwrap(), end - at);
        let from = (request["address"].as_u64().unwrap(), rank(&request["rank"]));
        assert!((at, rank(&next["rank"])) > from, "{next} does not advance");
        if at == from.0 {
            kept = true;
        } else {
            advanced = true;
        }
        request = json!({"kind":"listing","address":next["address"],"rank":next["rank"],
            "length":next["length"],"limit":limit});
    }
    panic!("the listing walk did not terminate");
}

fn addresses(rows: &[Value], field: &str) -> Vec<u64> {
    rows.iter()
        .map(|row| row[field].as_u64().unwrap())
        .collect()
}

#[test]
fn extension_schema_checks_the_example_and_rejects_invalid_command_shapes() {
    use ghidra_rust::extensions::Package;

    let schema = Schema::extensions();
    let example: Value = serde_json::from_slice(include_bytes!(
        "../examples/extensions/fixture-inspection.grext"
    ))
    .unwrap();
    let check = |manifest: &Value| schema.validate(&schema.0, manifest, "$");
    check(&example).unwrap();
    for (field, wrong) in [
        ("/api_version", json!(2)),
        ("/id", json!("bad/id")),
        ("/name", json!("trailing space ")),
        ("/commands", json!([])),
        ("/commands/0/id", json!("Name")),
        ("/commands/0/title", json!("a\nb")),
        ("/commands/0/search/source", json!("files")),
        ("/commands/1/search/pattern", json!("\u{e9}\u{e9}")),
        ("/commands/2/search/text", json!("\u{e5}")),
        ("/commands/2/search/kind", json!("code")),
        ("/commands/2/search/match_case", json!("yes")),
        (
            "/commands/2/search",
            json!({"kind":"text","query":"x","source":"all"}),
        ),
        (
            "/commands/2/search",
            json!({"kind":"hex","pattern":"01","path":"ignored"}),
        ),
    ] {
        let mut bad = example.clone();
        *bad.pointer_mut(field).unwrap() = wrong;
        assert!(check(&bad).is_err(), "{field}");
        assert!(
            Package::from_slice(&serde_json::to_vec(&bad).unwrap()).is_err(),
            "{field}"
        );
    }
    // Length in Unicode scalars is not the encoded length. This passes
    // structural validation while the official reader rejects 260 UTF-16LE bytes.
    let mut large = example;
    large["commands"][0]["search"] = json!({
        "kind":"utf16_le","match_case":true,"text":"\u{1f600}".repeat(65)
    });
    check(&large).unwrap();
    assert!(Package::from_slice(&serde_json::to_vec(&large).unwrap()).is_err());
}

#[test]
fn package_frames_escape_controls_and_validate_utf16_and_every_text_source() {
    use ghidra_rust::extensions::Package;
    let schema = Schema::load();
    let extensions = Schema::extensions();
    let query = "first\nsecond\u{202e}\u{2028}é";
    let check = |search: Value| {
        let manifest = json!({
            "api_version":1, "id":"review", "name":"Review",
            "commands":[{"id":"check", "title":"Check", "search":search}]
        });
        extensions.assert("manifest", &manifest);
        let package = Package::from_slice(&serde_json::to_vec(&manifest).unwrap()).unwrap();
        let command = package.commands().next().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&command.parameters()).unwrap(),
            search
        );
        assert!(command.request_json(0).is_err());
        let line = command.request_json(47).unwrap();
        assert!(!line.contains(['\n', '\r', '\u{2028}', '\u{202e}']));
        let request = serde_json::from_str::<Value>(&line).unwrap();
        schema.assert("request", &request);
        assert_eq!(request["id"], 47);
        assert_eq!(request["api_version"], 1);
        assert_eq!(request["command"]["match_case"], false);
        request["command"].clone()
    };
    for kind in ["utf16_le", "utf16_be"] {
        let wide = check(json!({"kind":kind, "text":query, "match_case":false}));
        assert_eq!(wide["pattern"], json!({"kind":kind, "text":query}));
    }
    for source in [
        "all", "names", "imports", "exports", "strings", "labels", "comments",
    ] {
        let text =
            check(json!({"kind":"text", "query":query, "source":source, "match_case":false}));
        assert_eq!(text["query"], query);
        if source == "all" {
            assert!(text["sources"].is_null());
        } else {
            assert_eq!(text["sources"], json!([source]));
        }
    }
}

#[test]
fn reviewed_extension_commands_produce_only_v1_searches_on_the_original_fixture() {
    let Some(f) = fixture() else { return };
    let original = std::fs::read(&f.path).unwrap();
    let package = ghidra_rust::extensions::Package::from_slice(include_bytes!(
        "../examples/extensions/fixture-inspection.grext"
    ))
    .unwrap();
    let mut console = Console::binary(&f, &[]);
    for (index, command) in package.commands().enumerate() {
        let id = index as u64 + 1;
        let line = command.request_json(id).unwrap();
        let request = serde_json::from_str::<Value>(&line).unwrap();
        console.schema.assert("request", &request);
        assert!(matches!(
            request["command"]["kind"].as_str(),
            Some("search_text" | "search_memory")
        ));
        let reply = console.raw(&line, json!(id));
        assert!(reply["error"].is_null(), "{reply}");
        let results = addresses(reply["result"]["hits"].as_array().unwrap(), "address");
        match command.id() {
            "branches" => assert!(results.contains(&f.function)),
            "encoded" => assert!(results.contains(&f.message)),
            "marker" => {
                assert_eq!(results.len(), 2);
                assert_eq!(results[1] - results[0], 7);
            }
            other => panic!("Unexpected fixture command {other}"),
        }
    }
    console.finish();
    assert_eq!(std::fs::read(&f.path).unwrap(), original);
}

#[test]
fn rv64_mixed_width_manual_listing_survives_undo_and_both_project_modes() {
    check_riscv_listing(common::rv64_elf(false), "RISC-V 64");
}

#[test]
fn rv32_mixed_width_manual_listing_survives_undo_and_both_project_modes() {
    check_riscv_listing(common::rv32_elf(false), "RISC-V 32");
}

fn check_riscv_listing((image, base): (Vec<u8>, u64), architecture: &str) {
    use std::ffi::OsStr;
    let root = tempfile::tempdir().unwrap();
    let binary = root.path().join("listing.elf");
    std::fs::write(&binary, &image).unwrap();
    let start = base + 26;
    let select = |address, end| {
        json!({"kind":"edit_listing","edit":{
            "operation":"disassemble", "selection":{"mode":"ranges","ranges":[{"start":address,"end":end}]}
        }})
    };
    let listing = json!({"kind":"listing","address":start,"length":6});
    let check = |page: &Value| {
        let rows = page["rows"].as_array().unwrap();
        let instructions = rows
            .iter()
            .filter(|row| row["kind"] == "instruction")
            .collect::<Vec<_>>();
        assert_eq!(instructions.len(), 2, "{page}");
        for (row, offset, len) in [(instructions[0], 26usize, 4usize), (instructions[1], 30, 2)] {
            assert_eq!(row["address"], base + offset as u64);
            assert_eq!(row["end"], base + (offset + len) as u64);
            assert_eq!(
                row["bytes"],
                json!(&image[0x100 + offset..0x100 + offset + len])
            );
        }
    };
    for embed in [false, true] {
        let output = root.path().join(format!("listing-{embed}.grproj"));
        let mut console = Console::path(
            &binary,
            &[
                OsStr::new("--listing-edits"),
                OsStr::new("--output-project"),
                output.as_os_str(),
            ],
        );
        console.schema = Schema::v2();
        assert_eq!(
            console.error(select(start + 1, start + 6)),
            "invalid_request"
        );
        assert_eq!(console.ok(select(start, start + 6))["can_undo"], true);
        check(&console.ok(listing.clone()));
        let step = |operation| json!({"kind":"edit_listing","edit":{"operation":operation}});
        assert_eq!(console.ok(step("undo"))["can_redo"], true);
        assert_eq!(console.ok(step("redo"))["can_redo"], false);
        check(&console.ok(listing.clone()));
        console.ok(json!({"kind":"save_project","embed_binary":embed}));
        console.finish();
        let project = ghidra_rust::project::ProjectData::load(&output).unwrap();
        assert!(!project.data.definitions.is_empty());
        assert_eq!(project.data.info.architecture, architecture);
        assert_eq!(project.binary.is_some(), embed);
        let mut args = vec![OsStr::new("--project"), output.as_os_str()];
        if !embed {
            args.extend([OsStr::new("--binary"), binary.as_os_str()]);
        }
        let mut reopened = Console::start(&args);
        check(&reopened.ok(listing.clone()));
        reopened.finish();
        assert_eq!(std::fs::read(&binary).unwrap(), image);
    }
}

#[test]
#[ignore = "requires the original Clang ARM and Thumb fixtures"]
fn explicit_firmware_modes_bound_manual_edits_and_project_replay() {
    use object::{Object, ObjectSection};
    use std::ffi::OsStr;
    let dir = tempfile::tempdir().unwrap();
    let generated = PathBuf::from(std::env::var_os("GHIDRA_RUST_TEST_ARCHITECTURES").unwrap());
    let input = dir.path().join("mixed.bin");
    let mut bytes = Vec::new();
    for (name, length) in [("arm.elf", 12), ("thumb.elf", 8)] {
        let raw = std::fs::read(generated.join(name)).unwrap();
        let elf = object::File::parse(raw.as_slice()).unwrap();
        let text = elf.section_by_name(".text").unwrap().data().unwrap();
        bytes.extend_from_slice(&text[..length]);
    }
    std::fs::write(&input, &bytes).unwrap();
    let select = |start: u64, end: u64| {
        json!({"kind":"edit_listing","edit":{
            "operation":"disassemble", "selection":{"mode":"ranges","ranges":[{"start":start,"end":end}]}
        }})
    };
    let verify = |console: &mut Console| {
        for (address, length, file, widths) in [
            (0x1000u64, 12, 0usize, [4usize, 4, 4]),
            (0x2002, 8, 12, [4, 2, 2]),
        ] {
            let page = console.ok(json!({"kind":"listing","address":address,"length":length}));
            let rows: Vec<_> = page["rows"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| r["kind"] == "instruction")
                .collect();
            assert_eq!(rows.len(), widths.len(), "{page}");
            let mut offset = 0;
            for (row, width) in rows.into_iter().zip(widths) {
                assert_eq!(row["address"], address + offset as u64);
                assert_eq!(
                    row["bytes"],
                    json!(&bytes[file + offset..file + offset + width])
                );
                offset += width;
            }
        }
    };
    for embed in [false, true] {
        let output = dir.path().join(format!("mixed-{embed}.grproj"));
        let mut console = Console::path(
            &input,
            &[
                "--listing-edits".as_ref(),
                "--output-project".as_ref(),
                output.as_os_str(),
                "--raw".as_ref(),
                "armhf".as_ref(),
                "--entry".as_ref(),
                "0x1000".as_ref(),
                "--region".as_ref(),
                "arm main 0 0x1000 12".as_ref(),
                "--region".as_ref(),
                "thumb short 12 0x2002 8".as_ref(),
            ],
        );
        console.schema = Schema::v2();
        assert_eq!(console.error(select(0x1002, 0x1006)), "invalid_request");
        console.error(select(0x2002, 0x2004)); // wide Thumb ADD
        // The raw entry already has a function. Arbitrary disassembly
        // must not replace it. Set its exact body as an explicit edit.
        let mut main = select(0x1000, 0x100c);
        assert_eq!(console.error(main.clone()), "invalid_request");
        main["edit"]["operation"] = json!("function");
        main["edit"]["entry"] = json!(0x1000);
        main["edit"]["create"] = json!(false);
        console.ok(main);
        console.ok(select(0x2002, 0x200a));
        let step = |op| json!({"kind":"edit_listing","edit":{"operation":op}});
        assert_eq!(console.ok(step("undo"))["can_redo"], true);
        console.ok(step("redo"));
        verify(&mut console);
        console.ok(json!({"kind":"save_project","embed_binary":embed}));
        console.finish();
        let mut args = vec![OsStr::new("--project"), output.as_os_str()];
        if !embed {
            args.extend([OsStr::new("--binary"), input.as_os_str()]);
        }
        let mut reopened = Console::start(&args);
        verify(&mut reopened);
        reopened.finish();
        assert_eq!(std::fs::read(&input).unwrap(), bytes);
    }
}

#[test]
fn console_listing_edits_require_explicit_permission_and_reopen_in_a_read_session() {
    let Some(f) = fixture() else { return };
    let original = std::fs::read(&f.path).unwrap();
    let output = f.folder.join("listing project.grproj");
    let message = "aGVsbG8gcmV2ZXJzZXI=";
    let end = f.message + message.len() as u64 + 1;
    let item = json!({"span":{"start":f.message,"end":end},
        "format":{"kind":"string","encoding":"ascii","terminated":true}});
    let create = json!({"kind":"edit_listing","edit":{"operation":"define","item":item}});
    let mut reader = Console::binary(&f, &[]);
    let rejected = reader.raw(
        &json!({"api_version":2,"id":1,"command":create}).to_string(),
        json!(1),
    );
    assert_eq!(rejected["error"]["code"], "unsupported_version");
    reader.finish();
    let mut console = Console::binary(
        &f,
        &[
            "--listing-edits".as_ref(),
            "--output-project".as_ref(),
            output.as_os_str(),
        ],
    );
    assert_eq!(console.error(create.clone()), "invalid_request");
    console.schema = Schema::v2();
    let hello = console.ok(json!({"kind":"hello"}));
    assert_eq!(hello["api_versions"], json!({"minimum":1,"maximum":2}));
    assert!(
        !hello["commands"]
            .as_array()
            .unwrap()
            .contains(&json!("import_debug_types"))
    );
    assert_eq!(
        console.error(json!({"kind":"import_debug_types", "token":"x"})),
        "invalid_request"
    );
    assert_eq!(
        console.ok(json!({"kind":"debug_info"}))["allow_import"],
        false
    );
    let preview = console.ok(json!({"kind":"preview_data","item":item}));
    assert_eq!(preview["value"]["text"], message);
    let read = json!({"kind":"data","address":f.message+1});
    assert!(console.ok(read.clone())["definition"].is_null());
    assert_eq!(console.ok(create)["can_undo"], true);
    assert_eq!(console.ok(read.clone())["definition"]["preview"], message);
    let history = |op| json!({"kind":"edit_listing","edit":{"operation":op}});
    assert_eq!(console.ok(history("undo"))["can_redo"], true);
    assert!(console.ok(read.clone())["definition"].is_null());
    assert_eq!(console.ok(history("redo"))["can_redo"], false);
    assert!(!output.exists());
    console.ok(json!({"kind":"save_project","embed_binary":true}));
    console.finish();
    let mut reopened = Console::start(&["--project".as_ref(), output.as_os_str()]);
    assert_eq!(reopened.ok(read)["definition"]["preview"], message);
    reopened.finish();
    assert_eq!(std::fs::read(&f.path).unwrap(), original);
}

#[cfg(windows)]
#[test]
fn debug_import_and_typed_listing_share_history_only_in_a_dually_authorized_session() {
    use std::ffi::OsStr;
    let Some(binary) = std::env::var_os("GHIDRA_RUST_TEST_RECORDS") else {
        return;
    };
    let pdb = std::env::var_os("GHIDRA_RUST_TEST_RECORDS_PDB").unwrap();
    let source = std::path::Path::new(&binary);
    let original = std::fs::read(source).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("packet-table.grproj");
    let mut api = Console::path(
        source,
        &[
            OsStr::new("--debug-info"),
            &pdb,
            OsStr::new("--listing-edits"),
            OsStr::new("--allow-debug-type-imports"),
            OsStr::new("--output-project"),
            output.as_os_str(),
        ],
    );
    api.schema = Schema::v2();
    let hello = api.ok(json!({"kind":"hello"}));
    for expected in ["preview_data", "edit_listing", "import_debug_types"] {
        assert!(
            hello["commands"]
                .as_array()
                .unwrap()
                .contains(&json!(expected))
        );
    }
    let info = api.ok(json!({"kind":"info"}));
    let base = info["info"]["sections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| {
            s["executable"] == false
                && s["file_size"].as_u64().unwrap() >= 88
                && s["size"].as_u64().unwrap() >= 88
        })
        .unwrap()["address"]
        .as_u64()
        .unwrap();
    let query = json!({"kind":"debug_types","source":"companion","limit":1024});
    let approve = |page: &Value| {
        assert!(page["token"].is_string());
        json!({"kind":"import_debug_types","token":page["token"]})
    };
    let probe = api.ok(query.clone());
    let edit = |change| json!({"kind":"edit_listing","edit":change});
    let step = |operation| edit(json!({"operation":operation}));
    let manual = json!({"start":base+80,"end":base+88});
    api.ok(edit(json!({"operation":"clear","span":manual})));
    // A completed review is bound to the exact snapshot and worker.
    assert_eq!(api.error(approve(&probe)), "invalid_request");
    let preview = api.ok(query.clone());
    let id = preview["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "Packet")
        .unwrap()["local"]
        .as_u64()
        .unwrap();
    api.ok(approve(&preview));
    let request = edit(
        json!({"operation":"array","span":{"start":base,"end":base+80},
        "dimensions":[2],"element":{"user":id}}),
    );
    let data = json!({"kind":"data","address":base+79});
    let slot = json!({"address":base+40,"size":40,"indices":[1]});
    api.ok(request.clone());
    assert_eq!(api.ok(data.clone())["definition"]["element"], slot);
    let removed = api.ok(step("undo"));
    assert_eq!(removed["address"], base);
    assert!(api.ok(data.clone())["definition"].is_null());
    let removed = api.ok(step("undo"));
    assert!(removed["address"].is_null());
    assert_eq!(removed["can_redo"], true);
    assert_eq!(api.error(request.clone()), "invalid_request");
    assert_eq!(api.ok(query.clone())["changes"], preview["changes"]);
    assert!(api.ok(step("redo"))["address"].is_null());
    assert_eq!(api.ok(query.clone())["changes"], 0);
    assert_eq!(api.ok(step("redo"))["address"], base);
    assert_eq!(api.ok(data.clone())["definition"]["element"], slot);
    api.ok(json!({"kind":"save_project","embed_binary":false}));
    api.ok(step("undo"));
    api.ok(step("undo"));
    api.ok(edit(json!({"operation":"allow_analysis","span":manual})));
    assert_eq!(api.error(step("redo")), "invalid_request");
    assert_eq!(api.error(request), "invalid_request");
    api.finish();

    let mut reader = Console::start(&[
        OsStr::new("--project"),
        output.as_os_str(),
        OsStr::new("--binary"),
        binary.as_os_str(),
    ]);
    assert_eq!(reader.ok(data)["definition"]["element"], slot);
    reader.finish();
    assert_eq!(std::fs::read(source).unwrap(), original);
}

#[cfg(windows)]
#[test]
fn local_debug_review_is_paged_bound_and_requires_host_authorization() {
    use std::ffi::OsStr;
    let Some(binary) = std::env::var_os("GHIDRA_RUST_TEST_RECORDS") else {
        return;
    };
    let pdb = std::env::var_os("GHIDRA_RUST_TEST_RECORDS_PDB").unwrap();
    let binary = std::path::Path::new(&binary);
    let query = json!({"kind":"debug_types", "source":"companion"});
    let mut read = Console::path(binary, &[OsStr::new("--debug-info"), &pdb]);
    let page = read.ok(json!({"kind":"debug_info","limit":1}));
    assert_eq!(page["format"], "pdb");
    assert_eq!(page["allow_import"], false);
    assert!(page["next"].is_u64());
    assert!(page["companion"]["pdb_age"].is_u64());
    assert!(page["companion"].get("path").is_none());
    assert!(read.ok(query.clone())["token"].is_null());
    assert_eq!(
        read.error(json!({"kind":"import_debug_types","token":"x"})),
        "invalid_request"
    );
    assert_eq!(
        read.error(json!({"kind":"debug_types","source":"embedded"})),
        "command_failed"
    );
    read.ok(json!({"kind":"debug_info"}));
    read.finish();

    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("records.grproj");
    let args: &[&OsStr] = &[
        OsStr::new("--debug-info"),
        &pdb,
        OsStr::new("--allow-debug-type-imports"),
        OsStr::new("--output-project"),
        output.as_os_str(),
    ];
    let mut write = Console::path(binary, args);
    let hello = write.ok(json!({"kind":"hello"}));
    assert_eq!(hello["api_versions"], json!({"minimum":1,"maximum":2}));
    assert_eq!(
        hello["commands"],
        json!(ghidra_rust::headless::queries::COMMANDS)
    );
    assert_eq!(
        write.ok(json!({"kind":"debug_info"}))["allow_import"],
        false
    );
    assert!(write.ok(query.clone())["token"].is_null());
    let first = write.ok(json!({"kind":"debug_types","source":"companion","limit":1}));
    write.schema = Schema::v2();
    let hello = write.ok(json!({"kind":"hello"}));
    assert_eq!(
        hello["commands"].as_array().unwrap().last().unwrap(),
        "import_debug_types"
    );
    assert_eq!(
        write.error(json!({"kind":"debug_types","source":"companion","cursor":first["next"]})),
        "invalid_request"
    );
    assert!(
        !hello["commands"]
            .as_array()
            .unwrap()
            .contains(&json!("edit_listing"))
    );
    assert_eq!(
        write.error(json!({"kind":"edit_listing", "edit":{"operation":"undo"}})),
        "invalid_request"
    );
    let info = write.ok(json!({"kind":"debug_info"}));
    assert_eq!(info["allow_import"], true);
    let entry = info["names"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "plus_weight")
        .unwrap()["entry"]
        .clone();
    let function = json!({"kind":"function", "address":entry});
    let before = write.ok(function.clone());
    let text = before["analysis"]["text"].as_str().unwrap();
    assert_eq!(
        before["analysis"]["semantics"]["prototype_source"], "debug_info",
        "{text}"
    );
    assert!(
        text.contains("quantity") && text.contains("weight"),
        "{text}"
    );
    assert_eq!(write.ok(function.clone())["analysis"]["cache_hit"], true);
    let full = write.ok(query.clone());
    let packet = full["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "Packet")
        .unwrap();
    assert_eq!(packet["definition"]["struct"]["size"], 40);
    let selected = json!([packet["incoming"]]);
    let mut subset =
        json!({"kind":"debug_types", "source":"companion","selected": selected, "limit":1});
    let start = write.ok(subset.clone());
    assert!(start["token"].is_null() && start["next"].is_string());
    let apply = |token: &Value| json!({"kind":"import_debug_types","token":token});
    assert_eq!(write.error(apply(&full["token"])), "invalid_request");
    assert_eq!(write.error(apply(&start["next"])), "invalid_request");
    assert_eq!(
        write.error(json!({"kind":"debug_types","source":"companion","cursor":start["next"]})),
        "invalid_request"
    );
    subset["cursor"] = start["next"].clone();
    subset["limit"] = json!(1024);
    let last = write.ok(subset.clone());
    assert!(last["next"].is_null() && last["token"].is_string());
    assert_eq!(write.error(subset), "invalid_request");
    let token = &last["token"];
    write.schema = Schema::load();
    assert_eq!(write.error(apply(token)), "invalid_request");
    write.schema = Schema::v2();
    let changes = write.ok(apply(token));
    assert_eq!(changes["changes"], last["changes"]);
    assert_eq!(write.error(apply(token)), "invalid_request");
    let refreshed = write.ok(function.clone());
    assert_eq!(refreshed["analysis"]["cache_hit"], false);
    assert_eq!(
        write.ok(json!({"kind":"debug_types","source":"companion","selected":selected}))["changes"],
        0
    );
    write.ok(json!({"kind":"save_project"}));
    write.finish();

    // A path is not an identity. An identical local copy may reuse the
    // saved render. A different file with the same GUID and age may not.
    let copy = dir.path().join("copy.pdb");
    std::fs::copy(&pdb, &copy).unwrap();
    let with_pdb = |path: &std::path::Path| {
        Console::start(&[
            OsStr::new("--project"),
            output.as_os_str(),
            OsStr::new("--debug-info"),
            path.as_os_str(),
        ])
    };
    let mut same = with_pdb(&copy);
    assert_eq!(
        same.ok(json!({"kind":"debug_info"}))["companion"],
        info["companion"]
    );
    let saved = same.ok(function.clone());
    assert_eq!(saved["analysis"]["cache_hit"], true);
    assert!(
        saved["analysis"]["text"]
            .as_str()
            .unwrap()
            .contains("quantity"),
        "After type import: {}. Reopened: {}",
        refreshed["analysis"],
        saved["analysis"]
    );
    same.finish();

    // Change only a local symbol in an independent copy of the original
    // tiny MSVC fixture. No change to the PE or the PDB identity stream.
    let mut bytes = std::fs::read(&pdb).unwrap();
    let names: Vec<_> = bytes
        .windows(9)
        .enumerate()
        .filter_map(|(i, word)| (word == b"quantity\0").then_some(i))
        .collect();
    assert!(!names.is_empty());
    for offset in names {
        bytes[offset..offset + 8].copy_from_slice(b"duration");
    }
    let changed = dir.path().join("changed.pdb");
    std::fs::write(&changed, bytes).unwrap();
    let mut replaced = with_pdb(&changed);
    let fresh = replaced.ok(json!({"kind":"debug_info"}));
    for key in ["uuid", "pdb_age"] {
        assert_eq!(fresh["companion"][key], info["companion"][key]);
    }
    assert_ne!(fresh["companion"]["sha256"], info["companion"]["sha256"]);
    let replacement = replaced.ok(function.clone());
    let text = replacement["analysis"]["text"].as_str().unwrap();
    assert_eq!(replacement["analysis"]["cache_hit"], false);
    assert!(
        text.contains("duration") && !text.contains("quantity"),
        "{text}"
    );
    replaced.finish();

    // Reopening an embedded project never authorizes its saved PDB path.
    let mut reopened = Console::start(&[OsStr::new("--project"), output.as_os_str()]);
    let info = reopened.ok(json!({"kind":"debug_info"}));
    assert!(info["companion"].is_null() && info["format"].is_null());
    let fallback = reopened.ok(function);
    assert_eq!(fallback["analysis"]["cache_hit"], false);
    assert_ne!(
        fallback["analysis"]["semantics"]["prototype_source"],
        "debug_info"
    );
    reopened.finish();
    let loaded = ghidra_rust::project::ProjectData::load(&output).unwrap();
    assert!(
        loaded
            .data
            .types
            .store()
            .find(ghidra_rust::type_store::CategoryId::ROOT, "Packet")
            .is_some()
    );
    assert!(loaded.data.session.signatures.is_empty());
}

#[test]
fn local_debug_review_of_partial_embedded_types_is_session_bound_and_reopens_externally() {
    use ghidra_rust::{
        project::ProjectData,
        type_store::{CategoryId, sources::SourceKind},
    };
    use std::ffi::OsStr;
    let folder = tempfile::tempdir().unwrap();
    let binary = folder.path().join("embedded.elf");
    let project = folder.path().join("external.grproj");
    std::fs::write(&binary, debug_image::elf()).unwrap();
    let args = [
        OsStr::new("--allow-debug-type-imports"),
        OsStr::new("--output-project"),
        project.as_os_str(),
    ];
    let mut review = Console::path(&binary, &args);
    let source = review.ok(json!({"kind":"debug_info"}));
    assert_eq!(source["status"], "partial");
    assert!(source["companion"].is_null());
    let query = json!({"kind":"debug_types","source":"embedded"});
    let preview = review.ok(query.clone());
    assert!(preview["token"].is_null());
    let row = |name: &str| {
        preview["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap()
    };
    let unsigned = &row("UnsignedMax")["definition"]["enum"];
    assert_eq!(unsigned["size"], 8);
    assert_eq!(unsigned["signed"], false);
    assert_eq!(unsigned["values"][0]["value"], -1);
    let id = &row("Shelf")["incoming"];
    let selection = json!({"kind":"debug_types","source":"embedded","selected":[id]});
    review.schema = Schema::v2();
    let token = review.ok(selection.clone())["token"].clone();
    assert!(token.is_string());
    review.finish();

    let mut writer = Console::path(&binary, &args);
    writer.schema = Schema::v2();
    let second = writer.ok(selection.clone());
    assert_eq!(second["total"], 1);
    assert_eq!(
        second["rows"][0]["definition"]["struct"]["fields"][0]["offset"],
        16
    );
    assert_eq!(
        writer.error(json!({"kind":"import_debug_types","token":token})),
        "invalid_request"
    );
    let result = writer.ok(json!({"kind":"import_debug_types","token":second["token"]}));
    assert_eq!(result["changes"], 1);
    writer.ok(json!({"kind":"save_project","embed_binary":false}));
    writer.finish();
    let loaded = ProjectData::load(&project).unwrap();
    assert!(loaded.binary.is_none());
    let types = &loaded.data.types;
    let copied = types.store().find(CategoryId::ROOT, "Shelf").unwrap();
    let provenance = &types.provenance(copied.id).unwrap().sources[0];
    assert_eq!(provenance.kind, SourceKind::Dwarf);
    assert_eq!(provenance.sha256, loaded.data.info.sha256);
    let mut reopened = Console::path(&binary, &[OsStr::new("--project"), project.as_os_str()]);
    assert_eq!(reopened.ok(selection)["changes"], 0);
    reopened.finish();
}

#[test]
fn console_queries_page_bounded_results_and_match_the_schema() {
    let Some(f) = fixture() else {
        return;
    };
    let mut console = Console::binary(&f, &[]);

    let hello = console.ok(json!({"kind":"hello"}));
    assert_eq!(hello["api_versions"], json!({"minimum":1,"maximum":1}));
    assert_eq!(
        hello["commands"],
        json!(ghidra_rust::headless::queries::COMMANDS)
    );
    assert_eq!(hello["limits"]["page_records"], 1024);
    assert_eq!(hello["checkpoints"], false);
    // Windows clients may end frames with CRLF; replies always end in LF.
    let crlf = console.frame(json!({"kind":"hello"}), "\r\n", true);
    assert_eq!(crlf["result"]["kind"], "hello");
    console.ok(json!({"kind":"info"}));

    // Functions page by address; every page continues at its `next`.
    let mut functions = Vec::new();
    let mut start = 0;
    loop {
        let page = console.ok(json!({"kind":"functions","start":start,"limit":2}));
        functions.extend(page["functions"].as_array().unwrap().iter().cloned());
        match page["next"].as_u64() {
            Some(next) => start = next,
            None => {
                assert_eq!(page["total"].as_u64().unwrap() as usize, functions.len());
                break;
            }
        }
    }
    assert!(functions.iter().all(|row| row["origin"] == "computed"));
    let entries = addresses(&functions, "address");
    assert!(entries.is_sorted_by(|a, b| a < b));
    assert!(entries.contains(&f.function));

    let symbols = console.indexed(json!({"kind":"symbols","limit":3}), "symbols");
    assert!(addresses(&symbols, "address").is_sorted());
    assert!(symbols.iter().any(|symbol| {
        symbol["kind"] == "function"
            && symbol["address"] == f.function
            && symbol["name"] == "branch_loop"
            && symbol["origin"] == "computed"
    }));
    assert!(
        symbols
            .iter()
            .all(|symbol| (symbol["kind"] == "function") == symbol.get("origin").is_some())
    );
    // Imports resolve through their verified locations (puts on Linux,
    // the CRT's imports on Windows).
    assert!(symbols.iter().any(|symbol| symbol["kind"] == "import"));
    // The page size may change between pages.
    let next = console.next(json!({"kind":"symbols","limit":1}));
    let wider = console.ok(json!({"kind":"symbols","cursor":next,"limit":2}));
    assert_eq!(wider["offset"], 1);
    assert_eq!(wider["symbols"].as_array().unwrap(), &symbols[1..3]);
    // A hand-built continuation is not one this session issued.
    assert_eq!(
        console.error(json!({"kind":"symbols","cursor":"1-0000000000000000"})),
        "invalid_request"
    );

    // Memory search: an exact ASCII literal, then paging over a run of
    // overlapping matches.
    let text = json!({"kind":"ascii","text":"aGVsbG8gcmV2ZXJzZXI="});
    let found = console.ok(json!({"kind":"search_memory","pattern":text,"match_case":true}));
    assert_eq!(found["state"], "complete");
    assert!(addresses(found["hits"].as_array().unwrap(), "address").contains(&f.message));
    let run = json!({"kind":"hex","bytes":[166,166,166,166],"mask":[255,255,255,255]});
    let first = json!({"kind":"search_memory","pattern":run.clone(),"limit":100});
    let hits = console.indexed(first.clone(), "hits");
    assert!(hits.len() > 100, "{}", hits.len());
    assert!(addresses(&hits, "address").is_sorted_by(|a, b| a < b));
    let old = console.next(first.clone());
    let other = json!({"kind":"hex","bytes":[166,166],"mask":[255,255]});
    assert_eq!(
        console.error(json!({"kind":"search_memory","pattern":other,"cursor":old})),
        "invalid_request"
    );
    // A new first page starts a new run; the older run's continuation fails.
    let new = console.next(first.clone());
    let mut stale = first.clone();
    stale["cursor"] = json!(old);
    assert_eq!(console.error(stale), "invalid_request");
    let mut fresh = first;
    fresh["cursor"] = json!(new);
    let page = console.ok(fresh);
    assert_eq!(page["offset"], 100);
    assert_eq!(page["hits"][0], hits[100]);

    // Program text: names are loaded; strings are not until scanned.
    let names = console.ok(json!({"kind":"search_text","query":"BRANCH_LOOP","sources":["names"]}));
    assert!(names["hits"].as_array().unwrap().iter().any(|hit| {
        hit["source"] == "names"
            && hit["address"] == f.function
            && hit["origin"] == "computed"
            && hit["variants"].as_array().unwrap().contains(&hit["field"])
    }));
    let before = console.ok(json!({"kind":"search_text","query":"aGVsbG8","match_case":true}));
    assert_eq!(before["sources"]["strings"], "unavailable");
    // A scan replaces the sources, so an earlier run's continuation fails
    // even for an identical query.
    let broad = json!({"kind":"search_text","query":"a","limit":1});
    let old_page = console.ok(broad.clone());
    let old = old_page["next"].as_str().unwrap().to_owned();
    console.ok(json!({"kind":"strings","minimum_length":4}));
    let new_page = console.ok(broad.clone());
    assert!(new_page["total"].as_u64() > old_page["total"].as_u64());
    let mut stale = broad.clone();
    stale["cursor"] = json!(old);
    assert_eq!(console.error(stale), "invalid_request");
    let mut fresh = broad;
    fresh["cursor"] = new_page["next"].clone();
    assert_eq!(console.ok(fresh)["offset"], 1);
    let query =
        json!({"kind":"search_text","query":"aGVsbG8","match_case":true,"sources":["strings"]});
    let after = console.ok(query);
    assert_eq!(after["sources"]["strings"], "available");
    assert!(after["hits"].as_array().unwrap().iter().any(|hit| {
        hit["address"] == f.message && hit["source"] == "strings" && hit["origin"] == "computed"
    }));
    let strings = json!({"kind":"search_text","query":"a","sources":["strings"],"limit":1});
    let old = console.next(strings.clone());
    console.ok(json!({"kind":"strings","minimum_length":5}));
    let mut stale = strings;
    stale["cursor"] = json!(old);
    assert_eq!(console.error(stale), "invalid_request");

    // Listing rows come only from the loaded view of the function.
    let end = f.function + 64;
    let listing = console.ok(json!({"kind":"listing","address":f.function,"length":64}));
    assert!(listing["next"].is_null());
    assert_eq!(listing["evidence"], "none");
    let rows = listing["rows"].as_array().unwrap();
    assert_eq!(rows[0]["kind"], "function");
    assert_eq!(rows[0]["address"], f.function);
    assert_eq!(rows[0]["origin"], "computed");
    let first = &rows[1];
    assert_eq!(first["kind"], "instruction");
    assert_eq!(first["address"], f.function);
    assert_eq!(first["function"], f.function);
    let length = first["bytes"].as_array().unwrap().len();
    let bytes = console.ok(json!({"kind":"bytes","address":f.function,"length":length}));
    assert_eq!(bytes["bytes"], first["bytes"]);
    assert!(
        addresses(rows, "address")
            .iter()
            .all(|&a| (f.function..end).contains(&a))
    );
    // On this fixture no function views overlap, so following `next`
    // verbatim, one row at a time, returns exactly the unpaged rows. That
    // equality is fixture-specific; the contract is in `walk_listing`.
    let (walked, kept, advanced) = walk_listing(&mut console, f.function, 64, 1);
    assert_eq!(&walked, rows);
    assert!(kept && advanced);
    // A walk starting inside the function never passes its own range.
    let second = rows
        .iter()
        .filter(|row| row["kind"] == "instruction")
        .nth(1)
        .unwrap()["address"]
        .as_u64()
        .unwrap();
    let (walked, ..) = walk_listing(&mut console, second, 4, 2);
    assert!(!walked.is_empty());
    assert!(
        addresses(&walked, "address")
            .iter()
            .all(|&a| (second..second + 4).contains(&a))
    );
    assert_eq!(
        console.error(json!({"kind":"listing","address":f.function,"length":0})),
        "invalid_request"
    );

    // The string the scan found is candidate data at its address.
    let data = console.ok(json!({"kind":"data","address":f.message + 1}));
    assert_eq!(data["section"]["executable"], false);
    assert_eq!(data["item"]["start"], f.message);
    assert_eq!(data["item"]["evidence"]["kind"], "string");
    assert_eq!(data["item"]["evidence"]["origin"], "computed");
    assert!(
        data["item"]["evidence"]["text"]
            .as_str()
            .unwrap()
            .starts_with("aGVsbG8")
    );
    assert_eq!(data["item"]["bytes"][0], u64::from(b'a'));
    assert_eq!(data["evidence"], "none");
    let entered = console.ok(json!({"kind":"data","address":f.function}));
    assert_eq!(entered["function"]["origin"], "computed");
    // `data` answers one address: no continuation in or out, and the
    // discarded `revision` request member is not accepted anywhere.
    for result in [&data, &entered] {
        let result = result.as_object().unwrap();
        assert!(!result.contains_key("cursor") && !result.contains_key("next"));
    }
    for command in [
        json!({"kind":"data","address":f.message,"cursor":"1-0000000000000000"}),
        json!({"kind":"symbols","revision":1}),
        json!({"kind":"xrefs","address":f.function,"direction":"to","revision":1}),
    ] {
        assert!(
            console.schema.check("command", &command).is_err(),
            "{command}"
        );
        assert_eq!(console.error(command), "invalid_request");
    }
    assert_eq!(
        console.error(json!({"kind":"data","address":u64::MAX})),
        "invalid_address"
    );

    // References need committed discovery.
    let none = console.ok(json!({"kind":"xrefs","address":f.function,"direction":"to"}));
    assert_eq!(none["evidence"], "none");
    assert_eq!(none["total"], 0);
    console.discover_all();
    let to = console.indexed(
        json!({"kind":"xrefs","address":f.function,"direction":"to","limit":1}),
        "references",
    );
    let call = to
        .iter()
        .find(|row| row["kind"] == "call" && row["target"] == f.function)
        .expect("a call to branch_loop");
    let caller = call["function"].as_u64().unwrap();
    let from_caller = json!({"kind":"xrefs","address":caller,"direction":"from","limit":3});
    let from = console.indexed(from_caller, "references");
    assert!(from.contains(call));
    assert!(from.len() >= 2);
    let page = console.ok(json!({"kind":"xrefs","address":caller,"direction":"from","limit":1}));
    assert_eq!(page["evidence"], "computed");
    let token = page["next"].as_str().unwrap().to_owned();
    // A continuation is bound to its address (direction: see
    // `xref_continuations_bind_their_direction`).
    let mut other = None;
    for function in addresses(&console.functions(), "address") {
        let query = json!({"kind":"xrefs","address":function,"direction":"from","limit":1});
        if function != caller && console.ok(query)["total"].as_u64().unwrap() >= 2 {
            other = Some(function);
            break;
        }
    }
    let other = other.expect("another function with two outgoing references");
    assert_eq!(
        console.error(json!({"kind":"xrefs","address":other,"direction":"from","cursor":token})),
        "invalid_request"
    );
    let page = console.ok(json!({"kind":"xrefs","address":caller,"direction":"from",
        "cursor":token,"limit":1}));
    assert_eq!(page["offset"], 1);
    assert_eq!(page["references"][0], from[1]);
    // Continuations belong to the session that issued them: a peer at the
    // same evidence revision rejects this one, and its own resumes.
    let mut peer = Console::binary(&f, &[]);
    peer.discover_all();
    assert_eq!(
        peer.error(json!({"kind":"xrefs","address":caller,"direction":"from",
            "cursor":token,"limit":1})),
        "invalid_request"
    );
    let own = peer.next(json!({"kind":"xrefs","address":caller,"direction":"from","limit":1}));
    let resumed = peer.ok(json!({"kind":"xrefs","address":caller,"direction":"from",
        "cursor":own,"limit":1}));
    assert_eq!(resumed["offset"], 1);
    assert_eq!(resumed["references"][0], from[1]);
    peer.finish();
    // It is also bound to the committed evidence: another discover, even
    // after completion, republishes the snapshot, so the same query issues
    // a new continuation and the older one fails.
    assert_eq!(console.ok(json!({"kind":"discover"}))["complete"], true);
    let renewed = console.ok(json!({"kind":"xrefs","address":caller,"direction":"from",
        "limit":1}));
    assert!(renewed["total"].as_u64().unwrap() >= 2);
    let stale = token;
    let token = renewed["next"].as_str().unwrap().to_owned();
    let page = console.ok(json!({"kind":"xrefs","address":caller,"direction":"from",
        "cursor":token,"limit":1}));
    assert_eq!(page["offset"], 1);
    assert_eq!(page["references"][0], from[1]);
    assert_eq!(
        console.error(json!({"kind":"xrefs","address":caller,"direction":"from",
            "cursor":stale,"limit":1})),
        "invalid_request"
    );
    let data = console.ok(json!({"kind":"data","address":f.message}));
    let references = &data["references"];
    assert!(
        references["accesses"].as_u64().unwrap() + references["addresses"].as_u64().unwrap() > 0
    );

    // Symbol continuations are session-bound too.
    let symbols_token = console.next(json!({"kind":"symbols","limit":1}));
    let mut peer = Console::binary(&f, &[]);
    assert_eq!(
        peer.error(json!({"kind":"symbols","cursor":symbols_token,"limit":1})),
        "invalid_request"
    );
    peer.finish();

    agreement(&mut console, &f);
    console.finish();
}

/// The schema and the server agree on each case, except for the documented
/// runtime-only rules, which the schema accepts and the server rejects.
fn agreement(console: &mut Console, f: &Fixture) {
    let schema = Schema::load();
    let memory = |pattern: Value| json!({"kind":"search_memory","pattern":pattern});
    let ascii = |text: &str| memory(json!({"kind":"ascii","text":text}));
    let hex = |bytes: &[u8], mask: &[u8]| memory(json!({"kind":"hex","bytes":bytes,"mask":mask}));
    let utf16 = |text: String| memory(json!({"kind":"utf16_le","text":text}));
    let text = |query: String| json!({"kind":"search_text","query":query});
    let both_accept = [
        json!({"kind":"functions","limit":null}),
        json!({"kind":"symbols","limit":null}),
        json!({"kind":"xrefs","address":f.function,"direction":"to","limit":null}),
        json!({"kind":"search_memory","pattern":{"kind":"ascii","text":"abc"},"limit":null}),
        json!({"kind":"search_text","query":"a","limit":null}),
        json!({"kind":"listing","address":f.function,"length":16,"limit":null}),
        json!({"kind":"symbols","cursor":null}),
        ascii("abc"),
        hex(&[85, 0], &[255, 0]),
        utf16("a".repeat(128)),
        memory(json!({"kind":"utf16_be","text":"字".repeat(64)})),
        text("é".into()),
    ];
    for command in both_accept {
        schema.assert("command", &command);
        console.ok(command);
    }
    let both_reject = [
        ascii("é"),
        hex(&[1], &[0]),
        hex(&[1, 2], &[0, 0]),
        utf16("a".repeat(129)),
        json!({"kind":"functions","limit":0}),
        json!({"kind":"functions","limit":1025}),
        json!({"kind":"symbols","cursor":""}),
        json!({"kind":"symbols","cursor":"a".repeat(65)}),
    ];
    for command in both_reject {
        assert!(schema.check("command", &command).is_err(), "{command}");
        assert_eq!(console.error(command), "invalid_request");
    }
    // Pinned gaps: docs/headless.md and the schema descriptions name them.
    let runtime_only = [
        hex(&[1, 2], &[255]),
        utf16("😀".repeat(65)),
        text("é".repeat(129)),
        json!({"kind":"symbols","cursor":"1-0000000000000000"}),
    ];
    for command in runtime_only {
        schema.assert("command", &command);
        assert_eq!(console.error(command), "invalid_request");
    }
}

/// A reopened project and the fixture it was saved for, editable in place.
fn editable_project(
    binary: &std::path::Path,
    path: &std::path::Path,
) -> ghidra_rust::project::ProjectData {
    use ghidra_rust::model::FileIdentity;
    let mut data = ghidra_rust::project::ProjectData::load(path).unwrap().data;
    data.info.source_identity = FileIdentity::from_file(&std::fs::File::open(binary).unwrap());
    data.decompiled = None;
    data.mappings.clear();
    data.semantics = Default::default();
    data.function_results.clear();
    data
}

fn write_project(
    binary: &std::path::Path,
    path: &std::path::Path,
    data: &ghidra_rust::project::ProjectData,
) {
    let guard = ghidra_rust::session::BinaryProtection::open(binary)
        .unwrap()
        .bind_snapshot(&data.info)
        .unwrap();
    data.save(path, &guard, true).unwrap();
}

#[test]
fn typed_listing_and_interior_data_keep_the_saved_definition_and_scanned_evidence() {
    use ghidra_rust::type_store::{BuiltinId, CategoryId, Kind, Ty, TypeRecord};
    let Some(f) = fixture() else { return };
    let project = f.folder.join("typed queries.grproj");
    let mut console = Console::binary(
        &f,
        &[
            std::ffi::OsStr::new("--output-project"),
            project.as_os_str(),
        ],
    );
    console.ok(json!({"kind":"save_project"}));
    console.finish();

    // Define only the first eight bytes of a longer string candidate.
    let mut data = editable_project(&f.path, &project);
    data.edit_types(|edit| {
        let mut sample = TypeRecord::new("Sample", Kind::typedef(Ty::builtin(BuiltinId::UInt16)));
        sample.category = edit.add_category(CategoryId::ROOT, "demo")?;
        let id = edit.insert(sample)?;
        edit.set_memory_type(f.message, Some(Ty::array(Ty::user(id), 4)))
    })
    .unwrap();
    write_project(&f.path, &project, &data);
    let mut console = Console::start(&[std::ffi::OsStr::new("--project"), project.as_os_str()]);
    console.ok(json!({"kind":"strings","minimum_length":4}));
    let expected = |slot: u64| {
        json!({
            "base":f.message,"size":8,"name":"/demo/Sample[4]",
            "element":{"address":f.message + 2 * slot, "size":2, "indices":[slot]}
        })
    };
    // Listing ranges constrain starts. A row can extend past the page,
    // and a page beginning inside it does not repeat it.
    let page = console.ok(json!({"kind":"listing","address":f.message,"rank":"body","length":1}));
    assert_eq!(
        page["rows"],
        json!([{
            "kind":"typed","address":f.message,"end":f.message + 8,"definition":expected(0),
        }])
    );
    assert!(page["next"].is_null());
    let interior = console.ok(json!({"kind":"listing","address":f.message + 1,"length":1}));
    assert_eq!(interior["rows"], json!([]));
    let mut inside = console.ok(json!({"kind":"data","address":f.message + 7}));
    assert_eq!(inside["definition"], expected(3));
    assert_eq!(inside["item"]["evidence"]["kind"], "string");
    assert_eq!(inside["item"]["start"], f.message);
    let outside = console.ok(json!({"kind":"data","address":f.message + 8}));
    assert!(outside.get("definition").is_none());
    assert_eq!(outside["item"], inside["item"]);
    inside["definition"]["size"] = json!(0);
    assert!(console.schema.check("result_data", &inside).is_err());
    console.finish();
}

#[test]
fn reopened_projects_report_saved_queries_until_recomputed() {
    let Some(f) = fixture() else {
        return;
    };
    let project = f.folder.join("queries.grproj");
    let mut console = Console::binary(
        &f,
        &[
            std::ffi::OsStr::new("--output-project"),
            project.as_os_str(),
        ],
    );
    console.discover_all();
    console.ok(json!({"kind":"strings","minimum_length":4}));
    let query = json!({"kind":"xrefs","address":f.function,"direction":"to"});
    let computed = console.ok(query.clone());
    assert_eq!(computed["evidence"], "computed");
    assert_eq!(console.ok(json!({"kind":"hello"}))["checkpoints"], true);
    console.ok(json!({"kind":"save_project"}));
    console.finish();

    let mut console = Console::start(&[std::ffi::OsStr::new("--project"), project.as_os_str()]);
    let functions = console.functions();
    assert!(!functions.is_empty());
    assert!(functions.iter().all(|row| row["origin"] == "saved"));
    let string = json!({"kind":"data","address":f.message});
    assert_eq!(
        console.ok(string.clone())["item"]["evidence"]["origin"],
        "saved"
    );
    let saved = console.ok(query.clone());
    assert_eq!(saved["evidence"], "saved");
    assert_eq!(saved["references"], computed["references"]);
    console.ok(json!({"kind":"discover"}));
    assert_eq!(console.ok(query)["evidence"], "computed");
    console.ok(json!({"kind":"strings","minimum_length":4}));
    assert_eq!(console.ok(string)["item"]["evidence"]["origin"], "computed");
    console.finish();
}

#[test]
fn replayed_names_stay_saved_through_discovery() {
    let Some(f) = fixture() else {
        return;
    };
    let project = f.folder.join("replayed names.grproj");
    let mut console = Console::binary(
        &f,
        &[
            std::ffi::OsStr::new("--output-project"),
            project.as_os_str(),
        ],
    );
    console.discover_all();
    console.ok(json!({"kind":"save_project"}));
    console.finish();

    // The project spells branch_loop differently from the image and keeps
    // no discovery, so discovery runs again over the replayed rows.
    let mut data = editable_project(&f.path, &project);
    data.info
        .functions
        .iter_mut()
        .find(|row| row.address == f.function)
        .unwrap()
        .name = "saved_branch_loop".into();
    data.discovery = None;
    write_project(&f.path, &project, &data);

    let mut console = Console::start(&[std::ffi::OsStr::new("--project"), project.as_os_str()]);
    let row = |functions: &[Value], address: u64| {
        functions
            .iter()
            .find(|row| row["address"] == address)
            .cloned()
    };
    let functions = console.functions();
    assert!(functions.iter().all(|row| row["origin"] == "saved"));
    assert_eq!(
        row(&functions, f.function),
        Some(json!({"address":f.function,"name":"saved_branch_loop","origin":"saved"}))
    );

    // Discovery is seeded from the replayed rows and the worker keeps their
    // names, so they stay saved after one step and after completion.
    console.ok(json!({"kind":"discover"}));
    assert_eq!(console.functions(), functions);
    console.discover_all();
    assert_eq!(console.functions(), functions);

    let symbols = console.indexed(json!({"kind":"symbols"}), "symbols");
    assert!(symbols.iter().any(|symbol| {
        symbol["kind"] == "function"
            && symbol["address"] == f.function
            && symbol["name"] == "saved_branch_loop"
            && symbol["origin"] == "saved"
    }));
    let listing = console.ok(json!({"kind":"listing","address":f.function,"length":16}));
    assert_eq!(
        listing["rows"][0],
        json!({"kind":"function","address":f.function,"name":"saved_branch_loop",
            "origin":"saved"})
    );
    let data = console.ok(json!({"kind":"data","address":f.function}));
    assert_eq!(data["function"]["origin"], "saved");

    let hit = |console: &mut Console, query: &str, address: u64| {
        let page = console.ok(json!({"kind":"search_text","query":query,"sources":["names"]}));
        page["hits"]
            .as_array()
            .unwrap()
            .iter()
            .find(|hit| hit["address"] == address)
            .cloned()
            .unwrap_or_else(|| panic!("no {query} hit at {address:#x}: {page}"))
    };
    let saved = hit(&mut console, "saved_branch", f.function);
    assert_eq!(
        (&saved["field"], &saved["origin"]),
        (&json!("inventory"), &json!("saved"))
    );
    // The range, snippet and origin describe the one field `field` names.
    let both = hit(&mut console, "branch_loop", f.function);
    assert!(
        both["variants"]
            .as_array()
            .unwrap()
            .contains(&both["field"])
    );
    if both["field"] == "inventory" {
        assert_eq!(both["range"], json!({"start":6,"end":17}));
        assert_eq!(both["origin"], "saved");
    } else {
        assert_eq!(both["field"], "raw");
        assert_eq!(both["range"], json!({"start":0,"end":11}));
        assert_eq!(both["origin"], "computed");
    }
    console.finish();
}

#[test]
fn integer_spellings_follow_the_v1_wire_rule() {
    let Some(f) = fixture() else {
        return;
    };
    let schema = Schema::load();
    // The checked subset compares numbers by value, exactly through u64::MAX.
    let max = json!(u64::MAX);
    let below = json!(u64::MAX - 1);
    assert!(schema.validate(&json!({"const": max}), &max, "$").is_ok());
    assert!(
        schema
            .validate(&json!({"const": max}), &below, "$")
            .is_err()
    );
    assert!(
        schema
            .validate(&json!({"maximum": below}), &max, "$")
            .is_err()
    );
    assert!(
        schema
            .validate(&json!({"enum": [1]}), &json!(1.0), "$")
            .is_ok()
    );
    schema.assert("command", &json!({"kind":"data","address":u64::MAX}));
    let exact: Value =
        serde_json::from_str(r#"{"kind":"data","address":18446744073709551615}"#).unwrap();
    schema.assert("command", &exact);

    let mut console = Console::binary(&f, &[]);
    // Each line is written verbatim; the schema sees a separately parsed copy.
    let send = |console: &mut Console, line: &str, schema_valid: bool, wire: Option<&str>| {
        let parsed: Value = serde_json::from_str(line).unwrap();
        assert_eq!(
            console.schema.check("request", &parsed).is_ok(),
            schema_valid,
            "{line}"
        );
        let expected = parsed["id"].as_u64().map_or(Value::Null, |id| json!(id));
        let reply = console.raw(line, expected);
        match wire {
            None => assert!(reply["error"].is_null(), "{line}: {reply}"),
            Some(code) => assert_eq!(reply["error"]["code"], code, "{line}: {reply}"),
        }
    };
    let request = |version: &str, id: &str, command: &str| {
        format!(r#"{{"api_version":{version},"id":{id},"command":{command}}}"#)
    };
    let mut id = 0u64;
    let mut next = || {
        id += 1;
        id.to_string()
    };
    for (token, schema_valid, wire) in [
        ("1", true, None),
        ("1.0", true, Some("invalid_request")),
        ("1e0", true, Some("invalid_request")),
        ("10e-1", true, Some("invalid_request")),
        ("1.5", false, Some("invalid_request")),
        ("0", false, Some("invalid_request")),
        ("1025", false, Some("invalid_request")),
    ] {
        let command = format!(r#"{{"kind":"functions","limit":{token}}}"#);
        send(
            &mut console,
            &request("1", &next(), &command),
            schema_valid,
            wire,
        );
    }
    let hex = |mask: &str| {
        format!(
            r#"{{"kind":"search_memory","pattern":{{"kind":"hex","bytes":[85],"mask":[{mask}]}}}}"#
        )
    };
    send(
        &mut console,
        &request("1", &next(), &hex("255")),
        true,
        None,
    );
    let line = request("1", &next(), &hex("255.0"));
    send(&mut console, &line, true, Some("invalid_request"));
    let hello = r#"{"kind":"hello"}"#;
    send(&mut console, &request("1", &next(), hello), true, None);
    let line = request("1.0", &next(), hello);
    send(&mut console, &line, true, Some("invalid_request"));
    // A fractional spelling of an ID is not an ID: the reply names none,
    // and the literal ID still works afterwards.
    assert!(next().parse::<u64>().unwrap() < 90);
    send(
        &mut console,
        &request("1", "90.0", hello),
        true,
        Some("invalid_request"),
    );
    send(&mut console, &request("1", "90", hello), true, None);
    console.finish();
}

/// An end-of-line comment with a zero-width space, a bidi override and a tab.
const LEGACY_COMMENT: &str = "legacy review_kind é\u{200b}needle\u{202e}\t🦀";

#[test]
fn search_text_reports_all_comment_kinds_and_annotations_preserve_marks() {
    let Some(f) = fixture() else {
        return;
    };
    let project = f.folder.join("comment-kinds.grproj");
    let mut console = Console::binary(
        &f,
        &[
            std::ffi::OsStr::new("--output-project"),
            project.as_os_str(),
        ],
    );
    console.ok(json!({"kind":"save_project"}));
    let fresh = console.ok(json!({"kind":"annotations"}));
    assert_eq!(fresh["session"]["version"], 1);
    console.finish();

    let mut data = editable_project(&f.path, &project);
    data.session.annotations.insert(
        f.function,
        ghidra_rust::session::Annotation {
            comment: "end of line review_kind".into(),
            pre_comment: "é above review_kind\nsecond line".into(),
            post_comment: "after review_kind".into(),
            plate_comment: "Heading review_kind".into(),
            marks: ghidra_rust::session::Markings {
                bookmark: Some(ghidra_rust::session::Bookmark {
                    category: "Review".into(),
                    text: "Check later".into(),
                }),
                tags: vec!["counter".into()],
                address_color: Some([10, 20, 30]),
                function_color: Some([30, 20, 10]),
            },
            ..Default::default()
        },
    );
    data.session.annotations.insert(
        f.message,
        ghidra_rust::session::Annotation {
            comment: LEGACY_COMMENT.into(),
            ..Default::default()
        },
    );
    data.session.upgrade_version();
    write_project(&f.path, &project, &data);

    let mut console = Console::start(&[std::ffi::OsStr::new("--project"), project.as_os_str()]);
    let hits = console.indexed(
        json!({"kind":"search_text","query":"review_kind","sources":["comments"]}),
        "hits",
    );
    let kinds: Vec<_> = hits
        .iter()
        .map(|hit| {
            assert_eq!(hit["source"], "comments");
            assert_eq!(hit["field"], "text");
            (
                hit["address"].as_u64().unwrap(),
                hit["comment_kind"].as_str().unwrap(),
                hit["range"]["start"].as_u64().unwrap(),
            )
        })
        .collect();
    // Preserve address order and deterministic kind order at each address.
    let mut expected = vec![
        (f.function, "end_of_line", 12),
        (f.function, "pre", 9),
        (f.function, "post", 6),
        (f.function, "plate", 8),
        (f.message, "end_of_line", 7),
    ];
    expected.sort_by_key(|hit| hit.0);
    assert_eq!(kinds, expected);
    // Other sources never name a comment kind.
    let labels = console.ok(json!({"kind":"search_text","query":"main","sources":["names"]}));
    assert!(
        labels["hits"]
            .as_array()
            .unwrap()
            .iter()
            .all(|hit| hit.get("comment_kind").is_none())
    );
    let session = &console.ok(json!({"kind":"annotations"}))["session"];
    assert_eq!(session["version"], 5);
    let note = &session["annotations"][f.function.to_string()];
    assert_eq!(note["comment"], "end of line review_kind");
    assert_eq!(note["pre_comment"], "é above review_kind\nsecond line");
    assert_eq!(note["post_comment"], "after review_kind");
    assert_eq!(note["plate_comment"], "Heading review_kind");
    assert_eq!(
        note["marks"],
        json!({
            "bookmark": {"category": "Review", "text": "Check later"},
            "tags": ["counter"],
            "address_color": [10, 20, 30],
            "function_color": [30, 20, 10],
        })
    );
    let legacy = &session["annotations"][f.message.to_string()];
    // The stored field keeps its original scalars.
    assert_eq!(legacy["comment"], LEGACY_COMMENT);
    assert!(legacy.get("pre_comment").is_none());

    // A comment snippet is a display excerpt: format scalars show as spaces,
    // while the range indexes the original field.
    let reply = console.frame(
        json!({"kind":"search_text","query":"needle","sources":["comments"]}),
        "\n",
        true,
    );
    let hits = reply["result"]["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 1, "{reply}");
    let hit = &hits[0];
    assert_eq!(hit["address"], f.message);
    assert_eq!(hit["comment_kind"], "end_of_line");
    assert_eq!(hit["snippet"], "legacy review_kind é needle \\t🦀");
    let range = |key: &str| hit["range"][key].as_u64().unwrap() as usize;
    assert_eq!(&LEGACY_COMMENT[range("start")..range("end")], "needle");
    // The current schema accepts this hit, and the same reply as an older
    // server sent it, without `comment_kind`.
    let mut older = reply.clone();
    older["result"]["hits"][0]
        .as_object_mut()
        .unwrap()
        .remove("comment_kind");
    console.schema.check("reply", &older).unwrap();
    console.finish();
}

#[test]
fn incompatible_checkpoints_keep_saved_labels_saved() {
    let Some(f) = fixture() else {
        return;
    };
    let project = f.folder.join("relabelled.grproj");
    let mut console = Console::binary(
        &f,
        &[
            std::ffi::OsStr::new("--output-project"),
            project.as_os_str(),
        ],
    );
    let fresh = console.functions();
    console.ok(json!({"kind":"save_project"}));
    console.finish();
    let name = |address: u64| {
        fresh.iter().find(|row| row["address"] == address).unwrap()["name"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let neighbour = addresses(&fresh, "address")
        .into_iter()
        .find(|&a| a != f.function && name(a) != name(f.function))
        .expect("a second inventory entry");

    // A label renames branch_loop; the inventory keeps the loader spelling.
    // The neighbour only gets a comment.
    const LABEL: &str = "review_saved_label";
    let mut data = editable_project(&f.path, &project);
    data.session.annotations.insert(
        f.function,
        ghidra_rust::session::Annotation {
            label: LABEL.into(),
            ..Default::default()
        },
    );
    data.session.annotations.insert(
        neighbour,
        ghidra_rust::session::Annotation {
            comment: "review neighbour note".into(),
            ..Default::default()
        },
    );
    write_project(&f.path, &project, &data);
    // An incompatible engine fingerprint discards the cached analysis but
    // keeps the annotations; a normal save would restore the fingerprint.
    {
        let db = rusqlite::Connection::open(&project).unwrap();
        let body: Vec<u8> = db
            .query_row(
                "SELECT value FROM project_data WHERE key=?1",
                ["body"],
                |row| row.get(0),
            )
            .unwrap();
        let mut body: Value = serde_json::from_slice(&body).unwrap();
        body["engine"] = json!("review-incompatible-engine");
        db.execute(
            "UPDATE project_data SET value=?1 WHERE key=?2",
            rusqlite::params![serde_json::to_vec(&body).unwrap(), "body"],
        )
        .unwrap();
    }
    let loaded = ghidra_rust::project::ProjectData::load(&project).unwrap();
    assert!(!loaded.cache_compatible);
    assert_eq!(loaded.data.session.annotations[&f.function].label, LABEL);
    assert_eq!(loaded.data.info.sha256, data.info.sha256);
    assert_eq!(loaded.data.session.binary_sha256, data.info.sha256);
    drop(loaded);

    let mut console = Console::start(&[std::ffi::OsStr::new("--project"), project.as_os_str()]);
    let check = |console: &mut Console, everywhere: bool| {
        let functions = console.functions();
        let row = |address: u64| {
            functions
                .iter()
                .find(|row| row["address"] == address)
                .cloned()
                .unwrap()
        };
        assert_eq!(
            row(f.function),
            json!({"address":f.function,"name":LABEL,"origin":"saved"})
        );
        assert_eq!(row(neighbour)["origin"], "computed");
        let hits = console.indexed(
            json!({"kind":"search_text","query":LABEL,"sources":["names"]}),
            "hits",
        );
        let hit = hits
            .iter()
            .find(|hit| hit["address"] == f.function)
            .unwrap();
        assert_eq!(hit["field"], "inventory");
        assert_eq!(hit["snippet"], LABEL);
        assert_eq!(hit["range"], json!({"start":0,"end":LABEL.len()}));
        assert_eq!(hit["origin"], "saved");
        let original = name(neighbour);
        let hits = console.indexed(
            json!({"kind":"search_text","query":original,"sources":["names"]}),
            "hits",
        );
        let hit = hits.iter().find(|hit| hit["address"] == neighbour).unwrap();
        assert!(hit["variants"].as_array().unwrap().contains(&hit["field"]));
        assert_eq!(hit["origin"], "computed");
        if !everywhere {
            return;
        }
        let symbols = console.indexed(json!({"kind":"symbols"}), "symbols");
        let symbol = |address: u64| {
            symbols
                .iter()
                .find(|s| s["kind"] == "function" && s["address"] == address)
                .cloned()
                .unwrap()
        };
        assert_eq!(symbol(f.function)["name"], LABEL);
        assert_eq!(symbol(f.function)["origin"], "saved");
        assert_eq!(symbol(neighbour)["origin"], "computed");
        for (address, origin) in [(f.function, "saved"), (neighbour, "computed")] {
            let listing = console.ok(json!({"kind":"listing","address":address,"length":1}));
            let header = listing["rows"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["kind"] == "function")
                .unwrap();
            assert_eq!(header["address"], address);
            assert_eq!(header["origin"], origin);
            let data = console.ok(json!({"kind":"data","address":address}));
            assert_eq!(data["function"]["address"], address);
            assert_eq!(data["function"]["origin"], origin);
        }
    };
    check(&mut console, true);
    console.ok(json!({"kind":"discover"}));
    check(&mut console, false);
    console.discover_all();
    check(&mut console, true);
    console.finish();
}

/// A tiny linked x86-64 ELF: `_start` calls a private callee with no
/// symbol twice, and the callee calls the named `leaf` twice. Every call
/// site has its own PC. A conditional branch in `_start` also reaches its
/// `ret` directly, so a view entered at the second call shares that `ret`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct Tiny {
    _directory: tempfile::TempDir,
    path: PathBuf,
    folder: PathBuf,
    start: u64,
    leaf: u64,
    /// The private callee, from the first call's target.
    hidden: u64,
    /// `_start`'s second call and its `ret`.
    second_call: u64,
    ret: u64,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn tiny() -> Tiny {
    use object::{Object, ObjectSection, ObjectSymbol};
    let directory = tempfile::tempdir().unwrap();
    let folder = directory.path().join("tiny fixture é");
    std::fs::create_dir(&folder).unwrap();
    let source = folder.join("tiny.s");
    std::fs::write(
        &source,
        "\t.text\n\t.globl _start\n\t.type _start, @function\n_start:\n\
         \tcall .Lhidden\n\ttest %eax, %eax\n\tje 1f\n\tcall .Lhidden\n1:\n\tret\n\
         \t.size _start, .-_start\n\
         \t.type leaf, @function\nleaf:\n\tret\n\t.size leaf, .-leaf\n\
         .Lhidden:\n\tcall leaf\n\tcall leaf\n\tret\n",
    )
    .unwrap();
    let path = folder.join("tiny");
    let output = Command::new("gcc")
        .args(["-nostdlib", "-no-pie", "-Wl,-e,_start", "-x", "assembler"])
        .arg(&source)
        .arg("-o")
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let bytes = std::fs::read(&path).unwrap();
    let image = object::File::parse(bytes.as_slice()).unwrap();
    let find = |name: &[u8]| {
        image
            .symbols()
            .find(|s| s.name_bytes().ok() == Some(name))
            .unwrap()
            .address()
    };
    let start = find(b"_start");
    let text = image.section_by_name(".text").unwrap();
    let code = &text.data().unwrap()[(start - text.address()) as usize..];
    // call rel32; test eax, eax; je rel8 (over the call); call rel32; ret
    assert_eq!(code[0], 0xe8, "a direct call");
    assert_eq!(code[5..9], [0x85, 0xc0, 0x74, 0x05]);
    assert_eq!((code[9], code[14]), (0xe8, 0xc3));
    let displacement = i32::from_le_bytes(code[1..5].try_into().unwrap());
    let hidden = (start + 5).wrapping_add_signed(displacement.into());
    assert!(
        image.symbols().all(|s| s.address() != hidden),
        "the callee has no symbol"
    );
    Tiny {
        start,
        leaf: find(b"leaf"),
        hidden,
        second_call: start + 9,
        ret: start + 14,
        path,
        folder,
        _directory: directory,
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn discovered_functions_are_computed_beside_saved_entries() {
    let t = tiny();
    let project = t.folder.join("discovered.grproj");
    let mut console = Console::path(
        &t.path,
        &[
            std::ffi::OsStr::new("--output-project"),
            project.as_os_str(),
        ],
    );
    assert!(
        !addresses(&console.functions(), "address").contains(&t.hidden),
        "discovery, not the loader, finds the callee"
    );
    console.ok(json!({"kind":"save_project"}));
    console.finish();

    let mut data = editable_project(&t.path, &project);
    data.info
        .functions
        .iter_mut()
        .find(|row| row.address == t.start)
        .unwrap()
        .name = "saved_entry".into();
    write_project(&t.path, &project, &data);
    assert!(
        ghidra_rust::project::ProjectData::load(&project)
            .unwrap()
            .cache_compatible
    );

    let mut console = Console::start(&[std::ffi::OsStr::new("--project"), project.as_os_str()]);
    let entry = json!({"address":t.start,"name":"saved_entry","origin":"saved"});
    let functions = console.functions();
    assert!(!addresses(&functions, "address").contains(&t.hidden));
    assert!(functions.contains(&entry));
    console.discover_all();
    let functions = console.functions();
    assert!(functions.contains(&entry));
    let leaf = functions.iter().find(|r| r["address"] == t.leaf).unwrap();
    assert_eq!(leaf["origin"], "saved");
    let hidden = functions
        .iter()
        .find(|row| row["address"] == t.hidden)
        .expect("discovery adds the callee");
    assert_eq!(hidden["origin"], "computed");
    let data = console.ok(json!({"kind":"data","address":t.hidden}));
    assert_eq!(data["function"]["address"], t.hidden);
    assert_eq!(data["function"]["origin"], "computed");
    console.finish();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn xref_continuations_bind_their_direction() {
    let t = tiny();
    let mut console = Console::path(&t.path, &[]);
    console.discover_all();
    let query = |direction: &str| json!({"kind":"xrefs","address":t.hidden,"direction":direction});
    let mut tokens = Vec::new();
    for direction in ["to", "from"] {
        let wide = console.ok(query(direction));
        assert!(wide["total"].as_u64().unwrap() >= 2, "{wide}");
        let mut first = query(direction);
        first["limit"] = json!(1);
        let page = console.ok(first);
        assert_eq!(page["total"], wide["total"]);
        let token = page["next"].as_str().unwrap().to_owned();
        let mut second = query(direction);
        second["cursor"] = json!(token);
        second["limit"] = json!(1);
        let page = console.ok(second);
        assert_eq!(page["offset"], 1);
        assert_eq!(page["references"][0], wide["references"][1]);
        tokens.push(token);
    }
    // The same address, offset and evidence, only the direction swapped.
    for (direction, token) in [("from", &tokens[0]), ("to", &tokens[1])] {
        let mut swapped = query(direction);
        swapped["cursor"] = json!(token);
        swapped["limit"] = json!(1);
        assert_eq!(console.error(swapped), "invalid_request");
    }
    console.finish();
}

/// Overlapping function views: each page resolves bodies with the views it
/// selects, so the owner of a shared instruction can differ between a wide
/// page and a narrow walk, while positions keep their contract.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn listing_pages_resolve_bodies_with_their_own_views() {
    let t = tiny();
    let project = t.folder.join("overlap.grproj");
    let mut console = Console::path(
        &t.path,
        &[
            std::ffi::OsStr::new("--output-project"),
            project.as_os_str(),
        ],
    );
    console.ok(json!({"kind":"save_project"}));
    console.finish();
    // A second entry at `_start`'s second call. `_start`'s view stops at
    // that entry but still reaches its `ret` through the branch.
    let (inner, shared) = (t.second_call, t.ret);
    let mut data = editable_project(&t.path, &project);
    let functions = &mut data.info.functions;
    let at = functions.partition_point(|row| row.address < inner);
    functions.insert(
        at,
        ghidra_rust::model::FunctionInfo {
            address: inner,
            name: "inner_entry".into(),
        },
    );
    write_project(&t.path, &project, &data);

    let mut console = Console::start(&[std::ffi::OsStr::new("--project"), project.as_os_str()]);
    let view_bytes = |console: &mut Console, owner: u64| {
        let analysis = console.ok(json!({"kind":"function","address":owner}))["analysis"].clone();
        assert_eq!(analysis["view"]["address"], owner);
        analysis["view"]["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|block| block["instructions"].as_array().unwrap().clone())
            .find(|i| i["address"] == shared)
            .map(|i| i["bytes"].clone())
    };
    let bytes = view_bytes(&mut console, t.start).expect("the outer view has the ret");
    assert_eq!(view_bytes(&mut console, inner), Some(bytes.clone()));

    let length = shared + 1 - t.start;
    let owner = |rows: &[Value]| {
        let row = rows
            .iter()
            .find(|row| row["kind"] == "instruction" && row["address"] == shared)
            .expect("the shared instruction is listed");
        assert_eq!(row["bytes"], bytes);
        row["function"].as_u64().unwrap()
    };
    let (wide, ..) = walk_listing(&mut console, t.start, length, 1024);
    let (narrow, kept, advanced) = walk_listing(&mut console, t.start, length, 1);
    assert!(kept && advanced);
    let (wide_owner, narrow_owner) = (owner(&wide), owner(&narrow));
    for owner in [wide_owner, narrow_owner] {
        assert_eq!(view_bytes(&mut console, owner), Some(bytes.clone()));
    }
    // Observed on this fixture: the wide page gives the bytes to the first
    // view, the narrow walk to the view its later page selects.
    assert_eq!((wide_owner, narrow_owner), (t.start, inner));
    console.finish();
}

#[test]
#[ignore = "requires the original Clang and LLD universal Mach-O fixtures"]
fn universal_tables_with_swapped_fields_round_trip_through_the_console() {
    use sha2::{Digest, Sha256};
    use std::ffi::OsStr;
    let dir = tempfile::tempdir().unwrap();
    let generated = PathBuf::from(std::env::var_os("GHIDRA_RUST_TEST_ARCHITECTURES").unwrap());
    for (name, wide) in [("fat.macho", false), ("fat64.macho", true)] {
        let mut bytes = std::fs::read(generated.join(name)).unwrap();
        // Reverse each field in the fat table. The actual linked thin images
        // are still byte-for-byte identical, independent of the table order.
        assert_eq!(u32::from_be_bytes(bytes[4..8].try_into().unwrap()), 2);
        bytes[..4].reverse();
        bytes[4..8].reverse();
        let mut start = 8;
        for _ in 0..2 {
            let widths: &[usize] = if wide { &[4, 4, 8, 8, 4, 4] } else { &[4; 5] };
            for &width in widths {
                bytes[start..start + width].reverse();
                start += width;
            }
        }
        let hash = format!("{:x}", Sha256::digest(&bytes));
        let binary = dir.path().join(name);
        std::fs::write(&binary, &bytes).unwrap();
        let console = |args: &[&str]| {
            let output = Command::new(env!("CARGO_BIN_EXE_ghidra-rust-headless"))
                .arg("--binary")
                .arg(&binary)
                .args(args)
                .output()
                .unwrap();
            assert_eq!(output.stdout.iter().filter(|&&ch| ch == b'\n').count(), 1);
            (
                output.status.success(),
                serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            )
        };
        let (ok, report) = console(&["--inspect"]);
        assert!(ok, "{report}");
        assert_eq!(report["sha256"], hash);
        assert_eq!(report["file_len"], bytes.len());
        assert_eq!(report["details"]["kind"], "universal");
        assert_eq!(report["details"]["wide"], wide);
        for (index, cpu, arch, offset) in [
            (0, 0x1000007, "x86-64", 4096),
            (1, 0x100000c, "AArch64", 16384),
        ] {
            let slice = &report["details"]["slices"][index];
            assert_eq!(slice["cpu"], cpu);
            assert_eq!(slice["offset"], offset);
            let arg = index.to_string();
            let mut api = Console::path(&binary, &[OsStr::new("--slice"), OsStr::new(&arg)]);
            let reply = api.ok(json!({"kind":"info"}));
            api.finish();
            let info = &reply["info"];
            assert_eq!(info["architecture"], arch);
            assert_eq!(info["file_len"], bytes.len());
            assert_eq!(info["sha256"], hash);
            assert_eq!(
                info["loader"],
                json!({"kind":"mach_slice","index":index,"sha256":hash})
            );
        }
        for args in [&["--slice", "2"][..], &["--inspect", "--slice", "1"]] {
            let (ok, error) = console(args);
            assert!(!ok, "{error}");
            assert_eq!(error["error"]["code"], "invalid_request");
        }
        assert_eq!(std::fs::read(&binary).unwrap(), bytes);
    }
}

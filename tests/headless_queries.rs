//! Read-only API v1 queries driven through the real console and worker.
//! Every request sent and every reply received is checked against the
//! published schema in `docs/headless-v1.schema.json`.
#![cfg(any(target_os = "linux", windows))]
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

const SCHEMA: &str = include_str!("../docs/headless-v1.schema.json");
const GUIDE: &str = include_str!("../docs/headless.md");

/// The subset of JSON Schema 2020-12 the published schema uses. Any other
/// keyword fails, so the schema cannot silently rely on unchecked rules.
struct Schema(Value);

impl Schema {
    fn load() -> Self {
        Self(serde_json::from_str(SCHEMA).expect("schema is JSON"))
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

    fn integer(value: &Value) -> Option<i128> {
        value
            .as_u64()
            .map(i128::from)
            .or_else(|| value.as_i64().map(i128::from))
    }

    fn validate(&self, schema: &Value, value: &Value, path: &str) -> Result<(), String> {
        let Some(rules) = schema.as_object() else {
            return Err(format!("{path}: schema is not an object"));
        };
        for (keyword, rule) in rules {
            match keyword.as_str() {
                "$ref" => {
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
                "const" if value != rule => return Err(format!("{path}: expected {rule}")),
                "const" => {}
                "enum" => {
                    if !rule.as_array().unwrap().contains(value) {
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
    ]
}

#[test]
fn schema_commands_serde_and_documented_examples_agree() {
    let schema = Schema::load();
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
        json!({"kind":"open","path":"/etc/passwd"}),
    ] {
        assert!(schema.check("command", &command).is_err(), "{command}");
    }
    for command in [
        json!({"kind":"functions","path":"/etc/passwd"}),
        json!({"kind":"xrefs","address":1,"direction":"sideways"}),
        json!({"kind":"search_memory","pattern":{"kind":"regex","text":"a+"}}),
        json!({"kind":"search_text","query":"x","sources":["files"]}),
        json!({"kind":"open","path":"/etc/passwd"}),
    ] {
        assert!(serde_json::from_value::<ghidra_rust::headless::Command>(command).is_err());
    }
    // Every request line documented in the guide is a valid v1 frame.
    let documented: Vec<&str> = GUIDE
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("{\"api_version\""))
        .collect();
    assert!(documented.len() >= 8);
    for line in documented {
        let value: Value = serde_json::from_str(line).unwrap();
        if value.get("command").is_some() {
            schema.assert("request", &value);
        } else {
            schema.assert("reply", &value);
        }
    }
    // A reply with an undocumented field, or a wrong type, is rejected.
    let reply = json!({"api_version":1,"id":1,"result":{"kind":"functions","functions":[],
        "next":null,"total":0,"truncated":false,"origin":"computed"}});
    schema.assert("reply", &reply);
    let mut extra = reply.clone();
    extra["result"]["extra"] = json!(1);
    assert!(schema.check("reply", &extra).is_err());
    let mut wrong = reply;
    wrong["result"]["total"] = json!(-1);
    assert!(schema.check("reply", &wrong).is_err());
}

struct Fixture {
    directory: tempfile::TempDir,
    path: PathBuf,
    /// `branch_loop`, a leaf called once from `main`.
    function: u64,
    /// `base64_message`, a constant string.
    message: u64,
}

fn fixture() -> Option<Fixture> {
    use object::{Object, ObjectSymbol};
    let directory = tempfile::tempdir().unwrap();
    #[cfg(target_os = "linux")]
    let path = {
        let path = directory.path().join("fixture");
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
        let path = directory.path().join("fixture.exe");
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
        directory,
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
        let mut args = vec![std::ffi::OsStr::new("--binary"), f.path.as_os_str()];
        args.extend_from_slice(extra);
        Self::start(&args)
    }

    /// Writes one frame with `ending` and returns its schema-checked reply.
    /// Requests meant to be rejected may fall outside the schema.
    fn frame(&mut self, command: Value, ending: &str, valid: bool) -> Value {
        self.id += 1;
        let request = json!({"api_version": 1, "id": self.id, "command": command});
        if valid {
            self.schema.assert("request", &request);
        }
        let stdin = self.stdin.as_mut().unwrap();
        write!(stdin, "{request}{ending}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        assert!(line.ends_with('\n') && !line.ends_with("\r\n"));
        let reply: Value = serde_json::from_str(&line).unwrap();
        self.schema.assert("reply", &reply);
        assert_eq!(reply["id"], self.id);
        reply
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

    /// Follows `next` cursors from 0 and returns every `field` record.
    fn indexed(&mut self, mut command: Value, field: &str, revision: bool) -> Vec<Value> {
        let mut records = Vec::new();
        command["cursor"] = json!(0);
        loop {
            let page = self.ok(command.clone());
            assert_eq!(page["cursor"], command["cursor"]);
            records.extend(page[field].as_array().unwrap().iter().cloned());
            if revision {
                command["revision"] = page["revision"].clone();
            }
            match page["next"].as_u64() {
                Some(next) => {
                    assert_eq!(next as usize, records.len());
                    command["cursor"] = json!(next);
                }
                None => {
                    assert_eq!(page["total"].as_u64().unwrap() as usize, records.len());
                    return records;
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

fn addresses(rows: &[Value], field: &str) -> Vec<u64> {
    rows.iter()
        .map(|row| row[field].as_u64().unwrap())
        .collect()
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
        assert_eq!(page["origin"], "computed");
        functions.extend(page["functions"].as_array().unwrap().iter().cloned());
        match page["next"].as_u64() {
            Some(next) => start = next,
            None => {
                assert_eq!(page["total"].as_u64().unwrap() as usize, functions.len());
                break;
            }
        }
    }
    let entries = addresses(&functions, "address");
    assert!(entries.is_sorted_by(|a, b| a < b));
    assert!(entries.contains(&f.function));
    for limit in [0, 1025] {
        assert_eq!(
            console.error(json!({"kind":"functions","limit":limit})),
            "invalid_request"
        );
    }

    let symbols = console.indexed(json!({"kind":"symbols","limit":3}), "symbols", true);
    assert!(addresses(&symbols, "address").is_sorted());
    assert!(symbols.iter().any(|symbol| {
        symbol["kind"] == "function"
            && symbol["address"] == f.function
            && symbol["name"] == "branch_loop"
    }));
    // Imports resolve through their verified locations (puts on Linux,
    // the CRT's imports on Windows).
    assert!(symbols.iter().any(|symbol| symbol["kind"] == "import"));
    assert_eq!(
        console.error(json!({"kind":"symbols","cursor":1})),
        "invalid_request"
    );

    // Memory search: an exact ASCII literal, then paging over a run of
    // overlapping matches.
    let text = json!({"kind":"ascii","text":"aGVsbG8gcmV2ZXJzZXI="});
    let found = console.ok(json!({"kind":"search_memory","pattern":text,"match_case":true}));
    assert_eq!(found["state"], "complete");
    assert!(addresses(found["hits"].as_array().unwrap(), "address").contains(&f.message));
    let run = json!({"kind":"hex","bytes":[166,166,166,166],"mask":[255,255,255,255]});
    let hits = console.indexed(
        json!({"kind":"search_memory","pattern":run.clone(),"limit":100}),
        "hits",
        false,
    );
    assert!(hits.len() > 100, "{}", hits.len());
    assert!(addresses(&hits, "address").is_sorted_by(|a, b| a < b));
    let other = json!({"kind":"hex","bytes":[166,166],"mask":[255,255]});
    assert_eq!(
        console.error(json!({"kind":"search_memory","pattern":other,"cursor":100})),
        "invalid_request"
    );
    assert_eq!(
        console.error(json!({"kind":"search_memory","pattern":run,"cursor":hits.len() + 1})),
        "invalid_request"
    );

    // Program text: names are loaded; strings are not until scanned.
    let names = console.ok(json!({"kind":"search_text","query":"BRANCH_LOOP","sources":["names"]}));
    assert!(names["hits"].as_array().unwrap().iter().any(|hit| {
        hit["source"] == "names" && hit["address"] == f.function && hit["origin"] == "live"
    }));
    let before = console.ok(json!({"kind":"search_text","query":"aGVsbG8","match_case":true}));
    assert_eq!(before["sources"]["strings"], "unavailable");
    console.ok(json!({"kind":"strings","minimum_length":4}));
    let query =
        json!({"kind":"search_text","query":"aGVsbG8","match_case":true,"sources":["strings"]});
    let after = console.ok(query.clone());
    assert_eq!(after["sources"]["strings"], "available");
    assert!(
        after["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hit| hit["address"] == f.message && hit["source"] == "strings")
    );
    console.ok(json!({"kind":"strings","minimum_length":5}));
    let mut stale = query;
    stale["cursor"] = json!(1);
    assert_eq!(console.error(stale), "invalid_request");

    // Listing rows come only from the loaded view of the function.
    let listing = console.ok(json!({"kind":"listing","address":f.function,"length":64}));
    let rows = listing["rows"].as_array().unwrap();
    assert_eq!(rows[0]["kind"], "function");
    assert_eq!(rows[0]["address"], f.function);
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
            .all(|&a| (f.function..f.function + 64).contains(&a))
    );
    let short = console.ok(json!({"kind":"listing","address":f.function,"length":64,"limit":2}));
    let next = short["next"].clone();
    assert_eq!(next["address"], rows[2]["address"]);
    let rest = console.ok(json!({"kind":"listing","address":next["address"],
        "rank":next["rank"],"length":64}));
    assert_eq!(rest["rows"][0], rows[2]);
    assert_eq!(
        console.error(json!({"kind":"listing","address":f.function,"length":0})),
        "invalid_request"
    );

    // The string the scan found is candidate data at its address.
    let data = console.ok(json!({"kind":"data","address":f.message + 1}));
    assert_eq!(data["section"]["executable"], false);
    assert_eq!(data["item"]["start"], f.message);
    assert_eq!(data["item"]["evidence"]["kind"], "string");
    assert!(
        data["item"]["evidence"]["text"]
            .as_str()
            .unwrap()
            .starts_with("aGVsbG8")
    );
    assert_eq!(data["item"]["bytes"][0], u64::from(b'a'));
    assert_eq!(data["evidence"], "none");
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
        true,
    );
    let call = to
        .iter()
        .find(|row| row["kind"] == "call" && row["target"] == f.function)
        .expect("a call to branch_loop");
    let caller = call["function"].as_u64().unwrap();
    let from = console.indexed(
        json!({"kind":"xrefs","address":caller,"direction":"from","limit":3}),
        "references",
        true,
    );
    assert!(from.contains(call));
    let page = console.ok(json!({"kind":"xrefs","address":caller,"direction":"from","limit":1}));
    assert_eq!(page["evidence"], "computed");
    let revision = page["revision"].as_u64().unwrap();
    for (cursor, revision) in [(1, None), (1, Some(revision + 1))] {
        assert_eq!(
            console.error(json!({"kind":"xrefs","address":caller,"direction":"from",
                "cursor":cursor,"revision":revision})),
            "invalid_request"
        );
    }
    let data = console.ok(json!({"kind":"data","address":f.message}));
    let references = &data["references"];
    assert!(
        references["accesses"].as_u64().unwrap() + references["addresses"].as_u64().unwrap() > 0
    );
    console.finish();
}

#[test]
fn reopened_projects_report_saved_queries_until_recomputed() {
    let Some(f) = fixture() else {
        return;
    };
    let project = f.directory.path().join("queries.grproj");
    let mut console = Console::binary(
        &f,
        &[
            std::ffi::OsStr::new("--output-project"),
            project.as_os_str(),
        ],
    );
    console.discover_all();
    let query = json!({"kind":"xrefs","address":f.function,"direction":"to"});
    let computed = console.ok(query.clone());
    assert_eq!(computed["evidence"], "computed");
    assert_eq!(console.ok(json!({"kind":"hello"}))["checkpoints"], true);
    console.ok(json!({"kind":"save_project"}));
    console.finish();

    let mut console = Console::start(&[std::ffi::OsStr::new("--project"), project.as_os_str()]);
    let functions = console.ok(json!({"kind":"functions"}));
    assert_eq!(functions["origin"], "saved");
    let saved = console.ok(query.clone());
    assert_eq!(saved["evidence"], "saved");
    assert_eq!(saved["references"], computed["references"]);
    console.ok(json!({"kind":"discover"}));
    assert_eq!(console.ok(query)["evidence"], "computed");
    console.finish();
}

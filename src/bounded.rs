//! Untrusted JSON is shape-checked before typed allocation.
//!
//! Collection fields reject excess elements while deserializing, and the
//! streaming preflights bound total nodes before serde materializes a
//! document. Internally tagged worker replies are buffered by serde before
//! their variant is decoded, so their preflight runs on the raw line.
use std::fmt;
use std::marker::PhantomData;

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};

use crate::model::*;

/// Deserialize a sequence of at most `N` elements, failing at element `N + 1`.
pub(crate) fn vec<'de, D, T, const N: usize>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    struct Bounded<T, const N: usize>(PhantomData<T>);
    impl<'de, T: serde::Deserialize<'de>, const N: usize> Visitor<'de> for Bounded<T, N> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a sequence of at most {N} elements")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Vec<T>, A::Error> {
            // Never trust a size hint beyond the bound or a modest preallocation.
            let mut values = Vec::with_capacity(access.size_hint().unwrap_or(0).min(N).min(4096));
            while let Some(value) = access.next_element()? {
                if values.len() == N {
                    return Err(A::Error::custom(format!(
                        "sequence exceeds its {N}-element limit"
                    )));
                }
                values.push(value);
            }
            Ok(values)
        }
    }
    deserializer.deserialize_seq(Bounded::<T, N>(PhantomData))
}

/// Bound an untrusted string before making its owned copy.
pub(crate) fn string<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<String, D::Error> {
    struct Bounded<const N: usize>;
    impl<const N: usize> Visitor<'_> for Bounded<N> {
        type Value = String;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a string of at most {N} bytes")
        }
        fn visit_str<E: Error>(self, value: &str) -> Result<String, E> {
            if value.len() > N {
                Err(E::custom("string exceeds its size limit"))
            } else {
                Ok(value.to_owned())
            }
        }
    }
    d.deserialize_str(Bounded::<N>)
}

struct Budget {
    nodes: usize,
    max_string: usize,
}

/// Counts every scalar, key, and container without retaining any of them.
struct Count<'a>(&'a mut Budget);

impl<'de> DeserializeSeed<'de> for Count<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        if self.0.nodes == 0 {
            return Err(D::Error::custom("JSON exceeds its node budget"));
        }
        self.0.nodes -= 1;
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Count<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded JSON")
    }
    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: Error>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: Error>(self, value: &str) -> Result<(), E> {
        if value.len() > self.0.max_string {
            Err(E::custom("JSON string exceeds its size limit"))
        } else {
            Ok(())
        }
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<(), A::Error> {
        while access.next_element_seed(Count(self.0))?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<(), A::Error> {
        while access.next_key_seed(Count(self.0))?.is_some() {
            access.next_value_seed(Count(self.0))?;
        }
        Ok(())
    }
}

/// Streams a complete document, bounding nodes and individual string sizes.
pub(crate) fn check_json(bytes: &[u8], nodes: usize, max_string: usize) -> Result<(), String> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    Count(&mut Budget { nodes, max_string })
        .deserialize(&mut deserializer)
        .map_err(|e| e.to_string())?;
    deserializer.end().map_err(|e| e.to_string())
}

const OBJECT_SLACK: usize = 64;
const REFERENCE_NODES: usize =
    7 * MAX_CALL_REFERENCES + 13 * MAX_DATA_REFERENCES + 9 * MAX_ADDRESS_REFERENCES;

/// Disk pages carry individual function results or a single batch of
/// references. Neither needs a whole inventory's JSON allowance.
#[derive(Clone, Copy)]
pub(crate) enum IndexRecord {
    Function,
    References,
}

impl IndexRecord {
    pub(crate) fn check(self, bytes: &[u8]) -> Result<(), String> {
        let (nodes, text) = match self {
            Self::Function => (
                reply_nodes("graph").expect("graph limit")
                    + reply_nodes("decompiled").expect("code limit"),
                MAX_DECOMPILED_BYTES,
            ),
            Self::References => (REFERENCE_NODES + OBJECT_SLACK * 2, 128),
        };
        check_json(bytes, nodes, text).map_err(|e| format!("Invalid index record: {e}"))
    }
}

/// Node budget for each reply kind, derived from the worker's own result
/// limits. Counts include every container, key, and scalar. Only inventory
/// replies may approach the frame limit.
fn reply_nodes(kind: &str) -> Option<usize> {
    // Objects cost 1 + 2 nodes per field; arrays 1 + their elements.
    const FUNCTION: usize = 5;
    const SECTION: usize = 15;
    const INSTRUCTION: usize = 9 + MAX_INSTRUCTION_BYTES;
    const GRAPH: usize = 5 * MAX_GRAPH_BLOCKS
        + INSTRUCTION * MAX_GRAPH_INSTRUCTIONS
        + 7 * MAX_GRAPH_EDGES
        + 11 * MAX_GRAPH_CALLS
        + MAX_WARNINGS;
    let nodes = match kind {
        "inspected" => {
            (11 * crate::inspection::MAX_SLICES + 24).max(crate::inspection::managed::REPLY_NODES)
        }
        "opened" => {
            13 * crate::loader::MAX_REGIONS
                + FUNCTION * (MAX_FUNCTIONS + crate::debug_info::MAX_DEBUG_NAMES)
                + (SECTION + 1) * MAX_SECTIONS
                + MAX_WARNINGS
                + 12
        }
        "debug_types" => {
            3 * crate::debug_info::recovery::MAX_RECORDS
                + crate::debug_info::recovery::MAX_NOTICES
                + 24
        }
        "functions" | "discovery_batch" => {
            FUNCTION * MAX_FUNCTIONS + REFERENCE_NODES + 5 * MAX_ANALYSIS_FUNCTIONS + 16
        }
        "graph" => GRAPH,
        "data_preview" => crate::listing_edits::data::MAX_SLOTS,
        "disassembled" => INSTRUCTION * MAX_GRAPH_INSTRUCTIONS,
        "listing_synced" => {
            // Two fields per text preview, one target and one sort index
            // per pointer slot. The slot bound is shared by every table.
            INSTRUCTION * crate::listing_edits::MAX_INSTRUCTIONS
                + 5 * crate::listing_edits::MAX_RANGES
                + 2 * crate::listing_edits::data::MAX_SLOTS
        }
        // The worker starts no view once earlier views reach the reply-size
        // allowance, and each JSON node costs at least two bytes: views
        // before the last stay below half that many nodes.
        "listing" => {
            crate::model::MAX_LISTING_REPLY_BYTES / 2
                + GRAPH
                + 8 * crate::model::MAX_LISTING_FUNCTIONS
        }
        "decompiled" => {
            8 * MAX_CODE_MAPPINGS
                + MAX_CODE_ADDRESS_REFS
                + 11 * crate::semantic::MAX_TOKENS
                + 11 * crate::semantic::MAX_RECOVERY_FACTS
                + 25 * crate::semantic::MAX_LOCALS
                + crate::semantic::MAX_FUNCTION_RENAMES
                + 16 * crate::signatures::MAX_PARAMETERS
                + crate::signatures::MAX_INFERRED_NOTES
        }
        // A baseline, or a candidate body, plus bounded call lists and a
        // decision record per job entry.
        "prepared_decompile" | "debug_finished" => {
            reply_nodes("decompiled")?
                + 6 * MAX_GRAPH_CALLS
                + 24 * crate::analysis::managed::MAX_JOB_ENTRIES
                + crate::semantic::MAX_FUNCTION_RENAMES
        }
        "signatures_synced" => 5 * crate::signatures::MAX_SIGNATURES,
        "types_synced" => crate::semantic::MAX_FUNCTION_RENAMES + 8,
        "memory_search" => 7 * MAX_SEARCH_PAGE_RESULTS + 96,
        "bytes" => MAX_BYTE_READ,
        "strings" => 9 * MAX_STRING_RESULTS,
        "crypto" => 9 * MAX_CRYPTO_MATCHES,
        "symbol_names" => 7 * MAX_SYMBOL_NAME_PAGE_RECORDS + 10,
        "class_tables" => 13 * crate::class_tables::MAX_TABLES + crate::class_tables::MAX_METHODS,
        // The widest record: a tag, eleven scalar fields and nothing nested.
        "linkage" => {
            25 * crate::linkage::MAX_LINKAGE_PAGE_RECORDS + crate::linkage::MAX_LINKAGE_GAPS + 32
        }
        "progress" | "renamed" | "error" | "functions_synced" | "debug_started"
        | "debug_unavailable" => 0,
        _ => return None,
    };
    Some(nodes + OBJECT_SLACK)
}

/// The isolated fork returns one bounded outcome frame, without the
/// primary's outer response envelope.
#[cfg(target_os = "linux")]
pub(crate) fn check_debug_frame(line: &[u8]) -> Result<(), String> {
    let mut budget = Budget {
        nodes: reply_nodes("debug_finished").expect("debug reply kind"),
        max_string: MAX_DECOMPILED_BYTES + crate::decompile::TRUNCATION_TRAILER.len(),
    };
    let mut deserializer = serde_json::Deserializer::from_slice(line);
    Count(&mut budget)
        .deserialize(&mut deserializer)
        .and_then(|()| deserializer.end())
        .map_err(|error| format!("Invalid isolated debug frame: {error}"))
}

/// Kind and id of a worker reply line that passed its shape preflight.
#[derive(Debug)]
pub(crate) struct ReplyShape {
    pub id: u64,
    pub kind: String,
}

/// Validates `{"id":…, "response":{"kind":…, …}}` with a per-kind node budget
/// before the reply is materialized. The worker always writes the tag first.
pub(crate) fn check_reply(line: &[u8]) -> Result<ReplyShape, String> {
    struct Envelope;
    impl<'de> Visitor<'de> for Envelope {
        type Value = ReplyShape;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a worker reply envelope")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<ReplyShape, A::Error> {
            let (mut id, mut kind) = (None, None);
            while let Some(key) = access.next_key::<Key>()? {
                match key.0.as_str() {
                    "id" if id.is_none() => id = Some(access.next_value::<u64>()?),
                    "response" if kind.is_none() => kind = Some(access.next_value_seed(Body)?),
                    _ => return Err(A::Error::custom("unexpected or repeated reply field")),
                }
            }
            match (id, kind) {
                (Some(id), Some(kind)) => Ok(ReplyShape { id, kind }),
                _ => Err(A::Error::custom("incomplete reply envelope")),
            }
        }
    }
    struct Body;
    impl<'de> DeserializeSeed<'de> for Body {
        type Value = String;
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
            d.deserialize_map(self)
        }
    }
    impl<'de> Visitor<'de> for Body {
        type Value = String;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a tagged worker response")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<String, A::Error> {
            if access.next_key::<Key>()?.is_none_or(|key| key.0 != "kind") {
                return Err(A::Error::custom("reply kind must come first"));
            }
            let kind = access.next_value::<Key>()?.0;
            let nodes = reply_nodes(&kind).ok_or_else(|| A::Error::custom("unknown reply kind"))?;
            let mut budget = Budget {
                nodes,
                max_string: if kind == "memory_search" {
                    64
                } else if kind == "inspected" {
                    crate::inspection::managed::MAX_NAME
                } else if kind == "data_preview" {
                    crate::listing_edits::data::MAX_PREVIEW
                } else if kind == "debug_types" {
                    crate::debug_info::recovery::MAX_CONTENTS
                } else if kind == "types_synced" {
                    256
                } else if kind == "symbol_names" {
                    MAX_SYMBOL_RAW_BYTES
                } else if kind == "linkage" {
                    MAX_SYMBOL_RAW_BYTES + crate::linkage::MAX_LINKAGE_LABEL_BYTES
                } else {
                    MAX_DECOMPILED_BYTES
                },
            };
            while access.next_key_seed(Count(&mut budget))?.is_some() {
                access.next_value_seed(Count(&mut budget))?;
            }
            Ok(kind)
        }
    }
    /// A short identifier; longer keys or kinds are rejected without copying.
    struct Key(String);
    impl<'de> serde::Deserialize<'de> for Key {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct Short;
            impl Visitor<'_> for Short {
                type Value = Key;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a short identifier")
                }
                fn visit_str<E: Error>(self, value: &str) -> Result<Key, E> {
                    if value.len() > 32 {
                        Err(E::custom("identifier is too long"))
                    } else {
                        Ok(Key(value.to_owned()))
                    }
                }
            }
            d.deserialize_str(Short)
        }
    }
    let mut deserializer = serde_json::Deserializer::from_slice(line);
    let shape = serde::Deserializer::deserialize_map(&mut deserializer, Envelope)
        .map_err(|e| format!("Invalid worker response: {e}"))?;
    deserializer
        .end()
        .map_err(|e| format!("Invalid worker response: {e}"))?;
    // Pages are packed by encoded record size; a page and its envelope fit here.
    if shape.kind == "symbol_names" && line.len() > MAX_SYMBOL_NAME_PAGE_BYTES + 512 {
        return Err("Invalid worker response: symbol-name page exceeds its size limit".into());
    }
    if shape.kind == "linkage" && line.len() > crate::linkage::MAX_LINKAGE_PAGE_BYTES + 512 {
        return Err("Invalid worker response: linkage page exceeds its size limit".into());
    }
    if shape.kind == "memory_search" && line.len() + 1 > MAX_MEMORY_SEARCH_REPLY_BYTES {
        return Err("Invalid worker response: memory search page exceeds its size limit".into());
    }
    Ok(shape)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Pair {
        #[serde(deserialize_with = "vec::<_, _, 2>")]
        values: Vec<u8>,
    }

    #[test]
    fn class_table_replies_fit_preflight_and_have_one_shared_slot_limit() {
        use crate::class_tables::{
            ClassReport, MAX_CLASS_NAME, MAX_METHODS, MAX_TABLES, TableAbi, VirtualTable,
        };
        let mut report = ClassReport::empty(TableAbi::Msvc);
        for i in 0..MAX_TABLES {
            report.tables.push(VirtualTable {
                address: 0x3000 + i as u64 * 256,
                rtti: 0x30000 + i as u64 * 32,
                subobject_offset: 0,
                name: format!("C{i:0width$}", width = MAX_CLASS_NAME - 1),
                base_table: (i > 0).then_some(0),
                end: (i + 1) * MAX_METHODS / MAX_TABLES,
            });
        }
        report.methods = vec![0x1000; MAX_METHODS];
        let reply = WorkerResponse {
            id: 2,
            response: Response::ClassTables {
                report: report.clone(),
            },
        };
        let line = serde_json::to_vec(&reply).unwrap();
        assert_eq!(check_reply(&line).unwrap().kind, "class_tables");
        serde_json::from_slice::<WorkerResponse>(&line).unwrap();
        let reject = |edit: fn(&mut ClassReport)| {
            let mut value = report.clone();
            edit(&mut value);
            let encoded = serde_json::to_vec(&value).unwrap();
            assert!(serde_json::from_slice::<ClassReport>(&encoded).is_err());
        };
        reject(|r| r.methods.push(0x1001));
        reject(|r| r.tables.push(r.tables[0].clone()));
        reject(|r| r.tables[0].name.push('a'));
    }

    /// The largest legal managed replies pass the shape preflight; one
    /// element past a job list fails while decoding.
    #[test]
    fn managed_replies_fit_preflight_and_bound_their_lists() {
        use crate::analysis::managed::{Binding, DebugOffer, Executor};
        let calls: Vec<u64> = (0..MAX_GRAPH_CALLS as u64)
            .map(|i| u64::MAX - i)
            .rev()
            .collect();
        let offer = DebugOffer {
            logical_id: 1,
            nonce: u64::MAX,
            executor: Executor::Sibling,
            reference_us: u64::MAX,
            elapsed_us: u64::MAX,
            binding: Binding {
                program: "f".repeat(64),
                context: "f".repeat(64),
                baseline: "f".repeat(64),
                facts: "f".repeat(64),
            },
            calls: calls.clone(),
            target_work: true,
            graph_prepared: false,
            callees: calls.clone(),
            cacheable: true,
        };
        let reply = WorkerResponse {
            id: 1,
            response: Response::PreparedDecompile {
                address: 1,
                text: String::new(),
                mappings: Vec::new(),
                semantics: Default::default(),
                offer: offer.clone(),
            },
        };
        let line = serde_json::to_vec(&reply).unwrap();
        assert_eq!(check_reply(&line).unwrap().kind, "prepared_decompile");
        serde_json::from_slice::<WorkerResponse>(&line).unwrap();
        let mut value = serde_json::to_value(&reply).unwrap();
        value["response"]["offer"]["callees"]
            .as_array_mut()
            .unwrap()
            .push(0.into());
        assert!(serde_json::from_value::<WorkerResponse>(value.clone()).is_err());
        value["response"]["offer"]["callees"]
            .as_array_mut()
            .unwrap()
            .pop();
        value["response"]["offer"]["unknown"] = 1.into();
        assert!(serde_json::from_value::<WorkerResponse>(value).is_err());
        for kind in ["debug_started", "debug_unavailable"] {
            let line = format!(r#"{{"id":1,"response":{{"kind":"{kind}","nonce":1}}}}"#);
            assert_eq!(check_reply(line.as_bytes()).unwrap().kind, kind);
        }
    }

    #[test]
    fn bounded_sequences_fail_at_the_first_excess_element() {
        assert_eq!(
            serde_json::from_str::<Pair>(r#"{"values":[1,2]}"#)
                .unwrap()
                .values,
            [1, 2]
        );
        let error = serde_json::from_str::<Pair>(r#"{"values":[1,2,3]}"#)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("2-element limit"), "{error}");
    }

    #[test]
    fn full_string_reply_with_lengths_fits_preflight_and_frame() {
        let reply = WorkerResponse {
            id: 1,
            response: Response::Strings {
                strings: (0..MAX_STRING_RESULTS)
                    .map(|address| StringEntry {
                        address: address as u64,
                        length: Some(u32::MAX),
                        text: "x".repeat(512),
                        encoding: "UTF-16LE".into(),
                    })
                    .collect(),
                truncated: false,
            },
        };
        let encoded = serde_json::to_vec(&reply).unwrap();
        assert!(encoded.len() < MAX_REPLY_BYTES);
        assert_eq!(check_reply(&encoded).unwrap().kind, "strings");
    }

    #[test]
    fn previews_cross_the_worker_boundary_with_a_single_table_budget() {
        use crate::listing_edits::Span;
        use crate::listing_edits::data::{ByteOrder, Format, Formatted, MAX_SLOTS, Value};
        let table = |slots| {
            serde_json::to_vec(&WorkerResponse {
                id: 7,
                response: Response::DataPreview {
                    binary_sha256: "a".repeat(64),
                    context: "b".repeat(64),
                    item: Formatted {
                        span: Span {
                            start: 0x1000,
                            end: 0x1000 + MAX_BYTE_READ as u64,
                        },
                        format: Format::Pointer {
                            width: 2,
                            order: ByteOrder::Big,
                        },
                    },
                    value: Value::Pointers {
                        values: vec![u64::from(u16::MAX); slots],
                    },
                },
            })
            .unwrap()
        };
        let full = table(MAX_SLOTS);
        assert!(full.len() < MAX_REPLY_BYTES);
        assert_eq!(check_reply(&full).unwrap().kind, "data_preview");
        let _: WorkerResponse = serde_json::from_slice(&full).unwrap();
        assert!(serde_json::from_slice::<WorkerResponse>(&table(MAX_SLOTS + 1)).is_err());
        assert!(check_reply(&table(MAX_SLOTS + OBJECT_SLACK)).is_err());
    }

    #[test]
    fn complete_signature_acknowledgement_fits_reply_preflight() {
        let reply = WorkerResponse {
            id: 7,
            response: Response::SignaturesSynced {
                binary_sha256: "a".repeat(64),
                context: "b".repeat(64),
                unapplied: (0..crate::signatures::MAX_SIGNATURES)
                    .map(|function| SignatureStatus {
                        function: function as u64,
                        reason: "Incompatible engine or ABI".into(),
                    })
                    .collect(),
            },
        };
        let encoded = serde_json::to_vec(&reply).unwrap();
        let shape = check_reply(&encoded).unwrap();
        assert_eq!((shape.id, shape.kind.as_str()), (7, "signatures_synced"));
        assert!(
            matches!(serde_json::from_slice::<WorkerResponse>(&encoded).unwrap().response,
            Response::SignaturesSynced { unapplied,.. } if unapplied.len() == crate::signatures::MAX_SIGNATURES)
        );
    }

    #[test]
    fn reply_preflight_bounds_each_kind_before_materializing() {
        let shape = check_reply(br#"{"id":7,"response":{"kind":"error","message":"x"}}"#).unwrap();
        assert_eq!((shape.id, shape.kind.as_str()), (7, "error"));
        let graph = |count: usize| {
            format!(
                r#"{{"id":1,"response":{{"kind":"graph","view":{{"address":0,"blocks":[],"edges":[],"calls":[],"warnings":[{}]}}}}}}"#,
                vec!["\"\""; count].join(",")
            )
        };
        assert!(check_reply(graph(1000).as_bytes()).is_ok());
        let nodes = reply_nodes("graph").unwrap();
        assert!(
            check_reply(graph(nodes).as_bytes())
                .unwrap_err()
                .contains("node budget")
        );
        for line in [
            r#"{"id":1,"response":{"message":"x","kind":"error"}}"#,
            r#"{"id":1,"response":{"kind":"surprise"}}"#,
            r#"{"id":1,"id":2,"response":{"kind":"error","message":"x"}}"#,
            r#"{"id":1,"extra":0,"response":{"kind":"error","message":"x"}}"#,
            r#"{"id":1}"#,
            r#"{"id":1,"response":{"kind":"error","message":"x"}} trailing"#,
        ] {
            assert!(check_reply(line.as_bytes()).is_err(), "{line}");
        }
        // Small reply kinds stay small even inside a large frame.
        let progress = format!(
            r#"{{"id":1,"response":{{"kind":"progress","progress":[{}]}}}}"#,
            vec!["0"; 1000].join(",")
        );
        assert!(check_reply(progress.as_bytes()).is_err());
    }

    #[test]
    fn largest_listing_reply_the_worker_can_send_fits_reply_preflight() {
        use crate::model::*;
        let view = |entry: u64| FunctionView {
            address: entry,
            blocks: vec![BasicBlock {
                address: entry,
                instructions: (0..MAX_GRAPH_INSTRUCTIONS as u64)
                    .map(|i| Instruction {
                        address: u64::MAX - i,
                        bytes: vec![0; MAX_INSTRUCTION_BYTES],
                        mnemonic: String::new(),
                        operands: String::new(),
                    })
                    .collect(),
            }],
            edges: vec![],
            calls: vec![],
            warnings: vec![],
        };
        // Views are added while the earlier ones stay below the allowance.
        let mut outcomes = Vec::new();
        let mut encoded = 0;
        while encoded < MAX_LISTING_REPLY_BYTES && outcomes.len() < MAX_LISTING_FUNCTIONS {
            let view = view(outcomes.len() as u64);
            encoded += serde_json::to_vec(&view).unwrap().len();
            outcomes.push(ListingOutcome {
                entry: outcomes.len() as u64,
                view: Some(view),
            });
        }
        assert!(outcomes.len() > 1);
        let reply = WorkerResponse {
            id: u64::MAX,
            response: Response::Listing {
                binding: ListingBinding {
                    generation: u64::MAX,
                    token: u64::MAX,
                },
                outcomes,
            },
        };
        let encoded = serde_json::to_vec(&reply).unwrap();
        assert!(encoded.len() < MAX_REPLY_BYTES);
        assert_eq!(check_reply(&encoded).unwrap().kind, "listing");
    }

    #[test]
    fn json_preflight_bounds_nodes_and_strings() {
        assert!(check_json(b"[1,2,3]", 4, 8).is_ok());
        assert!(check_json(b"[1,2,3]", 3, 8).is_err());
        assert!(check_json(br#"["123456789"]"#, 4, 8).is_err());
        assert!(check_json(b"[1] [2]", 8, 8).is_err());
    }
}

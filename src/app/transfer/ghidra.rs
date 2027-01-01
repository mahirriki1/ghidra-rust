//! Ghidra 12.2 PROGRAM XML and optional selected marks. Ghidra prepends its
//! PROGRAM.DTD. Remove its inert declarations before the event reader runs.
//! Never resolve entities, open referenced memory files or infer a rebase.
use super::*;
use std::io::Read;
use xml::{
    attribute::OwnedAttribute,
    reader::{ParserConfig, XmlEvent},
};

mod marks;

const MAX_XML: u64 = 16 * 1024 * 1024;
const MAX_DEPTH: usize = 32;
const MAX_EVENTS: usize = 500_000;
const MAX_EVENT_BYTES: u64 = 512 * 1024;
const MAX_DTD: usize = 64 * 1024;

pub(super) fn read_xml(path: &Path) -> Result<String, String> {
    let file = crate::session::open_regular_file(path, MAX_XML)?;
    let mut data = String::new();
    file.take(MAX_XML + 1)
        .read_to_string(&mut data)
        .map_err(|e| format!("Cannot read UTF-8 Ghidra XML: {e}"))?;
    if data.len() as u64 > MAX_XML {
        return Err("Ghidra XML exceeds 16 MiB".into());
    }
    Ok(data)
}

#[cfg(test)]
fn load(path: &Path, architecture: &str, hash: &str) -> Result<Incoming, String> {
    parse_for_image(read_xml(path)?, architecture, hash)
}

fn remove_declarations(data: &mut String) -> Result<(), String> {
    const ERROR: &str = "Only inert PROGRAM element and attribute declarations are supported";
    if let Some(start) = data.find("<!DOCTYPE") {
        // A note may itself contain example XML. Never delete a declaration
        // from inside the document (including CDATA or quoted source text).
        if start > MAX_DTD {
            return Err(ERROR.into());
        }
        let mut prolog = data[..start].trim_start_matches('\u{feff}').trim_start();
        while !prolog.is_empty() {
            let (open, close) = if prolog.starts_with("<!--") {
                ("<!--", "-->")
            } else {
                ("<?", "?>")
            };
            prolog = prolog
                .strip_prefix(open)
                .and_then(|s| s.split_once(close))
                .ok_or(ERROR)?
                .1
                .trim_start();
        }
        let rest = data[start..]
            .strip_prefix("<!DOCTYPE PROGRAM [")
            .ok_or(ERROR)?;
        let (mut dtd, after) = rest.split_once("]>").ok_or(ERROR)?;
        if start + dtd.len() > MAX_DTD {
            return Err(ERROR.into());
        }
        while !dtd.trim_start().is_empty() {
            dtd = dtd.trim_start();
            if let Some(comment) = dtd.strip_prefix("<!--") {
                dtd = comment.split_once("-->").ok_or(ERROR)?.1;
            } else if dtd.starts_with("<!ELEMENT ") || dtd.starts_with("<!ATTLIST ") {
                let (declaration, tail) = dtd[2..].split_once('>').ok_or(ERROR)?;
                if declaration.contains(['<', '%', '&']) {
                    return Err(ERROR.into());
                }
                dtd = tail;
            } else {
                return Err(ERROR.into());
            }
        }
        let end = data.len() - after.len();
        data.replace_range(start..end, "");
    }
    if data.contains("<!DOCTYPE") || data.contains("<!ENTITY") || data.contains('\0') {
        return Err(ERROR.into());
    }
    Ok(())
}

fn attribute<'a>(attrs: &'a [OwnedAttribute], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.name.local_name == name && a.name.namespace.is_none())
        .map(|a| a.value.as_str())
}

pub(super) fn address(text: &str) -> Option<u64> {
    let text = text.strip_prefix("ram:").unwrap_or(text);
    let text = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if !(1..=16).contains(&text.len()) || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(text, 16).ok()
}

fn comment_kind(name: &str) -> Option<CommentKind> {
    Some(match name {
        "pre" => CommentKind::Pre,
        "post" => CommentKind::Post,
        "plate" => CommentKind::Plate,
        "end-of-line" => CommentKind::EndOfLine,
        _ => return None,
    })
}

fn processor(attrs: &[OwnedAttribute], architecture: &str) -> Result<(), String> {
    if attribute(attrs, "ENDIAN").is_some_and(|e| !e.eq_ignore_ascii_case("little")) {
        return Err("The XML processor byte order does not match".into());
    }
    if let Some(language) = attribute(attrs, "LANGUAGE_PROVIDER") {
        let prefix = match architecture {
            "x86-64" => "x86:LE:64:",
            "x86" => "x86:LE:32:",
            "AArch64" => "AARCH64:LE:64:",
            crate::architecture::RV32 => "RISCV:LE:32:",
            crate::architecture::RV64 => "RISCV:LE:64:",
            _ => return Err("Unsupported XML processor".into()),
        };
        if !language
            .get(..prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
        {
            return Err("The XML processor does not match the open binary".into());
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum Node {
    Program,
    Marks,
    Mark,
    Comments,
    Bookmarks,
    Symbols,
    Functions,
    Function(Option<u64>),
    Text,
    Other,
}

struct Text {
    address: Option<u64>,
    kind: Option<CommentKind>,
    value: String,
}

#[cfg(test)]
fn parse_for_image(data: String, architecture: &str, hash: &str) -> Result<Incoming, String> {
    collect(
        data,
        architecture,
        hash,
        &mut migration::Document::default(),
        &std::sync::atomic::AtomicBool::new(false),
    )
}

pub(super) fn collect(
    mut data: String,
    architecture: &str,
    hash: &str,
    doc: &mut migration::Document,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<Incoming, String> {
    remove_declarations(&mut data)?;
    let mut reader = ParserConfig::new()
        .max_entity_expansion_depth(0)
        .max_entity_expansion_length(0)
        .max_name_length(128)
        .max_attributes(64)
        .max_attribute_length(crate::session::MAX_COMMENT_BYTES)
        .max_data_length(crate::session::MAX_COMMENT_BYTES)
        .allow_multiple_root_elements(false)
        .create_reader(data.as_bytes().take(MAX_EVENT_BYTES + 1));
    let mut path = Vec::new();
    let mut source = None;
    let mut text: Option<Text> = None;
    let mut proposals = Candidates::default();
    for _ in 0..MAX_EVENTS {
        // Namespace declarations are collected separately from attributes.
        // Bound the bytes consumed before an event can even reach validation.
        // The extra byte distinguishes a full event from an artificial EOF.
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("Migration canceled".into());
        }
        reader.source_mut().set_limit(MAX_EVENT_BYTES + 1);
        let event = reader.next();
        if reader.source().limit() == 0 {
            return Err("Ghidra XML event exceeds 512 KiB".into());
        }
        match event.map_err(|e| format!("Cannot parse Ghidra XML: {e}"))? {
            XmlEvent::StartDocument { encoding, .. } if !encoding.eq_ignore_ascii_case("UTF-8") => {
                return Err("Export Ghidra XML as UTF-8".into());
            }
            XmlEvent::StartElement {
                name,
                attributes,
                namespace,
            } => {
                if path.len() >= MAX_DEPTH
                    || !namespace.is_essentially_empty()
                    || text.is_some()
                    || name.namespace.is_some()
                    || attributes.iter().any(|a| a.name.namespace.is_some())
                {
                    return Err("Invalid nesting or namespace in Ghidra XML".into());
                }
                doc.start(&name.local_name, &attributes)?;
                let get = |key| attribute(&attributes, key);
                let pc = || get("ADDRESS").and_then(address);
                let node = match (path.last().copied(), name.local_name.as_str()) {
                    (None, "PROGRAM") if source.is_none() => {
                        let label = theme::display_label(&crop(
                            get("NAME").unwrap_or("Unnamed program"),
                            100,
                        ));
                        let base = get("IMAGE_BASE")
                            .and_then(address)
                            .map_or_else(|| "unknown".into(), |n| format!("{n:#x}"));
                        source = Some(format!("Ghidra XML · {label} · image base {base}"));
                        Node::Program
                    }
                    (None, "GHIDRA_RUST_MARKS") if source.is_none() => {
                        source = Some(marks::header(&attributes, architecture, hash)?);
                        Node::Marks
                    }
                    (None, _) => {
                        return Err("Choose a Ghidra PROGRAM or selected marks XML export".into());
                    }
                    (Some(Node::Marks), kind) => {
                        marks::field(kind, &attributes, &mut proposals)?;
                        Node::Mark
                    }
                    (Some(Node::Mark), _) => return Err("Nested selected mark".into()),
                    (Some(Node::Program), "PROCESSOR") => {
                        processor(&attributes, architecture)?;
                        Node::Other
                    }
                    (Some(Node::Program), "COMMENTS") => Node::Comments,
                    (Some(Node::Program), "BOOKMARKS") => Node::Bookmarks,
                    (Some(Node::Program), "SYMBOL_TABLE") => Node::Symbols,
                    (Some(Node::Program), "FUNCTIONS") => Node::Functions,
                    (Some(Node::Functions), "FUNCTION") => {
                        Node::Function(get("ENTRY_POINT").and_then(address))
                    }
                    (Some(Node::Function(entry)), "REGULAR_CMT") => {
                        text = Some(Text {
                            address: entry,
                            kind: Some(CommentKind::Plate),
                            value: String::new(),
                        });
                        Node::Text
                    }
                    (Some(Node::Comments), "COMMENT") => {
                        text = Some(Text {
                            address: pc(),
                            kind: get("TYPE").and_then(comment_kind),
                            value: String::new(),
                        });
                        Node::Text
                    }
                    (Some(Node::Bookmarks), "BOOKMARK") => {
                        let category = get("CATEGORY")
                            .filter(|s| !s.is_empty())
                            .or_else(|| get("TYPE"))
                            .unwrap_or("Note");
                        let bookmark = Bookmark {
                            category: category.to_owned(),
                            text: get("DESCRIPTION").unwrap_or("").to_owned(),
                        };
                        proposals.offer(None, pc(), Field::Bookmark(bookmark))?;
                        Node::Other
                    }
                    (Some(Node::Symbols), "SYMBOL") => {
                        if get("PRIMARY") == Some("y")
                            && matches!(get("SOURCE_TYPE"), Some("USER_DEFINED" | "User Defined"))
                        {
                            proposals.offer(
                                None,
                                pc(),
                                Field::Label(get("NAME").unwrap_or("").to_owned()),
                            )?;
                        } else {
                            proposals.skipped += 1;
                        }
                        Node::Other
                    }
                    _ => Node::Other,
                };
                path.push(node);
            }
            XmlEvent::Characters(s) | XmlEvent::CData(s) | XmlEvent::Whitespace(s) => {
                if matches!(path.last(), Some(Node::Marks | Node::Mark)) && !s.trim().is_empty() {
                    return Err("Unexpected text in selected marks".into());
                }
                if let Some(current) = &mut text {
                    if current.value.len().saturating_add(s.len())
                        > crate::session::MAX_COMMENT_BYTES
                    {
                        return Err("XML comment exceeds the 64 KiB field limit".into());
                    }
                    current.value.push_str(&s);
                }
            }
            XmlEvent::EndElement { .. } => {
                doc.end();
                if path.pop() == Some(Node::Text) {
                    let note = text.take().ok_or("Missing XML comment")?;
                    if let Some(kind) = note.kind {
                        proposals.offer(None, note.address, Field::Comment(kind, note.value))?;
                    } else {
                        proposals.skipped += 1;
                    }
                }
            }
            XmlEvent::EndDocument => {
                if !path.is_empty() || text.is_some() {
                    return Err("Incomplete Ghidra XML".into());
                }
                return Ok(Incoming {
                    origin: source.ok_or("Missing PROGRAM")?,
                    proposals,
                });
            }
            _ => {}
        }
    }
    Err("Ghidra XML exceeds the event limit".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(data: String, architecture: &str) -> Result<Incoming, String> {
        parse_for_image(data, architecture, &"12".repeat(32))
    }

    #[test]
    fn original_export_shape_keeps_unicode_entities_and_user_symbols_but_never_follows_paths() {
        let data = r#"<?xml version="1.0" standalone="yes"?>
<?program_dtd version="1"?>
<!DOCTYPE PROGRAM [
<!ELEMENT PROGRAM ANY>
<!-- declarations from the export are inert -->
<!ATTLIST PROGRAM NAME CDATA #REQUIRED>
]>
<PROGRAM NAME="example" IMAGE_BASE="00001000" EXE_PATH="unopened/path">
<PROCESSOR LANGUAGE_PROVIDER="x86:LE:64:default:windows" ENDIAN="little"/>
<MEMORY_MAP><MEMORY_CONTENTS FILE_NAME="unopened/path"/></MEMORY_MAP>
<COMMENTS>
  <COMMENT ADDRESS="00001000" TYPE="pre">α &amp; β</COMMENT>
  <COMMENT ADDRESS="00001000" TYPE="post">after</COMMENT>
  <COMMENT ADDRESS="00001000" TYPE="end-of-line">inline</COMMENT>
  <COMMENT ADDRESS="00001000" TYPE="plate">title</COMMENT>
  <COMMENT ADDRESS="ram:1001" TYPE="repeatable">other kind</COMMENT>
  <COMMENT ADDRESS="overlay:ram:1002" TYPE="pre">unsupported</COMMENT>
</COMMENTS>
<SYMBOL_TABLE>
  <SYMBOL ADDRESS="1000" PRIMARY="y" SOURCE_TYPE="USER_DEFINED" NAME="read_value" />
  <SYMBOL ADDRESS="1003" PRIMARY="n" SOURCE_TYPE="USER_DEFINED" NAME="alias" />
</SYMBOL_TABLE>
<BOOKMARKS><BOOKMARK ADDRESS="ram:1004" TYPE="Note" CATEGORY="Review" DESCRIPTION="a &lt; b"/></BOOKMARKS>
<FUNCTIONS><FUNCTION ENTRY_POINT="1000" NAME="FUN_1000"><REGULAR_CMT>title</REGULAR_CMT>
<STACK_FRAME><STACK_VAR><REGULAR_CMT>local only</REGULAR_CMT></STACK_VAR></STACK_FRAME>
</FUNCTION></FUNCTIONS>
</PROGRAM>"#;
        let incoming = parse(data.into(), "x86-64").unwrap();
        assert_eq!(incoming.proposals.entries.len(), 6);
        assert!(
            incoming
                .proposals
                .entries
                .values()
                .flatten()
                .any(|p| p.value == Field::Comment(CommentKind::Pre, "α & β".into()))
        );
        assert_eq!(incoming.proposals.skipped, 3);
        assert!(parse(data.into(), "AArch64").is_err());
    }

    #[test]
    fn external_entities_overflow_ambiguous_rows_and_deep_nesting_fail_closed() {
        for input in [
            r#"<!DOCTYPE PROGRAM SYSTEM "file:///never"><PROGRAM/>"#,
            r#"<!DOCTYPE PROGRAM [<!ENTITY x "abc">]><PROGRAM>&x;</PROGRAM>"#,
            "<PROGRAM><COMMENTS><COMMENT TYPE=\"pre\"><XML/></COMMENT></COMMENTS></PROGRAM>",
            r#"<PROGRAM><COMMENTS><COMMENT TYPE="pre" ADDRESS="1"><![CDATA[
              before <!DOCTYPE PROGRAM [<!ELEMENT PROGRAM ANY>]> after
            ]]></COMMENT></COMMENTS></PROGRAM>"#,
            r#"<PROGRAM xmlns:unused="urn:unexpected"><COMMENTS/></PROGRAM>"#,
            "<PROGRAM/><PROGRAM/>",
            "<PROJECT/>",
            "<PROGRAM><COMMENTS>",
        ] {
            assert!(parse(input.into(), "x86").is_err(), "{input}");
        }
        assert!(
            parse(
                format!(
                    "<PROGRAM>{}{}</PROGRAM>",
                    "<X>".repeat(MAX_DEPTH),
                    "</X>".repeat(MAX_DEPTH)
                ),
                "x86"
            )
            .is_err()
        );
        for invalid in [
            "+1000",
            "00000000000000000",
            "other:1000",
            "ram:0x",
            "100zz",
            "",
        ] {
            assert!(address(invalid).is_none());
        }
        let repeated = r#"<PROGRAM><COMMENTS><COMMENT TYPE="pre" ADDRESS="20">A</COMMENT><COMMENT TYPE="pre" ADDRESS="20">B</COMMENT></COMMENTS></PROGRAM>"#;
        let incoming = parse(repeated.into(), "x86").unwrap();
        assert_eq!(incoming.proposals.entries.values().flatten().count(), 0);
        assert_eq!(incoming.proposals.ambiguous, 1);
    }

    #[test]
    fn xml_budget_applies_to_a_single_event_without_truncating_the_document() {
        // Whitespace inside a start tag does not count toward attribute limits.
        let spaces = " ".repeat(MAX_EVENT_BYTES as usize);
        let bad = format!("<PROGRAM><COMMENTS{spaces}/></PROGRAM>");
        assert!(matches!(parse(bad, "x86"), Err(e) if e.contains("512 KiB")));

        // Many independently bounded events can span more than one window.
        let row = format!(r#"<X VALUE="{}"/>"#, "x".repeat(32 * 1024));
        let valid = format!(
            r#"<PROGRAM>{}<COMMENTS><COMMENT ADDRESS="1" TYPE="pre">xmlns:sample</COMMENT></COMMENTS></PROGRAM>"#,
            row.repeat(17)
        );
        let received = parse(valid, "x86").unwrap();
        assert_eq!(received.proposals.entries.len(), 1);
    }

    #[test]
    fn processor_identity_and_field_budgets_are_checked_before_review() {
        for (architecture, language) in [
            ("x86", "x86:LE:32:default:gcc"),
            ("x86-64", "x86:LE:64:default:windows"),
            ("AArch64", "AARCH64:LE:64:v8A:default"),
            (crate::architecture::RV32, "RISCV:LE:32:default:gcc"),
            (crate::architecture::RV64, "RISCV:LE:64:default:gcc"),
        ] {
            let document = format!(
                r#"<PROGRAM><PROCESSOR LANGUAGE_PROVIDER="{language}" ENDIAN="little"/></PROGRAM>"#
            );
            assert!(parse(document.clone(), architecture).is_ok());
            assert!(parse(document.replace("little", "big"), architecture).is_err());
            assert!(parse(document.replace(":LE:", ":BE:"), architecture).is_err());
        }
        let note = "é".repeat(crate::session::MAX_COMMENT_BYTES / 2);
        let document = format!(
            r#"<PROGRAM><COMMENTS><COMMENT TYPE="pre" ADDRESS="10">{note}<![CDATA[!]]></COMMENT></COMMENTS></PROGRAM>"#
        );
        assert!(parse(document, "x86").is_err());
        let invalid = format!(
            r#"<PROGRAM><SYMBOL_TABLE><SYMBOL ADDRESS="10" NAME="bad{}" PRIMARY="y" SOURCE_TYPE="USER_DEFINED"/></SYMBOL_TABLE></PROGRAM>"#,
            '\u{202e}'
        );
        assert!(parse(invalid, "x86").unwrap().proposals.entries.is_empty());
    }

    #[test]
    #[ignore = "needs a local Ghidra PROGRAM.DTD header and original test document"]
    fn official_export_header_accepts_original_comment_fixture() {
        let path =
            std::env::var_os("GHIDRA_RUST_TEST_GHIDRA_XML").expect("set Ghidra XML fixture path");
        let data = load(Path::new(&path), "x86-64", &"12".repeat(32)).unwrap();
        let item = data
            .proposals
            .entries
            .get(&(0x1000, Slot::Comment(CommentKind::Post)))
            .unwrap()
            .as_ref()
            .unwrap();
        assert_eq!(
            item.value,
            Field::Comment(CommentKind::Post, "finish & return".into())
        );
    }
}

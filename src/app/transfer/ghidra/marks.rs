//! Companion to scripts/ghidra/ExportAnalystMarks.java. Keep the two
//! export languages separate so arbitrary PROGRAM properties cannot become
//! annotations. The declared digest is a consistency check, not provenance.
use super::*;

pub(super) fn header(
    attrs: &[OwnedAttribute],
    architecture: &str,
    hash: &str,
) -> Result<String, String> {
    let digest = attribute(attrs, "SHA256").unwrap_or_default();
    if attrs.len() != 4
        || attribute(attrs, "VERSION") != Some("1")
        || attribute(attrs, "LANGUAGE_PROVIDER").is_none()
        || digest.len() != 64
        || !digest.bytes().all(|b| b.is_ascii_hexdigit())
        || !digest.eq_ignore_ascii_case(hash)
    {
        return Err("Expected version 1 selected marks for the open binary's SHA-256".into());
    }
    processor(attrs, architecture)?;
    let base = attribute(attrs, "IMAGE_BASE")
        .and_then(address)
        .ok_or("Invalid marks image base")?;
    Ok(format!(
        "Ghidra selection · declared SHA-256 matches · image base {base:#x}"
    ))
}

pub(super) fn field(
    kind: &str,
    attrs: &[OwnedAttribute],
    proposals: &mut Candidates,
) -> Result<(), String> {
    let invalid = "Invalid Ghidra selected mark";
    if attrs.len() != 2 {
        return Err(invalid.into());
    }
    let pc = attribute(attrs, "ADDRESS")
        .and_then(address)
        .ok_or(invalid)?;
    let value = attribute(attrs, "VALUE").ok_or(invalid)?;
    let field = match kind {
        "COLOR" => {
            let hex = value.strip_prefix('#').ok_or(invalid)?;
            if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid.into());
            }
            let [_, r, g, b] = u32::from_str_radix(hex, 16)
                .map_err(|_| invalid)?
                .to_be_bytes();
            Field::AddressColor([r, g, b])
        }
        "TAGS" => {
            let parts = value.split(',').take(crate::session::MAX_TAGS + 1);
            Field::Tags(parts.map(str::to_owned).collect())
        }
        _ => return Err(invalid.into()),
    };
    if !field.valid() {
        return Err(format!("Invalid selected {kind} at {pc:#x}"));
    }
    proposals.offer(None, Some(pc), field)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(body: &str) -> String {
        format!(
            r##"<GHIDRA_RUST_MARKS VERSION="1" SHA256="{}" LANGUAGE_PROVIDER="x86:LE:64:default" IMAGE_BASE="140000000">{body}</GHIDRA_RUST_MARKS>"##,
            "12".repeat(32)
        )
    }

    fn check(incoming: Incoming) {
        let entry = |slot| {
            &incoming.proposals.entries[&(0x140001000, slot)]
                .as_ref()
                .unwrap()
                .value
        };
        assert_eq!(incoming.proposals.entries.len(), 2);
        assert_eq!(
            entry(Slot::AddressColor),
            &Field::AddressColor([0x20, 0x30, 0x80])
        );
        assert_eq!(
            entry(Slot::Tags),
            &Field::Tags(vec!["Mark \"this\"".into(), "π & α".into()])
        );
    }

    #[test]
    fn selected_marks_require_matching_identity_and_explicit_scope() {
        let digest = "12".repeat(32);
        let fields = r##"<TAGS ADDRESS="140001000" VALUE="Mark &quot;this&quot;,π &amp; α"/><COLOR ADDRESS="140001000" VALUE="#203080"/>"##;
        let data = document(fields);
        check(parse_for_image(data.clone(), "x86-64", &digest).unwrap());
        assert!(parse_for_image(data.clone(), "x86-64", &"34".repeat(32)).is_err());
        assert!(parse_for_image(data.clone(), "x86", &digest).is_err());
        assert!(
            parse_for_image(
                data.replace("VERSION=\"1\"", "VERSION=\"2\""),
                "x86-64",
                &digest
            )
            .is_err()
        );
        let plain =
            parse_for_image(format!("<PROGRAM>{fields}</PROGRAM>"), "x86-64", &digest).unwrap();
        assert!(plain.proposals.entries.is_empty());
        for bad in [
            r##"<COLOR ADDRESS="1" VALUE="#ffffff00"/>"##,
            r##"<COLOR ADDRESS="1" VALUE="#+abcde"/>"##,
            r#"<TAGS ADDRESS="1" VALUE="a,a"/>"#,
            r#"<TAGS ADDRESS="1" VALUE="a,,b"/>"#,
            r#"<TAGS ADDRESS="1" VALUE="a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q"/>"#,
            r#"<TAGS ADDRESS="1" VALUE="a"><TAGS ADDRESS="2" VALUE="b"/></TAGS>"#,
            "<PROGRAM/>",
            "unexpected",
        ] {
            assert!(
                parse_for_image(document(bad), "x86-64", &digest).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    #[ignore = "needs original selected marks from the optional Ghidra script's writer"]
    fn optional_script_interoperates_with_the_review_parser() {
        let path = std::env::var_os("GHIDRA_RUST_TEST_GHIDRA_MARKS")
            .expect("set selected marks fixture path");
        check(load(Path::new(&path), "x86-64", &"12".repeat(32)).unwrap());
    }
}

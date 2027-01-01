use super::*;
use sha2::{Digest, Sha256};

pub(super) fn offset(value: &str) -> Result<i128, String> {
    let s = value.trim();
    let n = ghidra::address(s.strip_prefix(['+', '-']).unwrap_or(s))
        .ok_or("Expected a signed hex offset")?;
    Ok(if s.starts_with('-') {
        -i128::from(n)
    } else {
        i128::from(n)
    })
}
pub(super) struct Mapping {
    delta: i128,
    ranges: MappedRanges,
}
impl Mapping {
    pub(super) fn map(&self, pc: Option<u64>) -> Option<u64> {
        let n = u64::try_from(i128::from(pc?) + self.delta).ok()?;
        self.ranges.contains(n).then_some(n)
    }
}
fn regions(root: &Element) -> impl Iterator<Item = &Element> {
    root.all("MEMORY_MAP").flat_map(|m| m.all("MEMORY_SECTION"))
}

// Intersect original file offsets, never names, RVAs or virtual zero fill.
// An ambiguous file alias cannot establish a unique slide.
fn slide(root: &Element, target: &Target) -> Result<(i128, usize), String> {
    let mut sections = target
        .sections
        .iter()
        .filter(|s| s.file_size.min(s.size) > 0)
        .collect::<Vec<_>>();
    sections.sort_by_key(|s| s.file_offset);
    let mut end = 0;
    for s in &sections {
        if s.file_offset < end {
            return Err("Overlapping target file ranges".into());
        }
        end = s
            .file_offset
            .checked_add(s.file_size.min(s.size))
            .ok_or("Overflow in target mapping")?;
    }
    let mut delta = None;
    let mut count = 0;
    let mut probes = 0;
    for r in regions(root).filter(|r| r.attrs.contains_key("ORIGINAL_OFFSET")) {
        let start = r.num("ORIGINAL_OFFSET").ok_or("Invalid file offset")?;
        let end = start
            .checked_add(r.num("LENGTH").ok_or("Invalid length")?)
            .ok_or("Overflow in region")?;
        let addr = r.pc("START_ADDR").ok_or("Invalid region address")?;
        let i = sections.partition_point(|s| s.file_offset + s.size.min(s.file_size) <= start);
        for s in sections[i..].iter().take_while(|s| s.file_offset < end) {
            probes += 1;
            if probes > 65536 {
                return Err("Excessive mapping intersections".into());
            }
            let common = start.max(s.file_offset);
            let old = addr
                .checked_add(common - start)
                .ok_or("Source address overflow")?;
            let new = s
                .address
                .checked_add(common - s.file_offset)
                .ok_or("Target address overflow")?;
            let next = i128::from(new) - i128::from(old);
            if delta.replace(next).is_some_and(|d| d != next) {
                return Err("Original file ranges require conflicting shifts".into());
            }
            count += 1;
        }
    }
    Ok((delta.unwrap_or(0), count))
}

pub(super) fn inspect(
    data: String,
    t: &Target,
    v: &Version,
    stop: &AtomicBool,
) -> Result<Stage, String> {
    let digest = format!("{:x}", Sha256::digest(data.as_bytes()));
    let mut doc = Document::default();
    let input = ghidra::collect(data, &t.architecture, &t.hash, &mut doc, stop)?;
    let root = doc.root;
    let verified = root.attrs.contains_key("SHA256");
    if (verified && !root.get("SHA256").eq_ignore_ascii_case(&t.hash))
        || (!verified && root.attrs.contains_key("BRIDGE"))
    {
        return Err("Ghidra SHA-256 does not match the open image".into());
    }
    let mut abi = None;
    if let Some(target) = t.abi
        && root.all("PROCESSOR").next().is_some()
    {
        let language = root.one("PROCESSOR")?.get("LANGUAGE_PROVIDER");
        let compiler = root.get("COMPILER");
        let (lang, spec) = target.language().rsplit_once(':').unwrap();
        if !compiler.is_empty() && !compiler.eq_ignore_ascii_case(spec) {
            return Err("Compiler ABI mismatch".into());
        }
        if language.eq_ignore_ascii_case(target.language())
            || (!compiler.is_empty() && language.eq_ignore_ascii_case(lang))
        {
            abi = Some(target);
        } else if language.matches(':').count() >= 4 || root.attrs.contains_key("BRIDGE") {
            return Err("Language or ABI mismatch".into());
        }
    }
    if root.tag.is_empty()
        || (!root.attrs.contains_key("IMAGE_BASE")
            && !verified
            && root.children.iter().all(|n| {
                matches!(n.tag.as_str(), "PROCESSOR" | "FUNCTIONS")
                    && n.children.iter().all(|f| f.children.is_empty())
            }))
    {
        return Ok(Stage::Review(input));
    }
    let (shift, anchors) = if verified { slide(&root, t)? } else { (0, 0) };
    let delta = format!(
        "{}{:#x}",
        if shift < 0 { "-" } else { "" },
        shift.unsigned_abs()
    );
    Ok(Step::Map(Preview {
        root,
        input,
        digest,
        delta,
        verified,
        abi,
        anchors,
    })
    .stage(v))
}

impl Preview {
    pub(super) fn build(self, t: &Target, stop: &AtomicBool) -> Result<Plan, String> {
        let delta = offset(&self.delta)?;
        if self.anchors > 0 && delta != slide(&self.root, t)?.0 {
            return Err("Override contradicts original file offsets".into());
        }
        let map = Mapping {
            delta,
            ranges: MappedRanges::new(&t.sections)?,
        };
        let mut plan = Plan::default();
        let old = self.input.proposals;
        let mut out = Candidates {
            skipped: old.skipped,
            ambiguous: old.ambiguous,
            ..Default::default()
        };
        for row in old.entries.into_values().flatten() {
            out.offer(None, map.map(Some(row.address)), row.value)?;
        }
        let root = &self.root;
        for r in regions(root) {
            if !r.children.is_empty() || r.get("VOLATILE") == "y" || r.get("ARTIFICIAL") == "y" {
                plan.skip("Mapped alias, artificial or volatile region");
                continue;
            }
            let region = ReviewedRegion {
                name: r.get("NAME").into(),
                length: r.num("LENGTH").unwrap_or(0),
                permissions: r.get("PERMISSIONS").to_ascii_lowercase(),
            };
            let dest = map
                .map(r.pc("START_ADDR"))
                .filter(|pc| map.ranges.contains_span(*pc, region.length));
            if dest.is_none() || !region.valid() {
                plan.skip("Incomplete, unmapped or unsupported region");
                continue;
            }
            out.offer(None, dest, Field::Region(region))?;
        }
        let mut groups = BTreeMap::<u64, Option<Vec<AnalystReference>>>::new();
        for r in root.all("MARKUP").flat_map(|m| m.all("MEMORY_REFERENCE")) {
            if r.get("USER_DEFINED") != "y" {
                plan.skip("Reference without user evidence");
                continue;
            }
            let Some(from) = map.map(r.pc("ADDRESS")) else {
                plan.skip("Unmapped reference source");
                continue;
            };
            let group = groups.entry(from).or_insert_with(|| Some(Vec::new()));
            let entry = || {
                if r.attrs.contains_key("BASE_ADDRESS") {
                    return None;
                }
                Some(AnalystReference {
                    to: map.map(r.pc("TO_ADDRESS"))?,
                    operand: match r.get("OPERAND_INDEX") {
                        "" | "-1" => -1,
                        _ => r.num("OPERAND_INDEX")?.try_into().ok()?,
                    },
                    kind: r
                        .attrs
                        .get("TYPE")
                        .cloned()
                        .unwrap_or_else(|| "UNSPECIFIED".into()),
                    primary: matches!(r.get("PRIMARY"), "y" | "true"),
                })
            };
            if let Some(rows) = group
                && let Some(value) = entry().filter(AnalystReference::valid)
                && rows.len() < crate::session::MAX_ANALYST_REFS
                && !rows.iter().any(|r| {
                    r.operand == value.operand && (r.to == value.to || (r.primary && value.primary))
                })
            {
                rows.push(value);
            } else {
                *group = None;
            }
        }
        for (from, group) in groups {
            if let Some(mut rows) = group {
                rows.sort();
                out.offer(None, Some(from), Field::References(rows))?
            } else {
                plan.skip("Conflicting, excessive, invalid or unmapped reference group")
            }
        }
        for c in root.all("COLOR") {
            if let Some(hex) = c.get("VALUE").strip_prefix('#').filter(|s| s.len() == 6)
                && let Ok(n) = u32::from_str_radix(hex, 16)
            {
                let [_, r, g, b] = n.to_be_bytes();
                out.offer(
                    None,
                    map.map(c.pc("ADDRESS")),
                    Field::AddressColor([r, g, b]),
                )?;
            } else {
                plan.skip("Invalid address color")
            }
        }
        for f in root.all("FUNCTIONS").flat_map(|m| m.all("FUNCTION")) {
            let pc = map.map(f.pc("ENTRY_POINT"));
            for tag in f.all("TAGS") {
                out.offer(
                    None,
                    pc,
                    Field::Tags(
                        tag.get("VALUE")
                            .split(',')
                            .take(crate::session::MAX_TAGS + 1)
                            .map(String::from)
                            .collect(),
                    ),
                )?;
            }
        }
        fn skipped(n: &Element, p: &mut Plan) {
            if n.tag == "SKIPPED" {
                p.skip(n.get("REASON"))
            }
            for child in &n.children {
                skipped(child, p)
            }
        }
        skipped(root, &mut plan);
        if stop.load(Ordering::Relaxed) {
            return Err("Migration canceled".into());
        }
        if root.all("DATATYPES").any(|n| !n.children.is_empty()) {
            if let Some(abi) = self.abi {
                match types::catalog(root, abi, self.digest, stop, &mut plan) {
                    Ok(c) => plan.catalog = Some(c),
                    Err(e) => plan.skip(&format!("Type library rejected · {e}")),
                }
            } else {
                plan.skip("Type library requires an exact language and compiler")
            }
        }
        plan.definitions = types::Definitions::new(root, plan.catalog.as_ref())?;
        variables::collect(root, &map, self.verified && self.abi.is_some(), &mut plan)?;
        if out.skipped > 0 {
            plan.skips
                .insert("Invalid or unmapped annotation".into(), out.skipped);
        }
        if out.ambiguous > 0 {
            plan.skips
                .insert("Conflicting source values".into(), out.ambiguous);
        }
        if out.entries.values().any(Option::is_some) {
            plan.notes = Some(Incoming {
                origin: format!("{} · shift {}", self.input.origin, self.delta),
                proposals: out,
            });
        }
        Ok(plan)
    }
}

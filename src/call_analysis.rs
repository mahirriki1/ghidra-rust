//! Validation and indexed navigation of bounded worker reference evidence.
use std::collections::BTreeMap;

use crate::model::*;

impl AnalysisProgress {
    pub fn validate_after(&self, previous: Option<&Self>) -> Result<(), String> {
        if self.functions_examined > MAX_ANALYSIS_FUNCTIONS
            || self.decode_attempts > MAX_ANALYSIS_INSTRUCTIONS
            || (self.stage == AnalysisStage::Seeds
                && (self.functions_examined != 0 || self.decode_attempts != 0))
            || previous.is_some_and(|old| {
                self.stage < old.stage
                    || self.functions_examined < old.functions_examined
                    || self.decode_attempts < old.decode_attempts
            })
        {
            return Err("Invalid analysis progress bounds or ordering".into());
        }
        Ok(())
    }

    /// The desktop's acceptance rule for the `count`th (1-based) progress
    /// event of one discovery request: it starts at `Seeds`, stays within the
    /// per-request event budget, and never regresses.
    pub fn validate_event(&self, count: usize, previous: Option<&Self>) -> Result<(), String> {
        if (count == 1 && self.stage != AnalysisStage::Seeds) || count > MAX_ANALYSIS_FUNCTIONS + 3
        {
            return Err("Invalid analysis progress sequence".into());
        }
        self.validate_after(previous)
    }
}

impl CallAnalysis {
    /// A discovery reply's totals must equal its final `Publish` progress.
    pub fn validate_final(&self, last: Option<&AnalysisProgress>) -> Result<(), String> {
        match last {
            Some(last)
                if last.stage == AnalysisStage::Publish
                    && last.functions_examined == self.functions_examined
                    && last.decode_attempts == self.decode_attempts =>
            {
                Ok(())
            }
            _ => Err("Call analysis did not match its final progress".into()),
        }
    }
}

/// An aligned instruction start inside a file-backed executable section, using
/// indexed checked lookups. Discovery seed admission uses the same rule.
pub fn code_address(info: &BinaryInfo, address: u64) -> bool {
    code_address_in_sections(&info.sections, &info.architecture, address)
}

pub(crate) fn code_address_in_sections(
    sections: &[crate::model::SectionInfo],
    architecture: &str,
    address: u64,
) -> bool {
    let Some((_, alignment)) = crate::architecture::properties(architecture) else {
        return false;
    };
    crate::architecture::section_at(sections, address).is_some_and(|section| {
        let alignment = match section.arm_mode {
            Some(mode) if crate::architecture::is_arm(architecture) => mode.alignment(),
            None if !crate::architecture::is_arm(architecture) => alignment,
            _ => return false,
        };
        section.executable && address.is_multiple_of(alignment) && section.backs(address, alignment)
    })
}

/// A worker function inventory as reference evidence owners. `data` adds the
/// data-analysis instruction checks applied when a reply carries data or
/// address evidence.
pub fn validate_inventory(
    info: &BinaryInfo,
    functions: &[FunctionInfo],
    data: bool,
) -> Result<(), String> {
    if functions.len() > MAX_FUNCTIONS {
        return Err("Call analysis exceeds its work or result bounds".into());
    }
    validate_functions(functions, MAX_FUNCTION_NAME_BYTES, true)?;
    // Both lists are ordered. Walk the validated, non-overlapping sections
    // once. Let the same predicate as individual references decide which
    // alignment and complete file-backed span the selected section needs.
    let mut sections = info.sections.iter().peekable();
    let mut current: &[SectionInfo] = &[];
    for function in functions {
        while let Some(section) = sections.next_if(|s| s.address <= function.address) {
            current = std::slice::from_ref(section);
        }
        if !code_address_in_sections(current, &info.architecture, function.address) {
            return Err("Invalid analysis function inventory".into());
        }
    }
    if data {
        crate::data_analysis::validate_inventory(info, functions)?;
    }
    Ok(())
}

impl CallAnalysis {
    pub fn validate(&self, info: &BinaryInfo, functions: &[FunctionInfo]) -> Result<(), String> {
        validate_inventory(info, functions, self.instruction_evidence())?;
        self.validate_evidence(info, functions)
    }

    /// Bounds and ownership of this reply's evidence, for `functions` already
    /// accepted by [`validate_inventory`] with at least the same strictness.
    pub fn validate_evidence(
        &self,
        info: &BinaryInfo,
        functions: &[FunctionInfo],
    ) -> Result<(), String> {
        if !self.work_within(1)
            || self.failed_functions > self.functions_examined
            || functions.len() > MAX_FUNCTIONS
        {
            return Err("Call analysis exceeds its work or result bounds".into());
        }
        self.validate_references(info, |caller| {
            functions
                .binary_search_by_key(&caller, |f| f.address)
                .is_ok()
        })?;
        if let Some(data) = &self.data {
            data.validate_evidence(info, functions, self.decode_attempts)?;
        }
        if let Some(addresses) = &self.addresses {
            addresses.validate_evidence(info, functions, self.decode_attempts)?;
        }
        Ok(())
    }

    /// Whether evidence owners need the data-analysis instruction checks.
    pub(crate) fn instruction_evidence(&self) -> bool {
        self.data.is_some() || self.addresses.is_some()
    }

    /// Accounting consistent with `batches` committed worker replies; one batch
    /// is a single reply. Counters add across batches while evidence is merged.
    /// Failures are checked by callers: interrupted seeds fail unexamined.
    pub(crate) fn work_within(&self, batches: usize) -> bool {
        let scaled = |limit: usize| batches.saturating_mul(limit);
        let calls = self
            .references
            .len()
            .checked_add(self.unresolved_calls)
            .and_then(|count| count.checked_add(self.skipped_fallthrough_calls));
        !(self.functions_examined > scaled(MAX_ANALYSIS_FUNCTIONS)
            || self.decode_attempts > scaled(MAX_ANALYSIS_INSTRUCTIONS)
            || self.references.len() > MAX_CALL_REFERENCES
            || calls.is_none_or(|calls| {
                calls > scaled(MAX_CALL_REFERENCES) || calls > self.decode_attempts
            }))
    }

    /// Address, owner, ordering, and duplicate checks shared by worker replies
    /// and saved discovery snapshots; work bounds are checked by each caller.
    pub(crate) fn validate_references(
        &self,
        info: &BinaryInfo,
        owned: impl Fn(u64) -> bool,
    ) -> Result<(), String> {
        let valid = |address| code_address(info, address);
        for (index, reference) in self.references.iter().enumerate() {
            if !valid(reference.caller)
                || !valid(reference.address)
                || !valid(reference.target)
                || !owned(reference.caller)
                || (index > 0 && self.references[index - 1] >= *reference)
            {
                return Err("Invalid call evidence addresses, ordering, or duplicates".into());
            }
        }
        Ok(())
    }
}

/// Constructed once on result adoption. Frames visit only visible reference rows.
/// Derived desktop reference index. Public for the opt-in integration profiler
/// to measure the same construction as the GUI, after validating its evidence.
#[doc(hidden)]
pub struct CallIndex {
    pub report: PublishedReport,
    pub incoming: BTreeMap<u64, Vec<usize>>,
    pub outgoing: BTreeMap<u64, Vec<usize>>,
    pub data_incoming: BTreeMap<u64, Vec<usize>>,
    pub data_outgoing: BTreeMap<u64, Vec<usize>>,
    /// Address-taking evidence by exact target and by owning function.
    pub address_incoming: BTreeMap<u64, Vec<usize>>,
    pub address_outgoing: BTreeMap<u64, Vec<usize>>,
}

/// Borrowable report in the one immutable discovery publication. Both project
/// saves and every incoming/outgoing index retain the same evidence allocation.
pub struct PublishedReport(std::sync::Arc<crate::discovery::DiscoverySnapshot>);
impl std::ops::Deref for PublishedReport {
    type Target = CallAnalysis;
    fn deref(&self) -> &CallAnalysis {
        &self.0.report
    }
}

/// Preserve report order within each bucket, including discontiguous runs of
/// references to one target. The common ordered case can size each bucket
/// exactly and bulk-build the B-tree from sorted keys.
fn reference_rows<T>(refs: &[T], key: impl Fn(&T) -> u64) -> BTreeMap<u64, Vec<usize>> {
    if refs.is_sorted_by_key(&key) {
        let mut start = 0;
        return refs
            .chunk_by(|a, b| key(a) == key(b))
            .map(|group| {
                let rows = start..start + group.len();
                start = rows.end;
                (key(&group[0]), rows.collect())
            })
            .collect();
    }
    let mut buckets = BTreeMap::new();
    for (index, reference) in refs.iter().enumerate() {
        buckets
            .entry(key(reference))
            .or_insert_with(|| Vec::with_capacity(1))
            .push(index);
    }
    buckets
}

impl CallIndex {
    pub fn new(report: CallAnalysis) -> Self {
        Self::from_snapshot(std::sync::Arc::new(crate::discovery::DiscoverySnapshot {
            fingerprint: crate::discovery::DISCOVERY_FINGERPRINT.into(),
            pending: vec![],
            done: vec![],
            limited: vec![],
            failed: vec![],
            batches: 0,
            capped: false,
            report,
        }))
    }

    pub fn snapshot(&self) -> &std::sync::Arc<crate::discovery::DiscoverySnapshot> {
        &self.report.0
    }

    pub fn function_status(&self, address: u64) -> Option<crate::discovery::Status> {
        self.snapshot().status(address)
    }

    pub fn outgoing_references(&self, function: u64) -> impl Iterator<Item = &CallReference> {
        self.outgoing
            .get(&function)
            .into_iter()
            .flatten()
            .map(|&row| &self.report.references[row])
    }

    pub fn from_snapshot(snapshot: std::sync::Arc<crate::discovery::DiscoverySnapshot>) -> Self {
        let report = PublishedReport(snapshot);
        let incoming = reference_rows(&report.references, |r| r.target);
        let outgoing = reference_rows(&report.references, |r| r.caller);
        let (data_incoming, data_outgoing) = report
            .data
            .as_ref()
            .map(|data| {
                (
                    reference_rows(&data.references, |r| r.target),
                    reference_rows(&data.references, |r| r.function),
                )
            })
            .unwrap_or_default();
        let (address_incoming, address_outgoing) = report
            .addresses
            .as_ref()
            .map(|addresses| {
                (
                    reference_rows(&addresses.references, |r| r.target),
                    reference_rows(&addresses.references, |r| r.function),
                )
            })
            .unwrap_or_default();
        Self {
            report,
            incoming,
            outgoing,
            data_incoming,
            data_outgoing,
            address_incoming,
            address_outgoing,
        }
    }
}

impl crate::result_store::Retained for CallIndex {
    fn retained_bytes(&self) -> Option<usize> {
        let mut bytes = crate::result_store::Bytes::of::<Self>();
        for index in [
            &self.incoming,
            &self.outgoing,
            &self.data_incoming,
            &self.data_outgoing,
            &self.address_incoming,
            &self.address_outgoing,
        ] {
            // Conservative upper bound per B-tree entry, including node slack.
            bytes = bytes.slots::<[u8; 512]>(index.len());
            for rows in index.values() {
                bytes = bytes.slots::<usize>(rows.capacity());
            }
        }
        bytes.total()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (BinaryInfo, CallAnalysis) {
        let info = BinaryInfo {
            loader: Default::default(),
            path: "fixture".into(),
            architecture: "AArch64".into(),
            format: "ELF".into(),
            entry: 0x1000,
            file_len: 256,
            sha256: "a".repeat(64),
            source_identity: None,
            sections: vec![SectionInfo {
                arm_mode: None,
                name: ".text".into(),
                address: 0x1000,
                size: 256,
                file_offset: 0,
                file_size: 256,
                executable: true,
            }],
            functions: vec![
                FunctionInfo {
                    address: 0x1000,
                    name: "caller".into(),
                },
                FunctionInfo {
                    address: 0x1040,
                    name: "callee".into(),
                },
            ],
            functions_truncated: false,
            warnings: vec![],
        };
        let report = CallAnalysis {
            references: vec![CallReference {
                caller: 0x1000,
                address: 0x1004,
                target: 0x1040,
            }],
            functions_examined: 2,
            decode_attempts: 4,
            ..Default::default()
        };
        (info, report)
    }

    #[test]
    fn call_only_inventory_uses_the_mode_and_backing_of_each_arm_region() {
        let (mut info, _) = fixture();
        info.architecture = crate::architecture::ARM.into();
        info.sections[0].arm_mode = Some(ArmMode::Arm);
        info.sections[0].size = 8;
        info.sections[0].file_size = 6;
        info.sections.push(SectionInfo {
            arm_mode: Some(ArmMode::Thumb),
            address: 0x1008,
            size: 4,
            file_size: 4,
            file_offset: 8,
            name: ".thumb".into(),
            executable: true,
        });
        // Neither the global 2-byte minimum alignment nor the in-memory
        // size proves that an entire A32 instruction is present on disk.
        info.functions[1].address = 0x100a;
        validate_inventory(&info, &info.functions, false).unwrap();
        for invalid in [0x1002, 0x1004] {
            info.functions[0].address = invalid;
            assert!(validate_inventory(&info, &info.functions, false).is_err());
        }
    }

    #[test]
    fn rejects_unmapped_unaligned_duplicate_or_inconsistent_call_evidence() {
        let (info, report) = fixture();
        report.validate(&info, &info.functions).unwrap();
        for reference in [
            CallReference {
                caller: 0x1000,
                address: 0x1002,
                target: 0x1040,
            },
            CallReference {
                caller: 0x1000,
                address: 0x1004,
                target: 0x1100,
            },
            CallReference {
                caller: 0x1020,
                address: 0x1004,
                target: 0x1040,
            },
        ] {
            let mut invalid = report.clone();
            invalid.references[0] = reference;
            assert!(invalid.validate(&info, &info.functions).is_err());
        }
        let mut duplicate = report.clone();
        duplicate.references.push(duplicate.references[0].clone());
        assert!(duplicate.validate(&info, &info.functions).is_err());
        let mut overflow = report.clone();
        overflow.unresolved_calls = usize::MAX;
        assert!(overflow.validate(&info, &info.functions).is_err());
        let mut too_little_work = report.clone();
        too_little_work.decode_attempts = 0;
        assert!(too_little_work.validate(&info, &info.functions).is_err());
        let mut invalid = info.clone();
        invalid.sections[0].file_size = 6;
        assert!(report.validate(&invalid, &invalid.functions).is_err());
        invalid = info.clone();
        invalid.functions.reverse();
        assert!(report.validate(&invalid, &invalid.functions).is_err());
    }

    #[test]
    fn inventory_without_data_still_needs_complete_code_in_each_section() {
        let (mut info, _) = fixture();
        let mut next = info.sections[0].clone();
        next.address = 0x1200;
        next.file_offset = info.file_len;
        next.file_size = 6;
        info.file_len += next.file_size;
        info.sections.push(next);
        let mut functions = info.functions.clone();
        functions[1].address = 0x1200;
        validate_inventory(&info, &functions, false).unwrap();
        for address in [0x1100, 0x11fc, 0x1202, 0x1204, 0x1300] {
            functions[1].address = address;
            assert!(validate_inventory(&info, &functions, false).is_err());
        }
        functions[1].address = 0x1200;
        info.sections[1].executable = false;
        assert!(validate_inventory(&info, &functions, false).is_err());
    }

    #[test]
    fn separate_runs_to_one_target_remain_in_call_site_order() {
        let (info, mut report) = fixture();
        report.references.extend([
            CallReference {
                caller: 0x1000,
                address: 0x1008,
                target: 0x1000,
            },
            CallReference {
                caller: 0x1040,
                address: 0x1044,
                target: 0x1040,
            },
        ]);
        report.validate(&info, &info.functions).unwrap();
        let index = CallIndex::new(report);
        assert_eq!(index.incoming[&0x1040], [0, 2]);
        assert_eq!(index.outgoing[&0x1000], [0, 1]);
    }

    #[test]
    fn indexes_distinct_call_sites_for_both_navigation_directions() {
        let (info, mut report) = fixture();
        report.references.push(CallReference {
            caller: 0x1000,
            address: 0x1008,
            target: 0x1040,
        });
        report.validate(&info, &info.functions).unwrap();
        let index = CallIndex::new(report);
        assert_eq!(index.incoming[&0x1040], vec![0, 1]);
        assert_eq!(index.outgoing[&0x1000], vec![0, 1]);
        assert!(!index.incoming.contains_key(&0x1000));
    }

    #[test]
    fn data_indexes_keep_access_kind_and_exact_start_separate_from_calls() {
        let (info, mut report) = fixture();
        report.data = Some(DataAnalysis {
            references: vec![
                DataReference {
                    function: 0x1000,
                    address: 0x1004,
                    target: 0x1080,
                    size: 4,
                    access: DataAccess::Read,
                    provenance: DataProvenance::InstructionLocal,
                },
                DataReference {
                    function: 0x1000,
                    address: 0x1004,
                    target: 0x1080,
                    size: 4,
                    access: DataAccess::Write,
                    provenance: DataProvenance::InstructionLocal,
                },
                DataReference {
                    function: 0x1040,
                    address: 0x1044,
                    target: 0x1082,
                    size: 2,
                    access: DataAccess::Read,
                    provenance: DataProvenance::InstructionLocal,
                },
            ],
            operations_charged: 3,
            accesses_examined: 3,
            ..Default::default()
        });
        report.validate(&info, &info.functions).unwrap();
        let index = CallIndex::new(report);
        assert_eq!(index.data_incoming[&0x1080], vec![0, 1]);
        assert_eq!(index.data_incoming[&0x1082], vec![2]);
        assert!(!index.data_incoming.contains_key(&0x1081));
        assert_eq!(index.data_outgoing[&0x1000], vec![0, 1]);
        assert_eq!(index.data_outgoing[&0x1040], vec![2]);
        assert_eq!(index.incoming[&0x1040], vec![0]);
    }
}

// Only index allocations: the shared snapshot is charged separately, once.

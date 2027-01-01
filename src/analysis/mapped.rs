//! Sparse immutable mappings for inputs without a native engine container.
//! Install the same map in the translator and the architecture's data reader.
use super::*;
use crate::architecture::{Target, section_at};
use crate::loader::Loader;
use ghidra_decompiler::{error::Error, loadimage::LoadImage, sleigh::Sleigh};

pub(super) fn raw(
    path: &Path,
    bytes: &[u8],
    loader: &Loader,
) -> Result<(BinaryInfo, Target, Option<MachoLegacySections>), String> {
    let (target, entry, sections) = loader.raw_layout(bytes.len() as u64)?;
    Ok((BinaryInfo {
        path: path.to_string_lossy().into_owned(),
        loader: loader.clone(),
        architecture: target.name.into(),
        format: "Raw".into(),
        entry,
        sections,
        file_len: bytes.len() as u64,
        sha256: format!("{:x}", Sha256::digest(bytes)),
        source_identity: None,
        functions: Vec::new(),
        functions_truncated: false,
        warnings: vec!["Explicit firmware map. The selected processor uses its ELF compiler convention. Unmapped gaps have no bytes or code.".into()],
    }, target, None))
}

struct Sparse {
    data: Arc<[u8]>,
    sections: Arc<[SectionInfo]>,
    read_ahead: bool,
}

impl LoadImage for Sparse {
    fn get_file_name(&self) -> &str {
        "mapped input"
    }

    fn load_fill(&self, mut out: &mut [u8], address: &Address) -> Result<(), Error> {
        let mut pc = address.get_offset();
        let mut first = true;
        while !out.is_empty() {
            let Some(section) = section_at(&self.sections, pc) else {
                if self.read_ahead && !first {
                    // SLEIGH fetches a whole window at a time. The translator
                    // guard checks the actual instruction length against the map.
                    out.fill(0);
                    break;
                }
                return Err(Error::DataUnavail(format!("Unmapped address {pc:#x}")));
            };
            let offset = pc - section.address;
            let count = (section.size - offset).min(out.len() as u64) as usize;
            let backed = section.file_size.saturating_sub(offset).min(count as u64) as usize;
            if backed > 0 {
                let source = section
                    .file_offset
                    .checked_add(offset)
                    .and_then(|i| usize::try_from(i).ok())
                    .and_then(|i| self.data.get(i..i.checked_add(backed)?))
                    .ok_or_else(|| Error::DataUnavail("File mapping overflow".into()))?;
                out[..backed].copy_from_slice(source);
            }
            out[backed..count].fill(0);
            out = &mut out[count..];
            pc = pc
                .checked_add(count as u64)
                .ok_or_else(|| Error::DataUnavail("Address overflow".into()))?;
            first = false;
        }
        Ok(())
    }

    fn get_arch_type(&self) -> String {
        "mapped".into()
    }

    // This image is published only after architecture initialization.
    // The VMA is immutable for the lifetime of the worker.
    fn adjust_vma(&mut self, _adjust: i64) {}
}

pub(super) fn program(data: Vec<u8>, info: &BinaryInfo, target: Target) -> Result<Program, String> {
    // Initialize the pinned language, compiler and symbol table, without
    // exposing untrusted bytes under a fictitious contiguous mapping.
    let mut program =
        Program::from_raw_bytes(Vec::new(), target.language, info.entry).map_err(engine_error)?;
    let arch = program.architecture();
    let original = arch.translator().map_err(engine_error)?;
    let sleigh = original
        .as_sleigh()
        .ok_or("The engine does not expose a SLEIGH translator for this processor")?;
    let data: Arc<[u8]> = data.into();
    let sections: Arc<[SectionInfo]> = info.sections.clone().into();
    let image = |read_ahead| {
        Arc::new(Sparse {
            data: data.clone(),
            sections: sections.clone(),
            read_ahead,
        })
    };
    let translator = Sleigh::from_base(
        image(true),
        sleigh.context_database().clone(),
        sleigh.base().clone(),
    );
    // The builder has registered context variables already. Preserve the
    // initialized, still empty parser caches without re-registering them.
    translator.restore_state(sleigh.save_state());
    arch.translate = Some(Arc::new(translator));
    arch.loader = Some(image(false));
    Ok(program)
}

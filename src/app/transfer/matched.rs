//! Form field proposals for exactly one reviewed pair. The graph matcher
//! supplies the canonical instruction correspondence, never a guessed delta.
use super::*;

fn instruction(graph: &PreparedGraph, pc: u64) -> Result<&Instruction, String> {
    let listing = graph.listing();
    listing
        .position(pc)
        .and_then(|row| listing.get(row))
        .ok_or_else(|| STALE.into())
}

fn describe(insn: &Instruction) -> String {
    format!(
        "{:#x}  {}  {} {}",
        insn.address,
        hex(&insn.bytes),
        theme::display_label(&crop(&insn.mnemonic, 32)),
        theme::display_label(&crop(&insn.operands, 88))
    )
}

impl DesktopApp {
    pub(in crate::app) fn review_structure(
        &mut self,
        ids: [u64; 2],
        side: usize,
        graphs: [Shared<PreparedGraph>; 2],
        sites: &[[u64; 2]],
        ctx: &egui::Context,
    ) -> Result<(), String> {
        self.program_switchable()?;
        if side > 1 || ids[0] == ids[1] {
            return Err(STALE.into());
        }
        let from = 1 - side;
        let source = self.program_by_id(ids[from]).ok_or(STALE)?;
        let target = self.program_by_id(ids[side]).ok_or(STALE)?;
        let binding = Binding {
            target: Version::read(self, ids[side]).ok_or(STALE)?,
            source: Some(Version::read(self, ids[from]).ok_or(STALE)?),
        };
        let mut proposals = Candidates::default();
        let source_entry = graphs[from].address();
        let target_entry = graphs[side].address();
        for pcs in sites {
            let pc = pcs[from];
            let dest = pcs[side];
            let Some(note) = source.note_at(pc) else {
                continue;
            };
            let left = instruction(&graphs[from], pc)?;
            let right = instruction(&graphs[side], dest)?;
            let evidence = Arc::new(Evidence {
                pc,
                changed: left.bytes != right.bytes,
                original: describe(left),
                destination: describe(right),
            });
            let entry = pc == source_entry && dest == target_entry;
            let other_entry = source
                .info
                .as_ref()
                .is_some_and(|i| function_at(&i.functions, pc).is_some())
                || target
                    .info
                    .as_ref()
                    .is_some_and(|i| function_at(&i.functions, dest).is_some());
            for slot in [
                Slot::Label,
                Slot::Bookmark,
                Slot::Tags,
                Slot::AddressColor,
                Slot::FunctionColor,
            ]
            .into_iter()
            .chain(CommentKind::EDITABLE.map(Slot::Comment))
            {
                let Some(value) = slot.read(note) else {
                    continue;
                };
                if !entry && (slot.function_only() || (slot == Slot::Label && other_entry)) {
                    proposals.skipped += 1;
                    continue;
                }
                proposals.offer(Some(evidence.clone()), Some(dest), value)?;
            }
        }
        let origin = format!(
            "{} · {source_entry:#x} → {} · {target_entry:#x}",
            source.program_label(),
            target.program_label()
        );
        let review = Review::new(target, binding, Incoming { origin, proposals })?;
        self.activate_program(ids[side], ctx);
        if !review.binding.current(self) {
            return Err(STALE.into());
        }
        self.transfer = Some(review);
        Ok(())
    }
}

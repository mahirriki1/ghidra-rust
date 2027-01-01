//! Structured prototype drafts. Only a matching, checked preview enables Apply.
use crate::{
    app::TypePicker,
    signatures::{
        self, ArgumentMode, ArgumentRegister, CallingConvention, FunctionSignature, SignatureBase,
        SignatureParameter, SignatureType, StoragePlan,
    },
    type_store::{Abi, Ty, TypeRef, TypeStore, history::ProjectTypes},
};
use eframe::egui::{self, ComboBox, RichText, ScrollArea, TextEdit};
use std::sync::mpsc;

pub(crate) struct SignatureEditor {
    pub function: u64,
    pub generation: u64,
    pub revision: u64,
    pub selection: u64,
    pub name: String,
    pub abi: Abi,
    pub convention: CallingConvention,
    pub variadic: bool,
    pub return_type: Option<SignatureType>,
    pub parameters: Vec<DraftParameter>,
    pub notes: Vec<String>,
    pub error: Option<String>,
    pub has_override: bool,
    pub preview: Preview,
}

pub(crate) struct DraftParameter {
    pub register: Option<ArgumentRegister>,
    pub name: String,
    pub ty: Option<SignatureType>,
}

pub(crate) enum SignatureAction {
    Apply(FunctionSignature),
    Remove,
    Cancel,
}

type Checked = Result<StoragePlan, String>;

/// One outstanding layout pass at most. Intermediate edits are coalesced
/// and results are keyed by the complete draft in this immutable revision.
pub(crate) struct Preview {
    running: Option<(FunctionSignature, mpsc::Receiver<Checked>)>,
    ready: Option<(FunctionSignature, Checked)>,
    row_epoch: u64,
}

impl Default for Preview {
    fn default() -> Self {
        Self {
            running: None,
            ready: None,
            row_epoch: crate::app::next_draft_id(),
        }
    }
}

impl Preview {
    fn for_draft(&self, draft: &FunctionSignature) -> Option<&Checked> {
        self.ready
            .as_ref()
            .filter(|(key, _)| key == draft)
            .map(|(_, result)| result)
    }

    fn update(
        &mut self,
        draft: &FunctionSignature,
        abi: Abi,
        types: &ProjectTypes,
        ctx: &egui::Context,
    ) {
        if let Some((key, receiver)) = self.running.take() {
            match receiver.try_recv() {
                Ok(result) => self.ready = Some((key, result)),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.ready = Some((key, Err("Storage calculation stopped".into())))
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.running = Some((key, receiver));
                    return;
                }
            }
        }
        if self.for_draft(draft).is_some() {
            return;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let input = draft.clone();
        let types = types.clone();
        let ctx = ctx.clone();
        let job = std::thread::Builder::new()
            .name("signature-layout".into())
            .spawn(move || {
                let _ = tx.send(StoragePlan::for_signature(&input, &types, abi));
                ctx.request_repaint();
            });
        match job {
            Ok(_) => self.running = Some((draft.clone(), rx)),
            Err(e) => {
                self.ready = Some((
                    draft.clone(),
                    Err(format!("Cannot calculate ABI storage: {e}")),
                ))
            }
        }
    }
}

impl SignatureEditor {
    pub fn show(&mut self, ctx: &egui::Context, types: &ProjectTypes) -> Option<SignatureAction> {
        let mut action = None;
        let modal = egui::Modal::new(egui::Id::unique("function-signature-editor")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 48.0).clamp(520.0, 740.0));
            ui.heading("Edit function signature");
            ui.horizontal(|ui| {
                ui.add(egui::Label::new(RichText::new(format!("{} · {:#x}", self.name, self.function)).monospace()).truncate());
                if !self.notes.is_empty() {
                    crate::theme::warning_menu(ui, self.notes.len(), |ui| {
                        ui.set_max_width(420.0);
                        ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
                            for note in &self.notes {
                                ui.add(egui::Label::new(RichText::new(note).color(crate::theme::WARNING)).wrap());
                            }
                        });
                    }).response.on_hover_text("Signature warnings");
                }
            });
            let before = self.signature(types);
            ui.horizontal_wrapped(|ui| {
                ui.label(abi_label(self.abi));
                ComboBox::from_id_salt("convention")
                    .selected_text(self.convention.label())
                    .width(156.0)
                    .show_ui(ui, |ui| {
                        for &choice in CallingConvention::choices(self.abi) {
                            ui.selectable_value(&mut self.convention, choice, choice.label());
                        }
                    }).response.on_hover_text("Calling convention and argument storage for this function and its direct callers.");
                if !types.store().is_empty() {
                    let picker = TypePicker {
                        text: "Use definition…".into(),
                        width: 174.0,
                        base: None,
                        definitions_only: true,
                    };
                    if let Some(TypeRef::User(id)) = picker.show(ui, types.store(), None) {
                        match FunctionSignature::from_definition(self.function, types, self.abi, id) {
                            Ok(sig) => {
                                self.convention = sig.convention;
                                self.variadic=sig.arguments==ArgumentMode::Variadic;
                                self.return_type = Some(sig.return_type);
                                self.parameters = sig.parameters.into_iter()
                                    .map(|p| DraftParameter { register:None,name: p.name, ty: Some(p.ty) }).collect();
                                self.preview.row_epoch = crate::app::next_draft_id();
                                self.error = None;
                            }
                            Err(error) => self.error = Some(error),
                        }
                    }
                }
            });
            let registers=ArgumentRegister::choices(self.abi,self.convention);
            if matches!(self.abi, Abi::Riscv32D | Abi::Riscv64D) || !registers.is_empty() || self.variadic || self.parameters.iter().any(|p|p.register.is_some()) {
                ui.horizontal_wrapped(|ui|{
                    ui.checkbox(&mut self.variadic,"Variadic (…)").on_hover_text("Describe fixed parameters only. x86-64 prefixes accept integers or pointers.");
                    if ui.small_button("Reset argument storage").clicked() {
                        for p in &mut self.parameters {p.register=None;}
                    }
                });
            }
            // Display only the matching revision. A type or ordering change
            // immediately disables Apply until the new layout is available.
            let plan = before.as_ref().ok().and_then(|s| self.preview.for_draft(s)).and_then(|r| r.as_ref().ok());
            ui.separator();
            ui.push_id("return", |ui| ui.horizontal(|ui| {
                ui.add_sized([136.0, crate::theme::ROW_HEIGHT], egui::Label::new("Return"));
                type_selector(ui, &mut self.return_type, types.store());
                storage(ui, plan.map(StoragePlan::return_storage));
            }));
            let mut remove = None;
            let mut swap = None;
            let width = ui.available_width();
            let height = (ctx.content_rect().height() - 275.0).clamp(75.0, 350.0);
            let rows = (self.function, self.generation, self.revision, self.preview.row_epoch);
            ScrollArea::both().max_height(height).show(ui, |ui| {
                ui.set_min_width(width.min(660.0) - 16.0);
                if self.parameters.is_empty() {
                    ui.weak("No parameters (void)");
                }
                let count = self.parameters.len();
                for (index, parameter) in self.parameters.iter_mut().enumerate() {
                    ui.push_id((rows, index), |ui| ui.horizontal(|ui| {
                        ui.add_sized([20.0, crate::theme::ROW_HEIGHT], egui::Label::new((index + 1).to_string()));
                        ui.add(TextEdit::singleline(&mut parameter.name)
                            .desired_width(100.0)
                            .char_limit(crate::semantic::MAX_LOCAL_NAME));
                        type_selector(ui, &mut parameter.ty, types.store());
                        if ui.add_enabled(index > 0, egui::Button::new("↑")).on_hover_text("Move up").clicked() {
                            swap = Some((index, index - 1));
                        }
                        if ui.add_enabled(index + 1 < count, egui::Button::new("↓")).on_hover_text("Move down").clicked() {
                            swap = Some((index, index + 1));
                        }
                        if ui.small_button("×").on_hover_text("Remove parameter").clicked() {
                            remove = Some(index);
                        }
                        if !registers.is_empty() || parameter.register.is_some() {
                            ComboBox::from_id_salt("register")
                                .selected_text(parameter.register.map_or("ABI",ArgumentRegister::name))
                                .width(62.0).show_ui(ui,|ui|{
                                    ui.selectable_value(&mut parameter.register,None,"ABI");
                                    for &r in registers {ui.selectable_value(&mut parameter.register,Some(r),r.name());}
                                }).response.on_hover_text("Choose a different volatile register for each parameter, or leave all at ABI");
                        }
                        storage(ui, plan.and_then(|s| s.parameter_storage(index)));
                    }));
                }
            });
            if let Some(index) = remove {
                self.parameters.remove(index);
                self.preview.row_epoch = crate::app::next_draft_id();
            }
            if let Some((a, b)) = swap {
                self.parameters.swap(a, b);
                self.preview.row_epoch = crate::app::next_draft_id();
            }
            if ui.add_enabled(self.parameters.len() < signatures::MAX_PARAMETERS, egui::Button::new("Add parameter")).clicked() {
                let mut index = self.parameters.len() + 1;
                while self.parameters.iter().any(|p| p.name == format!("param_{index}")) {
                    index += 1;
                }
                self.parameters.push(DraftParameter {register:None, name: format!("param_{index}"), ty: None });
            }
            let draft = self.signature(types);
            if before != draft {
                self.error = None;
            }
            let mut checked = None;
            match &draft {
                Err(error) => { ui.colored_label(crate::theme::WARNING, error); }
                Ok(signature) => {
                    let had_result = self.preview.for_draft(signature).is_some();
                    self.preview.update(signature, self.abi, types, ctx);
                    match self.preview.for_draft(signature) {
                        Some(Ok(plan)) => {
                            if !had_result { ctx.request_repaint(); }
                            if matches!(self.abi, Abi::X86Gcc | Abi::X86Windows | Abi::X86Darwin) {
                                ui.weak(format!("Callee removes {} argument bytes", plan.extra_pop() - 4));
                            }
                            checked = Some(signature.clone());
                        }
                        Some(Err(error)) => { ui.colored_label(crate::theme::WARNING, error); }
                        None => { ui.weak("Calculating storage…"); }
                    }
                }
            }
            if let Some(error) = &self.error {
                ui.colored_label(crate::theme::WARNING, error);
            }
            ui.separator();
            ui.weak("Updates this function and direct callers. Use T on a variable for a local type change.");
            ui.horizontal(|ui| {
                if ui.add_enabled(checked.is_some(), egui::Button::new("Apply")).clicked() {
                    action = checked.map(SignatureAction::Apply);
                }
                if self.has_override && ui.button("Remove override").clicked() {
                    action = Some(SignatureAction::Remove);
                }
                if ui.button("Cancel").clicked() {
                    action = Some(SignatureAction::Cancel);
                }
            });
        });
        if modal.should_close() {
            action = Some(SignatureAction::Cancel);
        }
        action
    }

    pub(crate) fn signature(&self, types: &ProjectTypes) -> Result<FunctionSignature, String> {
        let mut signature = FunctionSignature {
            function: self.function,
            engine: signatures::SIGNATURE_FINGERPRINT.into(),
            abi: self.abi.language().into(),
            convention: self.convention,
            arguments: if self.parameters.iter().any(|p| p.register.is_some()) {
                if self.variadic {
                    return Err("Variadic arguments require ABI storage".into());
                }
                ArgumentMode::Registers(
                    self.parameters
                        .iter()
                        .map(|p| {
                            p.register
                                .ok_or("Assign every parameter or reset argument storage")
                        })
                        .collect::<Result<_, _>>()?,
                )
            } else if self.variadic {
                ArgumentMode::Variadic
            } else {
                ArgumentMode::Standard
            },
            type_context: String::new(),
            return_type: self.return_type.ok_or("Choose a supported return type")?,
            parameters: self
                .parameters
                .iter()
                .map(|p| {
                    Ok(SignatureParameter {
                        name: p.name.clone(),
                        ty: p.ty.ok_or("Choose a supported type for every parameter")?,
                    })
                })
                .collect::<Result<_, String>>()?,
        };
        signature.bind_types(types)?;
        signature.validate()?;
        Ok(signature)
    }
}

fn storage(ui: &mut egui::Ui, location: Option<String>) {
    let location = location.as_deref().unwrap_or("…");
    ui.add(egui::Label::new(RichText::new(location).monospace()).truncate())
        .on_hover_text(format!("{location}\nRegisters show byte counts, low piece first. Stack offsets are from the entry stack pointer."));
}

fn type_selector(ui: &mut egui::Ui, ty: &mut Option<SignatureType>, store: &TypeStore) {
    let mut base = ty.map(|t| t.base);
    let current = base.map(|b| Ty::Ref(b.reference()));
    let picker = TypePicker {
        text: current
            .as_ref()
            .map(|t| store.describe_type(t))
            .unwrap_or_else(|| "Choose type…".into()),
        width: 180.0,
        base: current.as_ref(),
        definitions_only: false,
    };
    if let Some(reference) = picker.show(ui, store, None) {
        base = match reference {
            TypeRef::User(id) => Some(SignatureBase::Project(id)),
            TypeRef::Builtin(id) => Some(SignatureBase::from_builtin(id)),
            TypeRef::Archive(_) => None,
        };
    }
    let mut depth = ty.map_or(0, |t| t.pointer_depth);
    let label = |value| {
        if value == 0 {
            "value".into()
        } else {
            "*".repeat(value as usize)
        }
    };
    ui.add_enabled_ui(base.is_some(), |ui| {
        ComboBox::from_id_salt("pointer")
            .selected_text(label(depth))
            .width(58.0)
            .show_ui(ui, |ui| {
                for value in 0..=signatures::MAX_POINTER_DEPTH {
                    ui.selectable_value(&mut depth, value, label(value));
                }
            })
            .response
            .on_hover_text("Pass by value or add native pointer levels.");
    });
    *ty = base.map(|base| SignatureType {
        base,
        pointer_depth: depth,
    });
}

fn abi_label(abi: Abi) -> &'static str {
    match abi {
        Abi::X64Gcc => "x86-64 System V",
        Abi::X64Darwin => "x86-64 Darwin (System V)",
        Abi::X64Windows => "Windows x64",
        Abi::X86Gcc => "x86 GCC",
        Abi::X86Darwin => "x86 Darwin",
        Abi::X86Windows => "Windows x86",
        Abi::Aarch64Windows => "Windows ARM64",
        Abi::Aarch64Apple => "Apple arm64",
        Abi::Riscv32D => "RISC-V ILP32D",
        Abi::Riscv64D => "RISC-V LP64D",
        Abi::Aarch64Default => "AArch64",
    }
}

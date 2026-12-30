use super::{Change, DesktopApp};
use crate::app::strict_hex;
use crate::listing_edits::data::{ByteOrder, Encoding, Format, Formatted, Value};
use crate::listing_edits::{MAX_PARTS, Selection, Span, ranges};
use crate::model::{Instruction, MAX_BYTE_READ, MAX_GRAPH_INSTRUCTIONS, function_at};
use crate::theme;
use crate::type_store::{BuiltinId, TypeRef};
use eframe::egui;

#[cfg(feature = "capture")]
mod native;
mod objects;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::app) enum Action {
    Disassemble,
    Data,
    String,
    Pointer,
    Array,
    Clear,
    AllowAnalysis,
    Create,
    Body,
    Remove,
}

impl Action {
    pub(in crate::app) const ALL: [Self; 10] = [
        Self::Disassemble,
        Self::Data,
        Self::String,
        Self::Pointer,
        Self::Array,
        Self::Clear,
        Self::AllowAnalysis,
        Self::Create,
        Self::Body,
        Self::Remove,
    ];

    pub(super) fn requires_types(self) -> bool {
        matches!(
            self,
            Self::Data | Self::String | Self::Pointer | Self::Array
        )
    }

    pub(in crate::app) fn label(self) -> &'static str {
        match self {
            Self::Disassemble => "Disassemble…",
            Self::Data => "Define data…",
            Self::String => "Define string…",
            Self::Pointer => "Define pointer / table…",
            Self::Array => "Define array…",
            Self::Clear => "Clear code / data…",
            Self::AllowAnalysis => "Allow automatic analysis…",
            Self::Create => "Create function…",
            Self::Body => "Edit function body…",
            Self::Remove => "Remove function…",
        }
    }

    fn button(self) -> &'static str {
        self.label().trim_end_matches('…')
    }
}

#[derive(Clone, Copy)]
pub(in crate::app) struct Target {
    pub(in crate::app) address: u64,
    /// Only an explicit selection or a complete instruction/object. A
    /// collapsed gap spanning a whole section is never a default selection.
    pub(in crate::app) length: Option<u64>,
    pub(in crate::app) owner: Option<u64>,
    pub(in crate::app) from_hex: bool,
}

impl Target {
    pub(in crate::app) fn function(entry: u64) -> Self {
        Self {
            address: entry,
            length: None,
            owner: Some(entry),
            from_hex: false,
        }
    }
}

pub(super) struct Draft {
    generation: u64,
    revision: u64,
    target: Target,
    action: Action,
    start: String,
    end: String,
    automatic: bool,
    parts: String,
    element: BuiltinId,
    array_element: TypeRef,
    dimensions: String,
    encoding: Encoding,
    terminated: bool,
    width: u8,
    order: ByteOrder,
    preview: Option<(Formatted, Formatted, Value)>,
    pub(super) error: String,
}

impl Draft {
    fn new(app: &DesktopApp, target: Target, action: Action) -> Self {
        let entry = target.owner.unwrap_or(target.address);
        let mut address = target.address;
        let mut length = target.length;
        if action == Action::Clear
            && length.is_none()
            && let Some((base, _, size)) = app.types.store().memory_at(address)
        {
            address = base;
            length = Some(u64::from(size));
        }
        let width = app
            .info
            .as_ref()
            .and_then(|info| crate::architecture::properties(&info.architecture))
            .map_or(8, |(width, _)| width as u8);
        if action == Action::AllowAnalysis
            && length.is_none()
            && let Some(span) = app.definitions.cleared(address)
        {
            length = Some((span.end - address).min(MAX_BYTE_READ as u64));
        }
        let limit = address.checked_add(length.unwrap_or_else(|| match action {
            Action::Pointer => u64::from(width),
            Action::String => Self::scan_length(app, address, Encoding::Utf8),
            _ => 1,
        }));
        let mut automatic = length.is_none();
        let mut parts = String::new();
        if action == Action::Body {
            address = entry;
            let spans = app.definitions.body(entry).map(<[_]>::to_vec).or_else(|| {
                let (_, listing) = app.row_view(entry)?;
                let instructions = listing
                    .iter()
                    .filter_map(|i| Span::new(i.address, i.bytes.len() as u64).ok());
                ranges(&app.info.as_ref()?.sections, instructions).ok()
            });
            if let Some(spans) = spans {
                for span in spans {
                    if !parts.is_empty() {
                        parts.push('\n');
                    }
                    parts.push_str(&format!("{:#x}..{:#x}", span.start, span.end));
                }
            }
            automatic = parts.is_empty();
        } else if action == Action::Create
            && let Some(end) = limit
        {
            // A clicked instruction supplies a start, not a one-instruction
            // body. An explicit Hex span should be honored in its entirety.
            automatic = !target.from_hex;
            parts = format!("{address:#x}..{end:#x}");
        }
        Self {
            generation: app.generation,
            revision: app.revision,
            target,
            action,
            start: format!("{address:#x}"),
            end: limit.map_or_else(String::new, |v| format!("{v:#x}")),
            automatic,
            parts,
            element: BuiltinId::UInt8,
            array_element: TypeRef::Builtin(BuiltinId::UInt8),
            dimensions: String::new(),
            encoding: Encoding::Utf8,
            terminated: true,
            width,
            order: ByteOrder::Little,
            preview: None,
            error: String::new(),
        }
    }

    fn change(&self) -> Result<Change, String> {
        let entry = self.target.owner.unwrap_or(self.target.address);
        let start = strict_hex(self.start.trim()).ok_or("Enter a hexadecimal start address")?;
        let span = || parse_span(&self.start, &self.end);
        Ok(match self.action {
            Action::Disassemble => Change::Disassemble(if self.automatic {
                Selection::One { address: start }
            } else {
                Selection::Ranges {
                    ranges: vec![span()?],
                }
            }),
            Action::Clear => Change::Clear(span()?),
            Action::AllowAnalysis => Change::AllowAnalysis(span()?),
            Action::Array => Change::Array {
                span: span()?,
                element: self.array_element,
                dimensions: objects::dimensions(&self.dimensions)?,
            },
            Action::String | Action::Pointer => Change::Formatted(Formatted {
                span: span()?,
                format: if self.action == Action::String {
                    Format::String {
                        encoding: self.encoding,
                        terminated: self.terminated,
                    }
                } else {
                    Format::Pointer {
                        width: self.width,
                        order: self.order,
                    }
                },
            }),
            Action::Data => Change::Data {
                span: span()?,
                element: self.element,
            },
            Action::Remove => Change::Remove(entry),
            Action::Body | Action::Create => {
                let create = self.action == Action::Create;
                let entry = if create { start } else { entry };
                let selection = if self.automatic {
                    Selection::Flow { entry }
                } else {
                    let mut ranges = Vec::new();
                    for (index, line) in self.parts.lines().enumerate() {
                        if line.trim().is_empty() {
                            continue;
                        }
                        if ranges.len() >= MAX_PARTS {
                            return Err(format!("Use at most {MAX_PARTS} body ranges"));
                        }
                        let (start, end) = line
                            .split_once("..")
                            .ok_or_else(|| format!("Use start..end on line {}", index + 1))?;
                        ranges.push(
                            parse_span(start, end)
                                .map_err(|e| format!("Line {} — {e}", index + 1))?,
                        );
                    }
                    if !ranges.iter().any(|s| s.contains(entry)) {
                        return Err(format!(
                            "Include the entry instruction at {entry:#x} in the body"
                        ));
                    }
                    Selection::Ranges { ranges }
                };
                Change::Function {
                    entry,
                    create,
                    selection,
                }
            }
        })
    }

    fn select_element(&mut self, element: BuiltinId) {
        use BuiltinId::*;
        let size = |id| match id {
            UInt16 | Int16 => 2,
            UInt32 | Int32 | Float => 4,
            UInt64 | Int64 | Double => 8,
            _ => 1,
        };
        // Expand the suggested scalar size, never a Hex selection or a
        // hand-entered array range.
        if self.element != element
            && self.target.length.is_none()
            && let Ok(span) = parse_span(&self.start, &self.end)
            && span.length() == size(self.element)
            && let Some(end) = span.start.checked_add(size(element))
        {
            self.end = format!("{end:#x}");
        }
        self.element = element;
    }

    fn fields(&mut self, ui: &mut egui::Ui, app: &DesktopApp) {
        let entry = self.target.owner.unwrap_or(self.target.address);
        if self.action == Action::Remove {
            ui.monospace(format!("Entry {entry:#x}"));
            ui.label("Remove this function from the inventory and keep its unambiguous instructions. Discovery will skip this entry until you create it again.");
            ui.weak("Labels, comments, signatures and local overrides are retained. Function-specific overrides become inactive.");
            return;
        }
        let function = matches!(self.action, Action::Body | Action::Create);
        if self.action == Action::Body {
            ui.monospace(format!("Entry {entry:#x}"));
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.label(if function { "Entry" } else { "Start" });
                ui.add(
                    egui::TextEdit::singleline(&mut self.start)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(165.)
                        .char_limit(18),
                );
            });
        }
        if function {
            ui.checkbox(
                &mut self.automatic,
                "Recover the body by following control flow",
            );
            if !self.automatic {
                ui.label("Body ranges in address order, one per line");
                ui.weak("Use hexadecimal start..end. The end is excluded. Include the entry and complete instructions.");
                egui::ScrollArea::vertical()
                    .max_height(155.)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut self.parts)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("0x401000..0x401010\n0x401020..0x401027")
                                .desired_rows(4)
                                .desired_width(f32::INFINITY)
                                .char_limit(MAX_PARTS * 48),
                        );
                    });
            }
            ui.weak("Body ranges cannot overlap another function. Unambiguous instructions excluded from the body remain defined.");
        } else {
            if self.action == Action::Disassemble {
                ui.checkbox(&mut self.automatic, "Decode one instruction");
            }
            if self.action != Action::Disassemble || !self.automatic {
                ui.horizontal_wrapped(|ui| {
                    ui.label("End (exclusive)");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.end)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(165.)
                            .char_limit(18),
                    );
                    if let Ok(span) = parse_span(&self.start, &self.end) {
                        ui.weak(format!("{} bytes", span.length()));
                    }
                });
            }
            match self.action {
                Action::Data => {
                    use BuiltinId::*;
                    let mut selected = self.element;
                    egui::ComboBox::from_label("Element type")
                        .selected_text(self.element.name())
                        .show_ui(ui, |ui| {
                            for id in [
                                UInt8, UInt16, UInt32, UInt64, Int8, Int16, Int32, Int64, Char,
                                Float, Double,
                            ] {
                                ui.selectable_value(&mut selected, id, id.name());
                            }
                        });
                    self.select_element(selected);
                    ui.weak("Multiple elements form an array. Use Set data type (T) on the object for project types, structures and pointers.");
                }
                Action::String | Action::Pointer | Action::Array => self.object_fields(ui, app),
                Action::AllowAnalysis => {
                    ui.label("Release only the selected undefined bytes. Clear any typed objects first. Removed functions stay removed.");
                }
                Action::Clear => {
                    ui.label("Clear whole instructions and typed objects. Labels, comments and the original bytes stay intact.");
                    ui.weak("These bytes stay undefined until redefined or released with Allow automatic analysis. Remove a function or edit its body first.");
                }
                Action::Disassemble => {
                    ui.weak("Decode file-backed executable bytes in order. An incomplete instruction rejects the whole range. No function is created.");
                }
                _ => {}
            }
        }
        if matches!(
            self.action,
            Action::Body | Action::Create | Action::Disassemble
        ) {
            ui.weak(format!(
                "Up to {MAX_BYTE_READ} bytes and {MAX_GRAPH_INSTRUCTIONS} instructions per edit."
            ));
        }
    }
}

fn parse_span(start: &str, end: &str) -> Result<Span, String> {
    let start = strict_hex(start.trim()).ok_or("Enter a hexadecimal start address")?;
    let end = strict_hex(end.trim()).ok_or("Enter a hexadecimal end address")?;
    if end <= start {
        return Err("The exclusive end must be after the start".into());
    }
    Ok(Span { start, end })
}

impl DesktopApp {
    pub(in crate::app) fn manual_instruction(&self, pc: u64) -> Option<&Instruction> {
        crate::listing_edits::instruction_at(&self.manual_code, pc)
    }

    pub(in crate::app) fn listing_target(&self, address: u64, length: Option<u64>) -> Target {
        let owner = self
            .info
            .as_ref()
            .and_then(|info| function_at(&info.functions, address))
            .map(|f| f.address)
            .or_else(|| self.observed_owner(address));
        Target {
            address,
            length,
            owner,
            from_hex: false,
        }
    }

    pub(in crate::app) fn open_listing_dialog(&mut self, target: Target, action: Action) {
        let Some(info) = self.info.as_ref() else {
            return;
        };
        if self.navigation_commands_blocked() {
            return;
        }
        if action.requires_types()
            && let Err(reason) = crate::project::type_abi(info)
        {
            self.status = reason;
            return;
        }
        if matches!(action, Action::Body | Action::Remove)
            && target
                .owner
                .and_then(|entry| function_at(&info.functions, entry))
                .is_none()
        {
            self.status = "Select a known function first".into();
            return;
        }
        self.listing_edit.draft = Some(Draft::new(self, target, action));
    }

    pub(in crate::app) fn listing_dialog(&mut self, context: &egui::Context) {
        let busy = self.listing_edit.busy();
        let Some(mut draft) = self.listing_edit.draft.take() else {
            if busy {
                let modal =
                    egui::Modal::new(egui::Id::unique("listing-history")).show(context, |ui| {
                        ui.spinner();
                        ui.label("Verifying listing history…");
                        ui.button("Cancel").clicked()
                    });
                if modal.inner || modal.should_close() {
                    self.cancel_listing_change();
                    self.status = "Listing history cancelled".into();
                }
            }
            return;
        };
        if draft.generation != self.generation || draft.revision != self.revision {
            self.status = "Listing editor closed because the program changed".into();
            return;
        }
        let mut apply = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("listing-editor")).show(context, |ui| {
            ui.set_width((context.content_rect().width() - 56.).clamp(215., 465.));
            ui.heading("Edit listing");
            ui.separator();
            egui::ScrollArea::vertical()
                .max_height((context.content_rect().height() - 160.).max(120.))
                .show(ui, |ui| {
                    ui.add_enabled_ui(!busy, |ui| {
                        let mut action = draft.action;
                        egui::ComboBox::from_id_salt("listing-action")
                            .selected_text(action.button())
                            .show_ui(ui, |ui| {
                                let typed = self
                                    .info
                                    .as_ref()
                                    .is_some_and(|i| crate::project::type_abi(i).is_ok());
                                for item in Action::ALL {
                                    if item.requires_types() && !typed {
                                        continue;
                                    }
                                    if matches!(item, Action::Body | Action::Remove)
                                        && draft.target.owner.is_none()
                                    {
                                        continue;
                                    }
                                    ui.selectable_value(&mut action, item, item.button());
                                }
                            });
                        if action != draft.action {
                            draft = Draft::new(self, draft.target, action);
                        }
                        ui.add_space(6.);
                        draft.fields(ui, self);
                    });
                    if !draft.error.is_empty() {
                        ui.colored_label(theme::ERROR, &draft.error);
                    }
                });
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if busy {
                    ui.spinner();
                    ui.label("Verifying the edit…");
                } else {
                    let button = if draft.needs_preview() {
                        "Preview"
                    } else {
                        draft.action.button()
                    };
                    apply = ui.button(button).clicked();
                }
                cancel = ui.button("Cancel").clicked();
            });
        });
        if cancel
            || modal.should_close()
            || context.input(|input| input.viewport().close_requested())
        {
            if busy {
                self.cancel_listing_change();
                self.status = "Listing edit cancelled".into();
            }
            return;
        }
        let change = if apply {
            match draft.change() {
                Ok(change) => Some(change),
                Err(error) => {
                    draft.error = error;
                    None
                }
            }
        } else {
            None
        };
        self.listing_edit.draft = Some(draft);
        if let Some(change) = change {
            self.submit_listing_change(change, context);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_use_the_explicit_hex_span_then_restore_the_selected_listing_entry() {
        use crate::app::{Tab, commands::Action::ListingDraft};
        let mut app = crate::app::tests::keyboard_app();
        let ctx = egui::Context::default();
        app.tab = Tab::Hex;
        app.hex
            .go_to_span(0x1080, 6, &app.info.as_ref().unwrap().sections);
        assert_eq!(app.selected, Some(0x1000));
        app.run_action(ListingDraft(Action::Remove), &ctx);
        assert!(
            !app.listing_edit.active(),
            "a nearby function is not an owner"
        );
        app.run_action(ListingDraft(Action::Create), &ctx);
        let draft = app.listing_edit.draft.take().unwrap();
        assert!(matches!(draft.change().unwrap(),
            Change::Function { entry: 0x1080, create: true, selection: Selection::Ranges { ranges } }
                if ranges == [Span {start: 0x1080, end: 0x1086}]));
        app.tab = Tab::Listing;
        app.run_action(ListingDraft(Action::Remove), &ctx);
        let draft = app.listing_edit.draft.take().unwrap();
        assert!(matches!(draft.change(), Ok(Change::Remove(0x1000))));
        assert!(app.undo.is_empty() && app.definitions.is_empty());
    }

    #[test]
    fn drafts_use_one_unit_for_a_gap_exact_hex_spans_and_an_immutable_body_entry() {
        let app = crate::app::tests::keyboard_app();
        let target = app.listing_target(0x1080, None);
        let one = Draft::new(&app, target, Action::Disassemble);
        assert!(matches!(
            one.change().unwrap(),
            Change::Disassemble(Selection::One { address: 0x1080 })
        ));
        let exact = Draft::new(
            &app,
            app.listing_target(0x1080, Some(5)),
            Action::Disassemble,
        );
        assert!(
            matches!(exact.change().unwrap(),Change::Disassemble(Selection::Ranges{ranges}) if ranges == [Span{start:0x1080,end:0x1085}])
        );
        let row = app.listing_target(0x1080, Some(5));
        assert!(matches!(
            Draft::new(&app, row, Action::Create).change().unwrap(),
            Change::Function {
                selection: Selection::Flow { entry: 0x1080 },
                ..
            }
        ));
        let hex = Target {
            from_hex: true,
            ..row
        };
        assert!(
            matches!(Draft::new(&app, hex, Action::Create).change().unwrap(),
            Change::Function { selection: Selection::Ranges { ranges }, .. }
                if ranges == [Span { start: 0x1080, end: 0x1085 }])
        );
        let target = Target {
            address: 0x1044,
            length: Some(2),
            owner: Some(0x1040),
            from_hex: false,
        };
        let mut body = Draft::new(&app, target, Action::Body);
        body.automatic = false;
        body.parts = "1041..1043".into();
        assert!(body.change().is_err());
        body.parts = "1040..1043\n1050..1054".into();
        assert!(
            matches!(body.change().unwrap(),Change::Function{entry:0x1040,create:false,selection:Selection::Ranges{ranges}} if ranges.len()==2)
        );
        body.parts = "0xffffffffffffffff..0x10000000000000000".into();
        assert!(body.change().is_err());
    }

    #[test]
    fn switching_string_units_realigns_only_the_automatic_scan_limit() {
        let app = crate::app::tests::keyboard_app();
        let target = app.listing_target(0x1081, None);
        let mut draft = Draft::new(&app, target, Action::String);
        assert_eq!(draft.end, "0x1100");
        draft.select_encoding(&app, Encoding::Utf32Be);
        assert_eq!(draft.end, "0x10fd");
        draft.select_encoding(&app, Encoding::Utf16Le);
        assert_eq!(draft.end, "0x10ff");
        draft.select_encoding(&app, Encoding::Ascii);
        assert_eq!(draft.end, "0x1100");
        draft.end = "0x1088".into();
        draft.select_encoding(&app, Encoding::Utf32Le);
        assert_eq!(draft.end, "0x1088");
        let Change::Formatted(item) = draft.change().unwrap() else {
            panic!()
        };
        assert!(item.validate(app.info.as_ref().unwrap()).is_err());
        let selected = app.listing_target(0x1081, Some(127));
        let mut draft = Draft::new(&app, selected, Action::String);
        draft.select_encoding(&app, Encoding::Utf16Le);
        assert_eq!(draft.end, "0x1100");
        let mut draft = Draft::new(&app, target, Action::String);
        draft.terminated = false;
        draft.select_encoding(&app, Encoding::Utf32Le);
        assert_eq!(draft.end, "0x1100");
    }

    #[test]
    fn rendering_a_short_or_oversized_pointer_selection_does_not_change_the_end() {
        let app = crate::app::tests::keyboard_app();
        let ctx = egui::Context::default();
        for length in [1, 7, 9, (MAX_BYTE_READ as u64) + 8] {
            let target = Target {
                from_hex: true,
                ..app.listing_target(0x1080, Some(length))
            };
            let mut draft = Draft::new(&app, target, Action::Pointer);
            let end = draft.end.clone();
            ctx.run_ui(egui::RawInput::default(), |ui| draft.fields(ui, &app))
                .textures_delta
                .clear();
            assert_eq!(draft.end, end);
            let Change::Formatted(item) = draft.change().unwrap() else {
                panic!()
            };
            assert!(item.validate(app.info.as_ref().unwrap()).is_err());
        }
    }

    #[test]
    fn choosing_a_scalar_respects_an_analysts_array_end() {
        let app = crate::app::tests::keyboard_app();
        let mut draft = Draft::new(&app, app.listing_target(0x1080, None), Action::Data);
        draft.select_element(BuiltinId::UInt32);
        assert_eq!(draft.end, "0x1084");
        draft.end = "0x1090".into();
        draft.select_element(BuiltinId::UInt64);
        assert!(matches!(
            draft.change(),
            Ok(Change::Data {
                element: BuiltinId::UInt64,
                span: Span {
                    start: 0x1080,
                    end: 0x1090
                }
            })
        ));
    }

    #[test]
    fn listing_modal_owns_keyboard_and_cancels_without_changing_the_selection() {
        let mut app = crate::app::tests::keyboard_app();
        let ctx = egui::Context::default();
        let target = app.listing_target(0x1080, Some(16));
        app.open_listing_dialog(target, Action::Disassemble);
        assert!(app.navigation_commands_blocked());
        ctx.run_ui(egui::RawInput::default(), |_| app.listing_dialog(&ctx))
            .textures_delta
            .clear();
        let mut input = egui::RawInput::default();
        input.events.push(egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
        ctx.run_ui(input, |_| app.listing_dialog(&ctx))
            .textures_delta
            .clear();
        assert!(!app.listing_edit.active());
        assert_eq!(app.selected, Some(0x1000));
        assert!(app.undo.is_empty());
    }
}

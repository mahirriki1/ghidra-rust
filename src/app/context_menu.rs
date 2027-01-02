//! Exact-target context menus. A secondary click captures the clicked row
//! or pseudocode byte once, bound to the state it was resolved against.
//! Items are derived from that capture alone, never from the selection, a
//! display position or printed text, and a command runs only after the
//! binding and the item are revalidated.

use std::borrow::Cow;
use std::sync::{Arc, Weak};

use eframe::egui;

use super::constant_display::{Format, integer};
use super::listing_commands::{Action, Target};
use super::{DesktopApp, Tab, code_lines, graph_view, hex, semantics_of};
use crate::function_presentation::{PreparedDecompilation, PreparedGraph};
use crate::model::{BinaryInfo, Instruction, StringEntry, function_at};
use crate::program_listing::CachedBody;
use crate::result_store::Stored;
use crate::semantic::{GlobalToken, SemanticToken, TokenKind};
use crate::table_sort::{bounded_text, tsv_row};
use crate::theme;
use crate::xrefs::{TargetKind, TargetSet, XrefTarget};

/// What a menu was opened on: stable identities only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MenuSource {
    /// A Listing row of the function at `entry`.
    Instruction {
        entry: u64,
        pc: u64,
    },
    /// A pseudocode line of the function at `entry`, and the clicked byte
    /// when the click landed on its text.
    Code {
        entry: u64,
        line: usize,
        byte: Option<usize>,
    },
    FunctionRow(u64),
    /// A Strings row: its index in the scanned list and its start.
    StringRow {
        index: usize,
        address: u64,
    },
    TreeFunction(u64),
    TreeLabel(u64),
    TreeString {
        index: usize,
        address: u64,
    },
    TreeSection(usize),
    /// A Program-listing `??`, byte, data or zero-fill row covering
    /// `[address, address + length)`.
    Span {
        address: u64,
        length: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MenuCommand {
    Listing(Action),
    FollowPointer,
    GoTo,
    ShowGraph,
    ShowHex,
    Rename,
    SetType,
    Integer(Option<Format>),
    Comment,
    Xrefs(XrefTarget),
    CopyAddress,
    CopyFileOffset,
    CopyBytes,
    CopyInstruction,
    CopyToken,
    CopyLine,
    CopyRow,
    Decode,
    Expand,
    Collapse,
}

/// The state a capture was resolved against. Snapshots are held weakly, so
/// their addresses cannot be reused while compared and nothing is pinned.
#[derive(Clone, Debug)]
struct MenuBinding {
    generation: u64,
    selection: u64,
    revision: u64,
    references: u64,
    /// Source list publication and rebuild epochs of table and tree rows.
    rows: (u64, u64),
    tab: Option<Tab>,
    graph: Option<Weak<Stored<PreparedGraph>>>,
    code: Option<Weak<Stored<PreparedDecompilation>>>,
    /// The cached view of a Program-listing row outside the displayed graph.
    listing: Option<Weak<CachedBody>>,
}

fn same<T>(a: &Option<Weak<T>>, b: &Option<Weak<T>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Weak::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    }
}

impl PartialEq for MenuBinding {
    fn eq(&self, other: &Self) -> bool {
        self.generation == other.generation
            && self.selection == other.selection
            && self.revision == other.revision
            && self.references == other.references
            && self.rows == other.rows
            && self.tab == other.tab
            && same(&self.graph, &other.graph)
            && same(&self.code, &other.code)
            && same(&self.listing, &other.listing)
    }
}

pub(super) struct MenuDraft {
    source: MenuSource,
    binding: MenuBinding,
}

/// The one open exact-target menu of the desktop.
#[derive(Default)]
pub(super) struct ContextMenus {
    active: Option<MenuDraft>,
    /// The frame a menu last owned input, including its closing frame.
    input_frame: Option<u64>,
}

struct MenuItem {
    command: MenuCommand,
    label: Cow<'static, str>,
    enabled: bool,
    hover: Option<String>,
}

impl MenuItem {
    fn new(command: MenuCommand, label: &'static str) -> Self {
        Self {
            command,
            label: Cow::Borrowed(label),
            enabled: true,
            hover: None,
        }
    }

    fn listing(action: Action) -> Self {
        Self::new(MenuCommand::Listing(action), action.label())
    }

    fn enabled(mut self, enabled: bool, disabled_hover: &str) -> Self {
        self.enabled = enabled;
        if !enabled {
            self.hover = Some(disabled_hover.into());
        }
        self
    }

    fn hover(mut self, hover: String) -> Self {
        self.hover = Some(hover);
        self
    }
}

/// Navigation/view, edit/xrefs, then copy/byte tools.
type MenuGroups = [Vec<MenuItem>; 3];

/// Explicit xref choices, then the displayed function when it is distinct.
/// An omitted-count disclosure moves to the last choice's tooltip.
fn xref_items(items: &mut Vec<MenuItem>, targets: &TargetSet, function: Option<u64>) {
    for target in &targets.targets {
        items.push(MenuItem {
            command: MenuCommand::Xrefs(*target),
            label: Cow::Owned(format!(
                "Xrefs to {} {:x}",
                target.kind.label(),
                target.address
            )),
            enabled: true,
            hover: None,
        });
    }
    if targets.omitted() > 0
        && let Some(last) = items.last_mut()
    {
        last.hover = Some(format!("{} more targets omitted", targets.omitted()));
    }
    if let Some(function) = function
        && targets.targets.iter().all(|t| t.address != function)
    {
        items.push(MenuItem::new(
            MenuCommand::Xrefs(XrefTarget {
                address: function,
                kind: TargetKind::Function,
            }),
            "Xrefs to this function",
        ));
    }
}

/// **Copy file offset** for a row starting at `address`; disabled where no
/// file byte backs it.
fn file_offset_item(info: &BinaryInfo, address: u64) -> MenuItem {
    MenuItem::new(MenuCommand::CopyFileOffset, "Copy file offset").enabled(
        crate::file_offsets::offset_of(&info.sections, address).is_some(),
        "No file offset",
    )
}

/// Bytes a string row selects: the scanned length when known, else the
/// preview's size in its encoding; never zero.
pub(super) fn string_span(string: &StringEntry) -> usize {
    let length = if let Some(length) = string.length {
        usize::try_from(length).unwrap_or(usize::MAX)
    } else if string.encoding.contains("16") {
        string.text.encode_utf16().count().saturating_mul(2)
    } else {
        string.text.len()
    };
    length.clamp(1, crate::decode::MAX_INPUT)
}

/// Address digits of the Functions table.
pub(super) fn function_digits(info: &BinaryInfo) -> usize {
    theme::address_digits(info.functions.last().map_or(0, |f| f.address))
}

/// Address digits of the Strings table.
pub(super) fn string_digits(info: Option<&BinaryInfo>) -> usize {
    info.map_or(8, |info| {
        theme::address_digits(
            info.sections
                .iter()
                .map(|s| s.address.saturating_add(s.size))
                .max()
                .unwrap_or(0),
        )
    })
}

impl DesktopApp {
    /// The current binding of `source`, or `None` when it no longer exists
    /// in the displayed state.
    fn menu_binding(&self, source: MenuSource) -> Option<MenuBinding> {
        let mut binding = MenuBinding {
            generation: self.generation,
            selection: self.selection_generation,
            revision: self.revision,
            references: self.reference_revision,
            rows: (0, 0),
            tab: None,
            graph: None,
            code: None,
            listing: None,
        };
        let functions = (self.source_epochs.inventory, self.table_sorts.function_rows);
        let strings = (self.source_epochs.strings, self.table_sorts.string_rows);
        match source {
            MenuSource::Instruction { entry, .. } => {
                if self.tab != Tab::Listing {
                    return None;
                }
                match self.graph.as_ref().filter(|g| g.address() == entry) {
                    Some(graph) => binding.graph = Some(Arc::downgrade(graph)),
                    None => {
                        let body = self
                            .program_scope()
                            .then(|| self.program.cache.get(entry))
                            .flatten()?;
                        binding.listing = Some(Arc::downgrade(body));
                    }
                }
                binding.tab = Some(Tab::Listing);
            }
            MenuSource::Code { entry, .. } => {
                let code = self.code.as_ref().filter(|c| c.address() == entry)?;
                binding.rows = (self.code_text_revision, 0);
                binding.code = Some(Arc::downgrade(code));
                binding.graph = self.graph.as_ref().map(Arc::downgrade);
            }
            MenuSource::FunctionRow(_) => {
                if self.function_dock != super::FunctionDock::Functions {
                    return None;
                }
                binding.rows = functions;
            }
            MenuSource::TreeFunction(_) => binding.rows = functions,
            MenuSource::StringRow { .. } => {
                if self.tab != Tab::Strings {
                    return None;
                }
                binding.rows = strings;
                binding.tab = Some(Tab::Strings);
            }
            MenuSource::TreeString { .. } => binding.rows = strings,
            MenuSource::TreeLabel(_) | MenuSource::TreeSection(_) => {}
            MenuSource::Span { .. } => {
                if self.tab != Tab::Listing || self.span_row(source).is_none() {
                    return None;
                }
                binding.tab = Some(Tab::Listing);
                // Rows the expansions or loaded bodies change are new targets;
                // evidence changes keep a menu while its exact span remains.
                binding.rows = (self.program.expanded.epoch(), self.program.cache.epoch());
            }
        }
        Some(binding)
    }

    pub(super) fn menu_draft_current(&self, draft: &MenuDraft) -> bool {
        self.menu_binding(draft.source).as_ref() == Some(&draft.binding)
    }

    fn menu_current(&self, source: MenuSource) -> bool {
        self.menus.active.as_ref().is_some_and(|menu| {
            menu.source == source && self.menu_binding(source).as_ref() == Some(&menu.binding)
        })
    }

    /// The menu `response` shows this frame. A secondary click captures
    /// `source` into `opened`; afterwards the row keeps showing that
    /// capture, not whatever byte the pointer is over now, while it is
    /// current and its own popup is open.
    pub(super) fn menu_shown(
        &self,
        response: &egui::Response,
        source: MenuSource,
        opened: &mut Option<MenuSource>,
    ) -> Option<MenuSource> {
        if response.secondary_clicked() {
            *opened = Some(source);
            return self.menu_binding(source).map(|_| source);
        }
        let captured = self.menus.active.as_ref()?.source;
        let row = match (captured, source) {
            (
                MenuSource::Code { entry, line, .. },
                MenuSource::Code {
                    entry: shown,
                    line: at,
                    ..
                },
            ) => entry == shown && line == at,
            _ => captured == source,
        };
        (row && self.menu_current(captured)
            && egui::Popup::is_id_open(&response.ctx, egui::Popup::default_response_id(response)))
        .then_some(captured)
    }

    /// Paints the items of `source` into an open popup; a click records one
    /// command and closes the menu.
    pub(super) fn menu_body(
        &self,
        ui: &mut egui::Ui,
        source: MenuSource,
        chosen: &mut Option<(MenuSource, MenuCommand)>,
    ) {
        let groups = self.menu_items(source);
        let count = groups.iter().map(Vec::len).sum::<usize>();
        // Keep the new actions and existing copy tools reachable on a short
        // display. Compact only the popup, leaving all listing rows untouched.
        let height = ui.ctx().content_rect().height();
        let mut scroll = false;
        if groups[1]
            .iter()
            .any(|item| matches!(item.command, MenuCommand::Listing(_)))
        {
            // Leave room for the frame, separators and fractional-DPI rounding.
            let pitch = ((height - 40.0) / count as f32).floor();
            if pitch < ui.spacing().interact_size.y + ui.spacing().item_spacing.y {
                let minimum = ui
                    .text_style_height(&egui::TextStyle::Button)
                    .ceil()
                    .max(16.);
                let spacing = ui.spacing_mut();
                spacing.item_spacing.y = 0.;
                spacing.interact_size.y = spacing.interact_size.y.min(pitch.max(minimum));
                scroll = pitch < minimum;
            }
        }
        let draw = |ui: &mut egui::Ui| {
            let mut first = true;
            for group in groups {
                if group.is_empty() {
                    continue;
                }
                if !first {
                    ui.separator();
                }
                first = false;
                for item in group {
                    let response = ui.add_enabled(item.enabled, egui::Button::new(item.label));
                    let response = match &item.hover {
                        Some(hover) if item.enabled => response.on_hover_text(hover),
                        Some(hover) => response.on_disabled_hover_text(hover),
                        None => response,
                    };
                    if response.clicked() {
                        *chosen = Some((source, item.command));
                        ui.close();
                    }
                }
            }
        };
        if scroll {
            egui::ScrollArea::vertical()
                .max_height((height - 24.0).max(1.0))
                .show(ui, draw);
        } else {
            draw(ui);
        }
    }

    /// Adopts this frame's capture, then runs at most one command after
    /// revalidating it. The capture is consumed by its first command.
    pub(super) fn finish_menu(
        &mut self,
        opened: Option<MenuSource>,
        chosen: Option<(MenuSource, MenuCommand)>,
        context: &egui::Context,
    ) {
        if self.menus.active.is_some() || opened.is_some() || chosen.is_some() {
            self.menus.input_frame = Some(context.cumulative_frame_nr());
        }
        if let Some(source) = opened {
            self.menus.active = self
                .menu_binding(source)
                .map(|binding| MenuDraft { source, binding });
        }
        if let Some((source, command)) = chosen {
            self.run_menu(source, command, context);
        }
        if let Some(menu) = &self.menus.active
            && !self.menu_current(menu.source)
        {
            self.menus.active = None;
        }
    }

    /// Releases a dismissed menu once no popup remains open.
    pub(super) fn release_menu(&mut self, context: &egui::Context) {
        if self.menus.active.is_some() && !egui::Popup::is_any_open(context) {
            self.menus.input_frame = Some(context.cumulative_frame_nr());
            self.menus.active = None;
        }
    }

    /// A menu owns keyboard input while open and in the frame it closes.
    pub(super) fn menu_owns_input(&self, context: &egui::Context) -> bool {
        self.menus.input_frame == Some(context.cumulative_frame_nr())
    }

    fn run_menu(&mut self, source: MenuSource, command: MenuCommand, context: &egui::Context) {
        let Some(menu) = self.menus.active.take() else {
            return;
        };
        if menu.source != source
            || self.menu_binding(source).as_ref() != Some(&menu.binding)
            || !self
                .menu_items(source)
                .iter()
                .flatten()
                .any(|item| item.command == command && item.enabled)
        {
            return;
        }
        match command {
            MenuCommand::FollowPointer => {
                if let MenuSource::Span { address, .. } = source {
                    self.follow_manual_pointer(address, context);
                }
            }
            MenuCommand::Listing(action) => {
                let target = match source {
                    MenuSource::Instruction { entry, pc } => Target {
                        address: pc,
                        from_hex: false,
                        length: self
                            .menu_instruction(entry, pc)
                            .map(|i| i.bytes.len() as u64),
                        owner: Some(entry),
                    },
                    MenuSource::FunctionRow(entry) | MenuSource::TreeFunction(entry) => {
                        Target::function(entry)
                    }
                    MenuSource::Span { address, length } => {
                        let Some(row) = self.span_row(source) else {
                            return;
                        };
                        let length = matches!(
                            row,
                            crate::program_listing::Row::Defined { .. }
                                | crate::program_listing::Row::Data { .. }
                        )
                        .then_some(length);
                        self.listing_target(address, length)
                    }
                    _ => return,
                };
                self.open_listing_dialog(target, action);
            }
            MenuCommand::CopyAddress
            | MenuCommand::CopyFileOffset
            | MenuCommand::CopyBytes
            | MenuCommand::CopyInstruction
            | MenuCommand::CopyToken
            | MenuCommand::CopyLine
            | MenuCommand::CopyRow => {
                if let Some(text) = self.menu_copy_text(source, command) {
                    context.copy_text(text);
                }
            }
            MenuCommand::Xrefs(target) => {
                if let MenuSource::StringRow { address, .. }
                | MenuSource::TreeString { address, .. } = source
                {
                    self.select_string(address);
                }
                self.open_xrefs(target);
            }
            MenuCommand::GoTo => self.menu_go_to(source, context),
            MenuCommand::ShowGraph => {
                if let MenuSource::Instruction { entry, pc } = source {
                    if self.view().is_some_and(|view| view.address == entry) {
                        self.select_instruction(pc);
                        self.tab = Tab::Graph;
                        if let Some(canvas) = &mut self.canvas {
                            canvas.reveal_instruction(pc);
                        }
                    } else {
                        // A Program-listing row of another function opens it.
                        self.navigate_location(pc, Some(entry), false, context);
                        self.tab = Tab::Graph;
                    }
                }
            }
            MenuCommand::ShowHex => match source {
                MenuSource::Instruction { entry, pc } => {
                    if let Some(instruction) = self.menu_instruction(entry, pc) {
                        let length = instruction.bytes.len() as u64;
                        self.select_menu_row(source, context);
                        self.navigate_data(pc, length, context);
                    }
                }
                MenuSource::TreeSection(index) => self.open_hex_section(index, context),
                MenuSource::Span { address, length } => {
                    self.select_menu_row(source, context);
                    self.navigate_data(address, length, context);
                }
                _ => {}
            },
            MenuCommand::Expand | MenuCommand::Collapse => {
                if let Some(row) = self.span_row(source) {
                    self.toggle_program_row(row);
                }
            }
            MenuCommand::SetType => match source {
                MenuSource::Span { address, .. } => self.begin_memory_type(address),
                MenuSource::Code { .. } => {
                    if let Some(TokenKind::Local { local: Some(index) }) =
                        self.menu_token(source).map(|token| &token.kind)
                    {
                        self.begin_local_type(*index);
                    } else if let Some(global) = self.menu_global(source) {
                        self.begin_global_type(global);
                    }
                }
                _ => {}
            },
            MenuCommand::Rename => self.menu_rename(source),
            MenuCommand::Integer(format) => {
                if let MenuSource::Code {
                    byte: Some(byte), ..
                } = source
                {
                    self.set_integer_format(byte, format);
                }
            }
            MenuCommand::Comment => match source {
                MenuSource::Code { line, byte, .. } => {
                    self.select_decompiled_line(line, byte);
                    self.begin_comment_edit();
                }
                MenuSource::Instruction { pc, .. } => self.open_comment(pc),
                MenuSource::FunctionRow(address) => {
                    if self.view().is_none_or(|view| view.address != address) {
                        self.navigate(address, true, context);
                    }
                    self.open_comment(address);
                }
                _ => {}
            },
            MenuCommand::Decode => {
                if let MenuSource::Instruction { entry, pc } = source
                    && let Some(bytes) = self.menu_instruction(entry, pc).map(|i| i.bytes.clone())
                {
                    self.decode_loaded_bytes(pc, bytes);
                }
            }
        }
    }

    fn menu_go_to(&mut self, source: MenuSource, context: &egui::Context) {
        match source {
            MenuSource::Instruction { entry, pc } => {
                if let Some(target) = self.row_follow_target(entry, pc) {
                    self.follow_row_target(entry, target, context);
                }
            }
            MenuSource::Code { .. } => {
                if let Some(TokenKind::Call { target }) = self.menu_token(source).map(|t| &t.kind) {
                    let target = *target;
                    self.navigate(target, true, context);
                } else if let Some((pc, hint)) = self.menu_indirect(source) {
                    self.follow_decompiler_hint(pc, hint, context);
                }
            }
            MenuSource::FunctionRow(address) | MenuSource::TreeFunction(address) => {
                self.navigate(address, true, context);
            }
            MenuSource::StringRow { .. } | MenuSource::TreeString { .. } => {
                if let Some(string) = self.menu_string(source) {
                    let (address, span) = (string.address, string_span(string) as u64);
                    // Program scope lands on the string's row.
                    if !self.land_destination(address, span, true, context) {
                        self.navigate_data(address, span, context);
                    }
                }
            }
            MenuSource::TreeLabel(address) => self.navigate_annotation(address, true, context),
            MenuSource::TreeSection(_) | MenuSource::Span { .. } => {}
        }
    }

    /// Selects the Listing row a menu was opened on, as a click would but
    /// without opening another function, so Back from where the command
    /// goes returns to that row.
    fn select_menu_row(&mut self, source: MenuSource, context: &egui::Context) {
        use crate::program_listing::{Position, Rank, Row};
        match source {
            MenuSource::Instruction { entry, pc } => {
                let row = self
                    .program_scope()
                    .then(|| self.program_layout()?.exact(Position::new(pc, Rank::Body)))
                    .flatten()
                    .filter(|row| matches!(row, Row::Instruction { owner, .. } if *owner == entry));
                if let Some(row) = row {
                    self.move_program_cursor(row, context);
                    self.program.follow = None;
                } else if self.view().is_some_and(|view| view.address == entry) {
                    self.select_instruction(pc);
                }
            }
            MenuSource::Span { .. } => {
                if let Some(row) = self.span_row(source) {
                    self.move_program_cursor(row, context);
                    self.program.follow = None;
                }
            }
            _ => {}
        }
    }

    /// The Program-listing row a span menu was opened on, while one still
    /// covers exactly that span.
    fn span_row(&self, source: MenuSource) -> Option<crate::program_listing::Row> {
        use crate::program_listing::{Position, Rank, Row};
        let MenuSource::Span { address, length } = source else {
            return None;
        };
        if !self.program_scope() {
            return None;
        }
        let row = self
            .program_layout()?
            .exact(Position::new(address, Rank::Body))?;
        (matches!(
            row,
            Row::Undefined { .. }
                | Row::Defined { .. }
                | Row::ZeroFill { .. }
                | Row::Byte { .. }
                | Row::Data { .. }
                | Row::Typed { .. }
        ) && row.span() == address.checked_add(length).map(|end| (address, end)))
        .then_some(row)
    }

    /// The cached bytes of a span menu's row, when all are loaded.
    fn span_bytes(&self, source: MenuSource) -> Option<Vec<u8>> {
        let (start, end) = self.span_row(source)?.span()?;
        if let Some(instruction) = self.manual_instruction(start) {
            return Some(instruction.bytes.clone());
        }
        self.program.bytes.span(start, end)
    }

    /// Opens the rename for the captured identity. Drafts stay bound to the
    /// source snapshot they were opened against.
    fn menu_rename(&mut self, source: MenuSource) {
        let Some(binding) = self.menu_binding(source) else {
            return;
        };
        match source {
            MenuSource::Instruction { pc, .. } => self.begin_address_rename(pc),
            MenuSource::FunctionRow(address) => self.begin_address_rename(address),
            MenuSource::Code { .. } => match self.menu_token(source).map(|t| t.kind.clone()) {
                Some(TokenKind::Call { target }) => self.begin_address_rename(target),
                Some(TokenKind::Local { local: Some(index) }) => {
                    self.begin_local_rename(index);
                }
                _ => return,
            },
            _ => return,
        }
        if let Some(dialog) = &mut self.browser_dialog {
            dialog.menu_context = Some(MenuDraft { source, binding });
        }
    }

    /// The instruction at exactly `pc` in the view rows of `entry` come from.
    fn menu_instruction(&self, entry: u64, pc: u64) -> Option<&Instruction> {
        let (_, listing) = self.row_view(entry)?;
        listing.position(pc).and_then(|row| listing.get(row))
    }

    fn menu_string(&self, source: MenuSource) -> Option<&StringEntry> {
        let (MenuSource::StringRow { index, address } | MenuSource::TreeString { index, address }) =
            source
        else {
            return None;
        };
        self.strings.get(index).filter(|s| s.address == address)
    }

    /// The semantic token under the captured byte of the bound pseudocode.
    fn menu_token(&self, source: MenuSource) -> Option<&SemanticToken> {
        let MenuSource::Code {
            byte: Some(byte), ..
        } = source
        else {
            return None;
        };
        semantics_of(&self.code).token_at(byte)
    }

    fn menu_global(&self, source: MenuSource) -> Option<GlobalToken> {
        let MenuSource::Code {
            line,
            byte: Some(byte),
            ..
        } = source
        else {
            return None;
        };
        let &(start, end) = code_lines(&self.code).get(line)?;
        if !(start..end).contains(&byte) {
            return None;
        }
        self.semantics().global_at(byte).copied()
    }

    /// A display-only navigation hint for exactly one call in a mapped
    /// expression. Nested calls, two unresolved destinations and unmapped
    /// lookalikes must never pick a callee by spelling or address proximity.
    fn menu_indirect(&self, source: MenuSource) -> Option<(u64, crate::model::IndirectTarget)> {
        let MenuSource::Code {
            entry,
            line,
            byte: Some(byte),
        } = source
        else {
            return None;
        };
        let code = self.code.as_ref()?;
        let view = self.view()?;
        let &(start, end) = code.lines().get(line)?;
        if entry != view.address
            || entry != code.address()
            || !(start..end).contains(&byte)
            || matches!(
                self.menu_token(source).map(|t| &t.kind),
                Some(TokenKind::Call { .. })
            )
        {
            return None;
        }
        let addresses = self.semantic.addresses_at(byte);
        if addresses.is_empty() {
            return None;
        }
        let pcs: std::collections::BTreeSet<_> = addresses.iter().copied().collect();
        let mut calls = view.calls.iter().filter(|call| pcs.contains(&call.address));
        let call = calls.next()?;
        let hint = call.inferred?;
        let info = self.info.as_ref()?;
        (calls.next().is_none()
            && self.listing().contains(call.address)
            && call.navigation_target() == Some(hint.target)
            && function_at(&info.functions, hint.target).is_some()
            && crate::call_analysis::code_address(info, hint.target))
        .then_some((call.address, hint))
    }

    fn memory_type_item(&self, address: u64) -> MenuItem {
        let reason = self.memory_type_available(address).err();
        MenuItem::new(MenuCommand::SetType, "Set memory type…")
            .hover(format!("Data at {address:#x}"))
            .enabled(reason.is_none(), reason.as_deref().unwrap_or_default())
    }

    /// The captured pseudocode line, without its line break.
    fn menu_line(&self, line: usize) -> Option<&str> {
        let code = self.code.as_deref()?;
        let &(start, end) = code_lines(&self.code).get(line)?;
        code.text()
            .get(start..end)
            .map(|text| text.trim_end_matches(['\n', '\r']))
    }

    fn menu_items(&self, source: MenuSource) -> MenuGroups {
        let mut groups: MenuGroups = Default::default();
        let [navigation, edit, copy] = &mut groups;
        let Some(info) = self.info.as_ref() else {
            return groups;
        };
        match source {
            MenuSource::Instruction { entry, pc } => {
                let (Some((view, _)), Some(instruction)) =
                    (self.row_view(entry), self.menu_instruction(entry, pc))
                else {
                    return groups;
                };
                let displayed = self.view().is_some_and(|view| view.address == entry);
                if let Some(target) = self.row_follow_target(entry, pc) {
                    navigation.push(
                        MenuItem::new(MenuCommand::GoTo, "Go to target")
                            .hover(format!("{target:x}")),
                    );
                }
                navigation.push(
                    MenuItem::new(MenuCommand::ShowGraph, "Show in Graph")
                        .enabled(self.canvas.is_some() || !displayed, "No graph"),
                );
                let length = instruction.bytes.len() as u64;
                let backed = length > 0 && info.sections.iter().any(|s| s.backs(pc, length));
                navigation.push(
                    MenuItem::new(MenuCommand::ShowHex, "Show in Hex")
                        .enabled(backed, "No file-backed bytes"),
                );
                edit.push(MenuItem::new(MenuCommand::Rename, "Rename…"));
                edit.push(MenuItem::new(MenuCommand::Comment, "Comment…"));
                let targets = crate::xrefs::instruction_targets(
                    Some((info, view)),
                    self.call_index.as_deref(),
                    entry,
                    [pc],
                );
                xref_items(edit, &targets, Some(entry));
                edit.push(MenuItem::listing(Action::Clear));
                if function_at(&info.functions, entry).is_some() {
                    edit.push(MenuItem::listing(Action::Body));
                    edit.push(MenuItem::listing(Action::Remove));
                } else {
                    edit.push(MenuItem::listing(Action::Create));
                }
                let bytes = !instruction.bytes.is_empty();
                copy.push(MenuItem::new(MenuCommand::CopyAddress, "Copy address"));
                copy.push(file_offset_item(info, pc));
                copy.push(
                    MenuItem::new(MenuCommand::CopyBytes, "Copy bytes").enabled(bytes, "No bytes"),
                );
                copy.push(MenuItem::new(
                    MenuCommand::CopyInstruction,
                    "Copy instruction",
                ));
                if self.tab_enabled(Tab::Decode) {
                    copy.push(
                        MenuItem::new(MenuCommand::Decode, "Decode bytes")
                            .enabled(bytes, "No bytes"),
                    );
                }
            }
            MenuSource::Code { entry, line, byte } => {
                if self.menu_line(line).is_none() {
                    return groups;
                }
                if let Some((_, hint)) = self.menu_indirect(source) {
                    navigation.push(
                        MenuItem::new(MenuCommand::GoTo, "Go to inferred target")
                            .hover(hint.description()),
                    );
                }
                let semantics = semantics_of(&self.code);
                let mapped = || {
                    byte.map_or_else(TargetSet::default, |byte| {
                        crate::xrefs::instruction_targets(
                            graph_view(&self.graph).map(|view| (info, view)),
                            self.call_index.as_deref(),
                            entry,
                            self.semantic.addresses_at(byte).iter().copied(),
                        )
                    })
                };
                match self.menu_token(source).map(|t| &t.kind) {
                    Some(&TokenKind::Call { target }) => {
                        navigation.push(
                            MenuItem::new(MenuCommand::GoTo, "Go to target")
                                .hover(format!("{target:x}")),
                        );
                        edit.push(MenuItem::new(MenuCommand::Rename, "Rename…").enabled(
                            function_at(&info.functions, target).is_some(),
                            "No known function",
                        ));
                        let targets = TargetSet::single(XrefTarget {
                            address: target,
                            kind: TargetKind::CallTarget,
                        });
                        xref_items(edit, &targets, Some(entry));
                        copy.push(MenuItem::new(MenuCommand::CopyToken, "Copy token"));
                        copy.push(MenuItem::new(MenuCommand::CopyAddress, "Copy address"));
                    }
                    Some(&TokenKind::Local { local }) => {
                        let local = local.and_then(|index| semantics.locals.get(index));
                        edit.push(match local {
                            Some(local) if local.signature_parameter.is_some() => {
                                MenuItem::new(MenuCommand::Rename, "Edit signature…")
                            }
                            Some(_) => MenuItem::new(MenuCommand::Rename, "Rename…"),
                            None => MenuItem::new(MenuCommand::Rename, "Rename…")
                                .enabled(false, "No storage identity"),
                        });
                        edit.push(
                            MenuItem::new(MenuCommand::SetType, "Set variable type…")
                                .enabled(local.is_some(), "No verified storage identity"),
                        );
                        edit.push(MenuItem::new(MenuCommand::Comment, "Comment…"));
                        xref_items(edit, &mapped(), Some(entry));
                        copy.push(MenuItem::new(MenuCommand::CopyToken, "Copy token"));
                    }
                    None => {
                        if let Some(global) = self.menu_global(source) {
                            edit.push(self.memory_type_item(global.address));
                        } else if let (Some(code), Some(byte)) = (self.code.as_deref(), byte)
                            && let Some(token) = integer(code, byte)
                        {
                            let current = self.integer_formats.replacement(code, token);
                            let shown = current
                                .as_deref()
                                .unwrap_or(&code.text()[token.start..token.end]);
                            for (format, label) in Format::CHOICES {
                                if let Some(value) = format.render(token) {
                                    let mut item =
                                        MenuItem::new(MenuCommand::Integer(Some(format)), label)
                                            .enabled(value != shown, "Current display")
                                            .hover(format!(
                                                "{}-bit integer · {value} · session only",
                                                token.bytes * 8
                                            ));
                                    item.label =
                                        format!("{label} · {}", super::crop(&value, 18)).into();
                                    edit.push(item);
                                }
                            }
                            if current.is_some() {
                                edit.push(MenuItem::new(
                                    MenuCommand::Integer(None),
                                    "Restore original display",
                                ));
                            }
                        }
                        edit.push(MenuItem::new(MenuCommand::Comment, "Comment…"));
                        xref_items(edit, &mapped(), Some(entry));
                        copy.push(MenuItem::new(MenuCommand::CopyLine, "Copy line"));
                    }
                }
            }
            MenuSource::FunctionRow(address) => {
                if function_at(&info.functions, address).is_none() {
                    return groups;
                }
                navigation.push(MenuItem::new(MenuCommand::GoTo, "Go to"));
                edit.push(MenuItem::new(MenuCommand::Rename, "Rename…"));
                edit.push(MenuItem::new(MenuCommand::Comment, "Comment…"));
                xref_items(edit, &TargetSet::default(), Some(address));
                edit.push(MenuItem::listing(Action::Body));
                edit.push(MenuItem::listing(Action::Remove));
                copy.push(MenuItem::new(MenuCommand::CopyRow, "Copy row"));
            }
            MenuSource::TreeFunction(address) => {
                if function_at(&info.functions, address).is_none() {
                    return groups;
                }
                navigation.push(MenuItem::new(MenuCommand::GoTo, "Go to"));
                edit.push(MenuItem::new(
                    MenuCommand::Xrefs(XrefTarget {
                        address,
                        kind: TargetKind::Function,
                    }),
                    "Xrefs to this function",
                ));
                edit.push(MenuItem::listing(Action::Body));
                edit.push(MenuItem::listing(Action::Remove));
                copy.push(MenuItem::new(MenuCommand::CopyRow, "Copy row"));
            }
            MenuSource::StringRow { address, .. } | MenuSource::TreeString { address, .. } => {
                if self.menu_string(source).is_none() {
                    return groups;
                }
                navigation.push(MenuItem::new(MenuCommand::GoTo, "Go to"));
                edit.push(MenuItem::new(
                    MenuCommand::Xrefs(XrefTarget {
                        address,
                        kind: TargetKind::StringStart,
                    }),
                    "Xrefs to…",
                ));
                copy.push(MenuItem::new(MenuCommand::CopyRow, "Copy row"));
            }
            MenuSource::TreeLabel(address) => {
                if self.menu_label(address).is_none() {
                    return groups;
                }
                navigation.push(MenuItem::new(MenuCommand::GoTo, "Go to"));
                copy.push(MenuItem::new(MenuCommand::CopyRow, "Copy row"));
            }
            MenuSource::TreeSection(index) => {
                if info.sections.get(index).is_none() {
                    return groups;
                }
                navigation.push(MenuItem::new(MenuCommand::ShowHex, "Show in Hex"));
                copy.push(MenuItem::new(MenuCommand::CopyRow, "Copy row"));
            }
            MenuSource::Span { address, length } => {
                use crate::program_listing::Row;
                let Some(row) = self.span_row(source) else {
                    return groups;
                };
                let backed = length > 0 && info.sections.iter().any(|s| s.backs(address, length));
                navigation.push(
                    MenuItem::new(MenuCommand::ShowHex, "Show in Hex")
                        .enabled(backed, "No file-backed bytes"),
                );
                match row {
                    Row::Undefined { .. } => {
                        navigation.push(MenuItem::new(MenuCommand::Expand, "Expand"));
                    }
                    Row::Byte { .. } => {
                        navigation.push(MenuItem::new(MenuCommand::Collapse, "Collapse"));
                    }
                    Row::Typed { base, .. } if self.expandable_type(base) => {
                        navigation.push(if self.program.members.contains(&base) {
                            MenuItem::new(MenuCommand::Collapse, "Collapse fields")
                        } else {
                            MenuItem::new(MenuCommand::Expand, "Expand fields")
                        });
                    }
                    _ => {}
                }
                let defined = matches!(row, Row::Defined { .. });
                let typed = matches!(row, Row::Typed { .. });
                if typed && let Some(target) = self.pointer_destination(address) {
                    navigation.push(
                        MenuItem::new(MenuCommand::FollowPointer, "Follow pointer")
                            .hover(format!("Go to {target:#x}")),
                    );
                }
                let executable = backed
                    && info
                        .sections
                        .iter()
                        .any(|s| s.executable && s.backs(address, 1));
                if !defined && !typed && executable {
                    edit.push(MenuItem::listing(Action::Disassemble));
                }
                if !defined && !typed && crate::project::type_abi(info).is_ok() {
                    edit.push(MenuItem::listing(Action::Data));
                    edit.push(MenuItem::listing(Action::Array));
                    if backed {
                        edit.push(MenuItem::listing(Action::String));
                        edit.push(MenuItem::listing(Action::Pointer));
                    }
                }
                if !defined && !typed && self.definitions.cleared(address).is_some() {
                    edit.push(MenuItem::listing(Action::AllowAnalysis));
                }
                if typed || defined || backed {
                    edit.push(MenuItem::listing(Action::Clear));
                }
                if !defined {
                    edit.push(self.memory_type_item(address));
                }
                if let Some(owner) = row
                    .function()
                    .or_else(|| function_at(&info.functions, address).map(|f| f.address))
                    && function_at(&info.functions, owner).is_some()
                {
                    edit.push(MenuItem::listing(Action::Body));
                    edit.push(MenuItem::listing(Action::Remove));
                } else if executable && !typed {
                    edit.push(MenuItem::listing(Action::Create));
                }
                if defined {
                    copy.push(MenuItem::new(
                        MenuCommand::CopyInstruction,
                        "Copy instruction",
                    ));
                }
                let targets = TargetSet::single(XrefTarget {
                    address,
                    kind: TargetKind::Address,
                });
                xref_items(edit, &targets, None);
                copy.push(MenuItem::new(MenuCommand::CopyAddress, "Copy address"));
                copy.push(file_offset_item(info, address));
                if self.span_bytes(source).is_some() {
                    copy.push(MenuItem::new(MenuCommand::CopyBytes, "Copy bytes"));
                }
            }
        }
        groups
    }

    fn menu_label(&self, address: u64) -> Option<&str> {
        self.session
            .as_ref()?
            .annotations
            .get(&address)
            .map(|note| note.label.as_str())
            .filter(|label| !label.is_empty())
    }

    /// Bounded clipboard text from cached values only.
    fn menu_copy_text(&self, source: MenuSource, command: MenuCommand) -> Option<String> {
        let info = self.info.as_ref()?;
        Some(match (source, command) {
            (MenuSource::Instruction { pc, .. }, MenuCommand::CopyAddress) => format!("{pc:#x}"),
            (
                MenuSource::Instruction { pc: address, .. } | MenuSource::Span { address, .. },
                MenuCommand::CopyFileOffset,
            ) => format!(
                "{:#x}",
                crate::file_offsets::offset_of(&info.sections, address)?
            ),
            (MenuSource::Instruction { entry, pc }, MenuCommand::CopyBytes) => {
                hex(&self.menu_instruction(entry, pc)?.bytes)
            }
            (
                MenuSource::Instruction { pc, .. } | MenuSource::Span { address: pc, .. },
                MenuCommand::CopyInstruction,
            ) => {
                let instruction = if let MenuSource::Instruction { entry, .. } = source {
                    self.menu_instruction(entry, pc)?
                } else {
                    self.manual_instruction(pc)?
                };
                let operands = !instruction.operands.is_empty();
                bounded_text([
                    instruction.mnemonic.as_str(),
                    if operands { " " } else { "" },
                    instruction.operands.as_str(),
                ])
            }
            (MenuSource::Code { .. }, MenuCommand::CopyToken) => {
                let token = self.menu_token(source)?;
                bounded_text([code_text_slice(&self.code, token.start, token.end)?])
            }
            (MenuSource::Code { .. }, MenuCommand::CopyAddress) => {
                match self.menu_token(source)?.kind {
                    TokenKind::Call { target } => format!("{target:#x}"),
                    TokenKind::Local { .. } => return None,
                }
            }
            (MenuSource::Code { line, .. }, MenuCommand::CopyLine) => {
                let code = self.code.as_ref()?;
                let start = code.lines().get(line)?.0;
                let text = self
                    .integer_formats
                    .copy(code, start..start + self.menu_line(line)?.len());
                bounded_text([text.as_str()])
            }
            (MenuSource::FunctionRow(address), MenuCommand::CopyRow) => {
                let function = function_at(&info.functions, address)?;
                let (label, _) =
                    super::function_display(self.session.as_ref(), self.symbols(), function);
                let digits = function_digits(info);
                let address = format!("{address:0digits$x}");
                tsv_row([address.as_str(), label])
            }
            (MenuSource::TreeFunction(address), MenuCommand::CopyRow) => {
                let function = function_at(&info.functions, address)?;
                let (label, _) =
                    super::function_display(self.session.as_ref(), self.symbols(), function);
                tsv_row([label])
            }
            (MenuSource::StringRow { address, .. }, MenuCommand::CopyRow) => {
                let string = self.menu_string(source)?;
                let digits = string_digits(Some(info));
                let address = format!("{address:0digits$x}");
                tsv_row([address.as_str(), &string.encoding, &string.text])
            }
            (MenuSource::TreeString { .. }, MenuCommand::CopyRow) => {
                tsv_row([self.menu_string(source)?.text.as_str()])
            }
            (MenuSource::TreeLabel(address), MenuCommand::CopyRow) => {
                tsv_row([self.menu_label(address)?])
            }
            (MenuSource::Span { address, .. }, MenuCommand::CopyAddress) => {
                format!("{address:#x}")
            }
            (MenuSource::Span { .. }, MenuCommand::CopyBytes) => hex(&self.span_bytes(source)?),
            (MenuSource::TreeSection(index), MenuCommand::CopyRow) => {
                let section = info.sections.get(index)?;
                let address = format!("{:x}", section.address);
                tsv_row([section.name.as_str(), address.as_str()])
            }
            _ => return None,
        })
    }
}

/// A validated slice of the displayed pseudocode.
fn code_text_slice(
    code: &Option<super::Shared<PreparedDecompilation>>,
    start: usize,
    end: usize,
) -> Option<&str> {
    code.as_deref()?.text().get(start..end)
}

#[cfg(test)]
mod tests {
    use super::super::tests as fixture;
    use super::super::{BrowserDialogKind, DesktopApp, Tab};
    use super::*;
    use crate::linkage_ui::Place;
    use crate::model::{BasicBlock, CallSite, CodeMapping, FunctionView, Instruction};
    use crate::semantic::{LocalIdentity, LocalStorage, LocalVariable, SemanticInfo};
    use crate::session::Annotation;

    fn instruction(address: u64, bytes: &[u8], mnemonic: &str, operands: &str) -> Instruction {
        Instruction {
            address,
            bytes: bytes.to_vec(),
            mnemonic: mnemonic.into(),
            operands: operands.into(),
        }
    }

    fn view() -> FunctionView {
        FunctionView {
            address: 0x1000,
            blocks: vec![BasicBlock {
                address: 0x1000,
                instructions: vec![
                    instruction(0x1000, &[0x55], "push", "rbp"),
                    instruction(0x1001, &[0xe8, 0x3a, 0, 0, 0], "call", "0x1040"),
                    instruction(0x1006, &[], "nop", ""),
                    instruction(0x1007, &[0xc3], "ret", ""),
                ],
            }],
            edges: vec![],
            calls: vec![CallSite {
                inferred: None,
                address: 0x1001,
                target: Some(0x1040),
                no_return: None,
            }],
            warnings: vec![],
        }
    }

    /// `entry` calls `next` at 0x1001; 0x1006 has no cached bytes.
    fn menu_app() -> DesktopApp {
        let mut app = fixture::keyboard_app();
        fixture::show_view(&mut app, view());
        app.history = vec![Place::Code(0x1000)];
        app.history_index = 0;
        app
    }

    const SOURCE: &str = "void entry(int p) {\n  x(); x();\n  a = b + c + p;\n}\n";

    fn at(needle: &str) -> usize {
        SOURCE.find(needle).unwrap()
    }

    fn identity(offset: u64) -> LocalIdentity {
        LocalIdentity {
            function: 0x1000,
            engine: crate::semantic::LOCAL_FINGERPRINT.into(),
            storage: LocalStorage::Register,
            offset,
            size: 4,
            verification: "a".repeat(64),
        }
    }

    fn mappings() -> Vec<CodeMapping> {
        vec![
            CodeMapping {
                start: at("x();"),
                end: at("x();") + 4,
                addresses: vec![0x1001],
            },
            CodeMapping {
                start: at("a ="),
                end: at("p;") + 2,
                addresses: vec![0x1000, 0x1007],
            },
        ]
    }

    /// Two printed `x` calls with different targets, the second neither a
    /// known function nor mapped; locals with and without storage identity
    /// and a signature parameter.
    fn semantics() -> SemanticInfo {
        let token = |start: usize, kind| SemanticToken {
            start,
            end: start + 1,
            kind,
        };
        let local = |offset, name: &str, signature_parameter| LocalVariable {
            identity: identity(offset),
            name: name.into(),
            signature_parameter,
        };
        SemanticInfo {
            tokens: vec![
                token(at("p)"), TokenKind::Local { local: Some(2) }),
                token(at("x();"), TokenKind::Call { target: 0x1040 }),
                token(at("x();") + 5, TokenKind::Call { target: 0x1080 }),
                token(at("a ="), TokenKind::Local { local: Some(0) }),
                token(at("b +"), TokenKind::Local { local: Some(1) }),
                token(at("c +"), TokenKind::Local { local: None }),
                token(at("p;"), TokenKind::Local { local: Some(2) }),
            ],
            locals: vec![
                local(0, "a", None),
                local(8, "b", None),
                local(16, "p", Some(0)),
            ],
            ..Default::default()
        }
    }

    fn code_app() -> DesktopApp {
        let mut app = menu_app();
        fixture::show_code(&mut app, SOURCE, mappings(), semantics());
        app
    }

    #[derive(Clone, Copy)]
    enum Pane {
        Listing,
        Decompiler,
    }

    struct Desk {
        context: egui::Context,
        app: DesktopApp,
        time: f64,
        size: egui::Vec2,
    }

    impl Desk {
        fn new(app: DesktopApp) -> Self {
            let context = egui::Context::default();
            theme::install(&context);
            context.all_styles_mut(|style| style.animation_time = 0.0);
            Self {
                context,
                app,
                time: 0.0,
                size: egui::vec2(1000.0, 700.0),
            }
        }

        /// One frame of `pane`, then the desktop's end-of-frame release and
        /// shortcut handling.
        fn frame(&mut self, pane: Pane, events: Vec<egui::Event>) -> egui::FullOutput {
            self.time += 1.0;
            let app = &mut self.app;
            let mut output = self.context.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, self.size)),
                    events,
                    time: Some(self.time),
                    ..Default::default()
                },
                |ui| {
                    match pane {
                        Pane::Listing => app.main_panel(ui),
                        Pane::Decompiler => app.side_panel(ui),
                    }
                    app.release_menu(ui.ctx());
                    app.handle_shortcuts(ui.ctx());
                },
            );
            output.textures_delta.clear();
            output
        }

        /// Secondary-clicks `needle` at `byte`, then moves the pointer away;
        /// returns the repainted menu.
        fn open(&mut self, pane: Pane, needle: &str, byte: usize) -> egui::FullOutput {
            if egui::Popup::is_any_open(&self.context) {
                self.frame(pane, vec![escape()]);
            }
            let output = self.frame(pane, vec![]);
            let point = fixture::text_position(&output, needle, byte);
            self.frame(pane, fixture::secondary_events(point));
            self.frame(pane, vec![egui::Event::PointerMoved(egui::pos2(2.0, 2.0))])
        }

        fn choose(&mut self, pane: Pane, menu: &egui::FullOutput, item: &str) -> egui::FullOutput {
            let point = fixture::text_position(menu, item, 0);
            self.frame(pane, fixture::pointer_events(point))
        }

        fn type_editor_labels(&mut self) -> Vec<String> {
            assert!(self.app.type_manager.is_some(), "{}", self.app.status);
            let mut draw = || {
                let mut output = self.context.run_ui(Default::default(), |ui| {
                    self.app.type_manager_window(ui.ctx());
                });
                output.textures_delta.clear();
                fixture::rendered_text(&output)
            };
            let _ = draw();
            draw()
        }

        /// Runs a command of `source` directly, as a stale popup would.
        fn dispatch(&mut self, source: MenuSource, command: MenuCommand) -> egui::FullOutput {
            let app = &mut self.app;
            let mut output = self.context.run_ui(egui::RawInput::default(), |ui| {
                app.finish_menu(None, Some((source, command)), ui.ctx());
            });
            output.textures_delta.clear();
            output
        }
    }

    fn escape() -> egui::Event {
        fixture::key_event(egui::Key::Escape, egui::Modifiers::NONE)
    }

    fn copies(output: &egui::FullOutput) -> Vec<String> {
        output
            .platform_output
            .commands
            .iter()
            .filter_map(|command| match command {
                egui::OutputCommand::CopyText(text) => Some(text.clone()),
                _ => None,
            })
            .collect()
    }

    fn shows(output: &egui::FullOutput, item: &str) -> bool {
        fixture::rendered_text(output)
            .iter()
            .any(|text| text == item)
    }

    /// History, selection and navigation generation.
    fn position(app: &DesktopApp) -> (Vec<Place>, Option<u64>, u64) {
        (app.history.clone(), app.selected, app.selection_generation)
    }

    const CALL: MenuSource = MenuSource::Instruction {
        entry: 0x1000,
        pc: 0x1001,
    };

    #[test]
    fn listing_actions_use_the_clicked_instruction_and_its_owner_without_navigating() {
        for (action, expected) in [
            (Action::Clear, &["0x1001", "0x1006"][..]),
            (Action::Body, &["Entry 0x1000"][..]),
            (Action::Remove, &["Entry 0x1000"][..]),
        ] {
            let mut desk = Desk::new(menu_app());
            desk.app.select_instruction(0x1000);
            let before = position(&desk.app);
            let menu = desk.open(Pane::Listing, "00001001", 3);
            desk.choose(Pane::Listing, &menu, action.label());
            let mut draw = || {
                let mut output = desk
                    .context
                    .run_ui(Default::default(), |ui| desk.app.listing_dialog(ui.ctx()));
                output.textures_delta.clear();
                output
            };
            let _ = draw();
            let output = draw();
            for &label in expected {
                assert!(shows(&output, label), "{label} missing for {action:?}");
            }
            assert_eq!(position(&desk.app), before);
            assert!(desk.app.undo.is_empty());
        }
    }

    #[test]
    fn listing_menu_acts_on_the_clicked_row_and_opening_changes_nothing() {
        let mut desk = Desk::new(menu_app());
        desk.app.select_instruction(0x1000);
        let before = position(&desk.app);
        let menu = desk.open(Pane::Listing, "00001001", 3);
        assert_eq!(position(&desk.app), before, "opening never navigates");
        for item in [
            "Go to target",
            "Show in Graph",
            "Show in Hex",
            "Rename…",
            "Comment…",
            "Xrefs to call target 1040",
            "Xrefs to this function",
            "Copy address",
            "Copy file offset",
            "Copy bytes",
            "Copy instruction",
            "Decode bytes",
        ] {
            assert!(shows(&menu, item), "{item}");
        }
        for (item, expected) in [
            ("Copy address", "0x1001"),
            ("Copy file offset", "0x1"),
            ("Copy bytes", "e8 3a 00 00 00"),
            ("Copy instruction", "call 0x1040"),
        ] {
            let menu = desk.open(Pane::Listing, "00001001", 3);
            let output = desk.choose(Pane::Listing, &menu, item);
            assert_eq!(copies(&output), [expected]);
            // Consumed: later frames neither copy again nor reopen it.
            let output = desk.frame(Pane::Listing, vec![]);
            assert!(copies(&output).is_empty() && !shows(&output, item));
        }
        assert_eq!(position(&desk.app), before, "copies never navigate");

        // Edits target the row's own instruction, never its call target.
        let menu = desk.open(Pane::Listing, "00001001", 3);
        desk.choose(Pane::Listing, &menu, "Rename…");
        let dialog = desk.app.browser_dialog.take().unwrap();
        assert!(matches!(
            dialog.kind,
            BrowserDialogKind::Rename {
                address: 0x1001,
                function: false
            }
        ));
        let menu = desk.open(Pane::Listing, "00001001", 3);
        desk.choose(Pane::Listing, &menu, "Comment…");
        assert!(desk.app.annotations_open && desk.app.focus_comment);
        assert_eq!(desk.app.selected, Some(0x1001));
        assert_eq!(desk.app.history, before.0);

        let menu = desk.open(Pane::Listing, "00001001", 3);
        desk.choose(Pane::Listing, &menu, "Show in Graph");
        assert_eq!(
            (desk.app.tab, desk.app.selected),
            (Tab::Graph, Some(0x1001))
        );
        assert_eq!(desk.app.history, before.0, "a view change is not history");

        desk.app.tab = Tab::Listing;
        let menu = desk.open(Pane::Listing, "00001001", 3);
        desk.choose(Pane::Listing, &menu, "Show in Hex");
        assert_eq!(desk.app.tab, Tab::Hex);
        assert_eq!(desk.app.data_location, Some((0x1001, 5)));
        assert_eq!(
            desk.app.history.last(),
            Some(&Place::Data {
                address: 0x1001,
                length: 5
            })
        );
        let recorded = desk.app.history.len();

        desk.app.tab = Tab::Listing;
        let menu = desk.open(Pane::Listing, "00001001", 3);
        desk.choose(Pane::Listing, &menu, "Go to target");
        assert_eq!(desk.app.history.last(), Some(&Place::Code(0x1040)));
        assert_eq!(desk.app.history.len(), recorded + 1);
    }

    #[test]
    fn unavailable_bytes_and_unbacked_spans_disable_their_commands() {
        let mut app = menu_app();
        app.info.as_mut().unwrap().sections[0].file_size = 7;
        let mut desk = Desk::new(app);
        for (row, disabled) in [
            (
                0x1006,
                &[
                    MenuCommand::CopyBytes,
                    MenuCommand::Decode,
                    MenuCommand::ShowHex,
                ][..],
            ),
            (
                0x1007,
                &[MenuCommand::ShowHex, MenuCommand::CopyFileOffset][..],
            ),
        ] {
            let source = MenuSource::Instruction {
                entry: 0x1000,
                pc: row,
            };
            let groups = desk.app.menu_items(source);
            for item in groups.iter().flatten() {
                assert_eq!(
                    item.enabled,
                    !disabled.contains(&item.command),
                    "{row:x} {}",
                    item.label
                );
            }
            // A disabled item cannot run even from a captured menu.
            desk.open(Pane::Listing, &format!("{row:08x}"), 3);
            let output = desk.dispatch(source, MenuCommand::CopyBytes);
            assert_eq!(copies(&output).is_empty(), row == 0x1006);
        }
        // An instruction without operands copies only its mnemonic.
        desk.open(Pane::Listing, "00001007", 3);
        let output = desk.dispatch(
            MenuSource::Instruction {
                entry: 0x1000,
                pc: 0x1007,
            },
            MenuCommand::CopyInstruction,
        );
        assert_eq!(copies(&output), ["ret"]);
    }

    #[test]
    fn captured_menus_expire_with_their_state_but_survive_repaints() {
        type Change = (&'static str, fn(&mut DesktopApp));
        let changes: [Change; 7] = [
            ("same-entry graph", |app| fixture::show_view(app, view())),
            ("annotation edit", |app| {
                app.edit_annotation(
                    0x1007,
                    Annotation {
                        comment: "changed".into(),
                        ..Default::default()
                    },
                )
                .unwrap()
            }),
            ("undo", |app| app.undo(&egui::Context::default())),
            ("navigation away and back", |app| {
                let context = egui::Context::default();
                app.navigate(0x1040, true, &context);
                app.navigate(0x1000, true, &context);
                fixture::show_view(app, view());
            }),
            ("reopened binary", |app| app.generation += 1),
            ("reference evidence", |app| app.set_call_index(None)),
            ("source pane change", |app| app.tab = Tab::Hex),
        ];
        for (name, change) in changes {
            let mut app = menu_app();
            if name == "undo" {
                app.edit_annotation(
                    0x1007,
                    Annotation {
                        comment: "before".into(),
                        ..Default::default()
                    },
                )
                .unwrap();
            }
            let mut desk = Desk::new(app);
            desk.open(Pane::Listing, "00001001", 3);
            change(&mut desk.app);
            assert!(
                copies(&desk.dispatch(CALL, MenuCommand::CopyAddress)).is_empty(),
                "{name}"
            );
            let output = desk.frame(Pane::Listing, vec![]);
            assert!(!shows(&output, "Copy address"), "{name}");
            assert!(desk.app.menus.active.is_none(), "{name}");
        }
        // Repaints and pointer movement keep a valid capture.
        let mut desk = Desk::new(menu_app());
        desk.open(Pane::Listing, "00001001", 3);
        for x in [100.0, 600.0, 900.0] {
            let output = desk.frame(
                Pane::Listing,
                vec![egui::Event::PointerMoved(egui::pos2(x, 650.0))],
            );
            assert!(shows(&output, "Copy address"));
        }
        assert_eq!(
            copies(&desk.dispatch(CALL, MenuCommand::CopyAddress)),
            ["0x1001"]
        );

        // The same function's pseudocode or graph replaced under a code
        // menu, with generation, navigation and revisions unchanged.
        let token = MenuSource::Code {
            entry: 0x1000,
            line: 1,
            byte: Some(at("x();")),
        };
        for replace in [
            (|app: &mut DesktopApp| fixture::show_code(app, SOURCE, mappings(), semantics()))
                as fn(&mut DesktopApp),
            |app| fixture::show_view(app, view()),
        ] {
            let mut desk = Desk::new(code_app());
            desk.open(Pane::Decompiler, "x(); x();", 2);
            let key = desk.app.xref_key();
            replace(&mut desk.app);
            assert_eq!(desk.app.xref_key(), key);
            assert!(copies(&desk.dispatch(token, MenuCommand::CopyToken)).is_empty());
            assert!(!shows(&desk.frame(Pane::Decompiler, vec![]), "Copy token"));
        }
    }

    #[test]
    fn type_command_targets_the_clicked_local_even_if_another_is_selected() {
        let mut desk = Desk::new(code_app());
        desk.app.select_decompiled_byte(at("a ="));
        assert_eq!(desk.app.selected_local, Some(0));
        let menu = desk.open(Pane::Decompiler, "a = b", 6);
        desk.choose(Pane::Decompiler, &menu, "Set variable type…");
        let labels = desk.type_editor_labels();
        assert!(
            labels.iter().any(|s| s.contains("register 0x8")),
            "{labels:?}"
        );
        assert_eq!(desk.app.selected_local, Some(0));
        assert!(desk.app.types.store().local_types().is_empty());
    }

    #[test]
    fn global_type_menu_uses_the_captured_name_and_render_not_the_selected_instruction() {
        let mut app = menu_app();
        app.info
            .as_mut()
            .unwrap()
            .sections
            .push(crate::model::SectionInfo {
                arm_mode: None,
                name: ".bss".into(),
                address: 0x2000,
                file_offset: 256,
                file_size: 0,
                size: 16,
                executable: false,
            });
        let show = |app: &mut DesktopApp| {
            fixture::show_code(
                app,
                "  same + same;\n",
                vec![
                    CodeMapping {
                        start: 2,
                        end: 6,
                        addresses: vec![0x1000],
                    },
                    CodeMapping {
                        start: 9,
                        end: 13,
                        addresses: vec![0x1007],
                    },
                ],
                SemanticInfo {
                    globals: vec![
                        GlobalToken {
                            start: 2,
                            end: 6,
                            address: 0x2000,
                        },
                        GlobalToken {
                            start: 9,
                            end: 13,
                            address: 0x2008,
                        },
                    ],
                    ..Default::default()
                },
            );
            app.select_decompiled_byte(3);
        };
        show(&mut app);
        let mut desk = Desk::new(app);
        let plain = desk.open(Pane::Decompiler, "same + same", 7);
        assert!(!shows(&plain, "Set memory type…"));
        let menu = desk.open(Pane::Decompiler, "same + same", 10);
        assert!(shows(&menu, "Set memory type…"));
        let source = desk.app.menus.active.as_ref().unwrap().source;
        show(&mut desk.app);
        desk.dispatch(source, MenuCommand::SetType);
        assert!(
            desk.app.type_manager.is_none(),
            "a stale capture must expire"
        );

        let before = position(&desk.app);
        let menu = desk.open(Pane::Decompiler, "same + same", 10);
        desk.choose(Pane::Decompiler, &menu, "Set memory type…");
        let labels = desk.type_editor_labels();
        assert!(labels.iter().any(|s| s == "Data at 0x2008"), "{labels:?}");
        assert_eq!(position(&desk.app), before);
        assert_eq!(desk.app.selected_global.unwrap().address, 0x2000);
        assert!(desk.app.types.store().memory_types().is_empty());
    }

    #[test]
    fn inferred_call_menu_requires_one_mapped_call_and_a_current_graph() {
        let mut app = menu_app();
        let mut graph = view();
        let hint = crate::model::IndirectTarget {
            target: 0x1040,
            pointer_slot: None,
        };
        graph.calls[0].target = None;
        graph.calls[0].inferred = Some(hint);
        fixture::show_view(&mut app, graph.clone());
        let text = "(*action)(); (*action)();";
        fixture::show_code(
            &mut app,
            text,
            vec![CodeMapping {
                start: 0,
                end: 12,
                addresses: vec![0x1000, 0x1001],
            }],
            SemanticInfo::default(),
        );
        let pane = Pane::Decompiler;
        let mut desk = Desk::new(app);
        let label = "Go to inferred target";
        assert!(!shows(&desk.open(pane, text, 16), label));
        let menu = desk.open(pane, text, 4);
        assert!(shows(&menu, label));
        let mut ambiguous = graph.clone();
        ambiguous.calls.push(CallSite {
            address: 0x1000,
            target: None,
            inferred: None,
            no_return: None,
        });
        fixture::show_view(&mut desk.app, ambiguous);
        desk.choose(pane, &menu, label);
        assert_eq!(desk.app.history.len(), 1);
        assert!(!shows(&desk.open(pane, text, 4), label));
        fixture::show_view(&mut desk.app, graph);
        let menu = desk.open(pane, text, 4);
        desk.choose(pane, &menu, label);
        assert_eq!(desk.app.history, [Place::Code(0x1001), Place::Code(0x1040)]);
        desk.app.history_step(false, &desk.context);
        assert_eq!(desk.app.selected, Some(0x1001));
    }

    #[test]
    fn value_menu_uses_the_clicked_occurrence_and_rejects_replaced_code() {
        let mut app = menu_app();
        let text = "65 + 65;";
        let semantics = SemanticInfo {
            integers: [0, 5]
                .map(|start| crate::semantic::IntegerToken {
                    start,
                    end: start + 2,
                    value: 65,
                    bytes: 4,
                })
                .into(),
            ..Default::default()
        };
        fixture::show_code(&mut app, text, vec![], semantics.clone());
        let mut desk = Desk::new(app);
        let pane = Pane::Decompiler;
        let menu = desk.open(pane, text, 6);
        desk.choose(pane, &menu, "Character · 'A'");
        let shown = "65 + 'A';";
        let menu = desk.open(pane, shown, 7);
        let output = desk.choose(pane, &menu, "Copy line");
        assert_eq!(copies(&output), [shown]);
        let menu = desk.open(pane, shown, 5);
        fixture::show_code(&mut desk.app, text, vec![], semantics);
        desk.choose(pane, &menu, "Restore original display");
        assert_eq!(desk.app.undo.len(), 1);
        let output = desk.frame(pane, vec![]);
        assert!(shows(&output, shown));
        desk.app.undo(&desk.context);
        assert!(shows(&desk.frame(pane, vec![]), text));
    }

    #[test]
    fn decompiler_menus_use_only_semantic_identities() {
        let mut desk = Desk::new(code_app());
        let before = position(&desk.app);
        // Equal printed names, different real targets.
        let menu = desk.open(Pane::Decompiler, "x(); x();", 7);
        for item in ["Go to target", "Rename…", "Copy token", "Copy address"] {
            assert!(shows(&menu, item), "{item}");
        }
        let output = desk.choose(Pane::Decompiler, &menu, "Copy address");
        assert_eq!(copies(&output), ["0x1080"]);
        let unknown = MenuSource::Code {
            entry: 0x1000,
            line: 1,
            byte: Some(at("x();") + 5),
        };
        desk.open(Pane::Decompiler, "x(); x();", 7);
        desk.dispatch(unknown, MenuCommand::Rename);
        assert!(desk.app.browser_dialog.is_none(), "no function is invented");

        let menu = desk.open(Pane::Decompiler, "x(); x();", 2);
        desk.choose(Pane::Decompiler, &menu, "Rename…");
        let dialog = desk.app.browser_dialog.take().unwrap();
        assert!(matches!(
            dialog.kind,
            BrowserDialogKind::Rename {
                address: 0x1040,
                function: true
            }
        ));
        assert!(
            desk.app
                .menu_draft_current(dialog.menu_context.as_ref().unwrap())
        );
        assert_eq!(position(&desk.app), before, "the callee is not visited");

        let menu = desk.open(Pane::Decompiler, "a = b", 6);
        desk.choose(Pane::Decompiler, &menu, "Rename…");
        let dialog = desk.app.browser_dialog.take().unwrap();
        assert!(matches!(
            &dialog.kind,
            BrowserDialogKind::RenameLocal { identity: chosen } if *chosen == identity(8)
        ));
        let menu = desk.open(Pane::Decompiler, "a = b", 6);
        assert_eq!(
            copies(&desk.choose(Pane::Decompiler, &menu, "Copy token")),
            ["b"]
        );

        // A printed local without storage identity can only be copied.
        let menu = desk.open(Pane::Decompiler, "a = b", 10);
        assert!(shows(&menu, "Copy token") && !shows(&menu, "Copy address"));
        let source = MenuSource::Code {
            entry: 0x1000,
            line: 2,
            byte: Some(at("c +")),
        };
        assert!(
            desk.app
                .menu_items(source)
                .iter()
                .flatten()
                .any(|item| item.command == MenuCommand::Rename && !item.enabled)
        );
        desk.dispatch(source, MenuCommand::Rename);
        assert!(desk.app.browser_dialog.is_none());
        assert!(
            desk.app
                .menu_items(source)
                .iter()
                .flatten()
                .any(|item| item.command == MenuCommand::SetType && !item.enabled)
        );
        desk.dispatch(source, MenuCommand::SetType);
        assert!(desk.app.type_manager.is_none());

        let menu = desk.open(Pane::Decompiler, "void entry(int p)", 15);
        assert!(shows(&menu, "Edit signature…") && !shows(&menu, "Rename…"));

        // Mapped text that is not a token: no token, address or rename
        // commands, and no first-of-many PC.
        let menu = desk.open(Pane::Decompiler, "a = b", 4);
        for item in ["Copy token", "Copy address", "Rename…"] {
            assert!(!shows(&menu, item), "{item}");
        }
        assert!(shows(&menu, "Xrefs to this function"));
        let output = desk.choose(Pane::Decompiler, &menu, "Copy line");
        assert_eq!(copies(&output), ["  a = b + c + p;"]);
        assert_eq!(position(&desk.app), before, "secondary clicks never select");

        // Legacy pseudocode cannot rename an older selection.
        let mut app = menu_app();
        fixture::show_code(&mut app, SOURCE, vec![], SemanticInfo::default());
        app.select_instruction(0x1007);
        let mut desk = Desk::new(app);
        let menu = desk.open(Pane::Decompiler, "a = b", 6);
        assert!(shows(&menu, "Copy line") && !shows(&menu, "Rename…"));
        assert!(!shows(&menu, "Copy address") && !shows(&menu, "Copy token"));
    }

    #[test]
    fn an_open_or_closing_menu_owns_its_keys_and_runs_once() {
        let key = |key| fixture::key_event(key, egui::Modifiers::NONE);
        let mut desk = Desk::new(menu_app());
        desk.app.select_instruction(0x1000);
        let before = position(&desk.app);
        desk.open(Pane::Listing, "00001001", 3);
        let output = desk.frame(
            Pane::Listing,
            vec![
                key(egui::Key::L),
                key(egui::Key::G),
                key(egui::Key::Space),
                key(egui::Key::X),
                fixture::key_event(egui::Key::Z, egui::Modifiers::COMMAND),
            ],
        );
        assert!(shows(&output, "Copy address"), "the menu stays open");
        assert!(desk.app.browser_dialog.is_none() && desk.app.tab == Tab::Listing);
        assert_eq!(position(&desk.app), before);

        // Keys arriving with the activating click stay with the menu.
        let point = fixture::text_position(&output, "Copy address", 0);
        let mut events = fixture::pointer_events(point);
        events.extend([key(egui::Key::Space), key(egui::Key::L)]);
        let output = desk.frame(Pane::Listing, events);
        assert_eq!(copies(&output), ["0x1001"]);
        assert!(desk.app.browser_dialog.is_none() && desk.app.tab == Tab::Listing);
        // Held repeats and releases neither copy again nor toggle.
        let output = desk.frame(
            Pane::Listing,
            vec![
                egui::Event::Key {
                    key: egui::Key::Space,
                    physical_key: None,
                    pressed: true,
                    repeat: true,
                    modifiers: egui::Modifiers::NONE,
                },
                egui::Event::Key {
                    key: egui::Key::Space,
                    physical_key: None,
                    pressed: false,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        assert!(copies(&output).is_empty() && desk.app.tab == Tab::Listing);
        // Shortcuts return once the menu has closed.
        desk.frame(Pane::Listing, vec![key(egui::Key::Space)]);
        assert_eq!(desk.app.tab, Tab::Graph);

        // Escape dismisses without an action or a selection change.
        desk.app.tab = Tab::Listing;
        desk.open(Pane::Listing, "00001001", 3);
        desk.frame(Pane::Listing, vec![escape()]);
        let output = desk.frame(Pane::Listing, vec![]);
        assert!(!shows(&output, "Copy address") && copies(&output).is_empty());
        assert!(desk.app.menus.active.is_none());
        assert_eq!(position(&desk.app), before);
    }

    #[test]
    fn menu_rename_drafts_are_discarded_when_annotations_change() {
        let mut desk = Desk::new(menu_app());
        let menu = desk.open(Pane::Listing, "00001001", 3);
        desk.choose(Pane::Listing, &menu, "Rename…");
        desk.app.browser_dialog.as_mut().unwrap().text = "renamed".into();
        desk.app
            .edit_annotation(
                0x1007,
                Annotation {
                    comment: "elsewhere".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let app = &mut desk.app;
        let mut output = desk.context.run_ui(
            egui::RawInput {
                events: vec![fixture::key_event(egui::Key::Enter, egui::Modifiers::NONE)],
                ..Default::default()
            },
            |ui| app.browser_dialog(ui.ctx()),
        );
        output.textures_delta.clear();
        assert!(app.browser_dialog.is_none());
        let session = app.session.as_ref().unwrap();
        assert!(
            session
                .annotations
                .get(&0x1001)
                .is_none_or(|n| n.label.is_empty())
        );
    }

    #[test]
    fn menu_rename_draft_expires_after_same_function_graph_refresh() {
        let mut desk = Desk::new(menu_app());
        let menu = desk.open(Pane::Listing, "00001001", 3);
        desk.choose(Pane::Listing, &menu, "Rename…");
        desk.app.browser_dialog.as_mut().unwrap().text = "stale_name".into();
        fixture::show_view(&mut desk.app, view());
        let app = &mut desk.app;
        let mut output = desk.context.run_ui(
            egui::RawInput {
                events: vec![fixture::key_event(egui::Key::Enter, egui::Modifiers::NONE)],
                ..Default::default()
            },
            |ui| app.browser_dialog(ui.ctx()),
        );
        output.textures_delta.clear();
        assert!(app.browser_dialog.is_none());
        assert!(
            app.session
                .as_ref()
                .unwrap()
                .annotations
                .get(&0x1001)
                .is_none_or(|note| note.label.is_empty()),
            "stale menu draft changed the refreshed view"
        );
    }

    #[test]
    fn string_spans_use_the_scanned_length_beyond_a_truncated_preview() {
        let entry = |length, text: &str, encoding: &str| StringEntry {
            length,
            address: 0x1000,
            text: text.into(),
            encoding: encoding.into(),
        };
        assert_eq!(string_span(&entry(Some(600), "abc…", "ASCII")), 600);
        assert_eq!(string_span(&entry(Some(40), "ab…", "UTF-16LE")), 40);
        // Older records size by their preview.
        assert_eq!(string_span(&entry(None, "abcd", "ASCII")), 4);
        assert_eq!(string_span(&entry(None, "abcd", "UTF-16LE")), 8);
        assert_eq!(
            string_span(&entry(Some(u32::MAX), "x…", "ASCII")),
            crate::decode::MAX_INPUT
        );
    }

    #[test]
    fn strings_menus_keep_source_identity_through_sorting_and_filtering() {
        let mut app = menu_app();
        app.strings = [
            (0x1010, "dup"),
            (0x1020, "dup"),
            (0x1030, "zeta"),
            (0x1040, "dup"),
        ]
        .map(|(address, text)| StringEntry {
            length: None,
            address,
            text: text.into(),
            encoding: "utf-8".into(),
        })
        .into();
        app.strings_scanned = true;
        app.string_filter = "dup".into();
        app.rebuild_string_filter();
        app.table_sorts
            .strings
            .set(Some((0, theme::SortDirection::Descending)));
        app.select_string(0x1010);
        app.tab = Tab::Strings;
        let mut desk = Desk::new(app);
        desk.frame(Pane::Listing, vec![]);
        let output = desk.frame(Pane::Listing, vec![]);
        // Descending and filtered: 1040, 1020, 1010; the selection is 1010.
        let digits = string_digits(desk.app.info.as_ref());
        let second = fixture::text_position(&output, &format!("{:0digits$x}", 0x1020), 0);
        desk.frame(Pane::Listing, fixture::secondary_events(second));
        let menu = desk.frame(Pane::Listing, vec![]);
        let output = desk.choose(Pane::Listing, &menu, "Copy row");
        assert_eq!(
            copies(&output),
            [format!("{:0digits$x}\tutf-8\tdup", 0x1020)]
        );
        assert_eq!(desk.app.selected, Some(0x1010), "copying never selects");
        desk.frame(Pane::Listing, vec![]);
        desk.frame(Pane::Listing, fixture::secondary_events(second));
        let menu = desk.frame(Pane::Listing, vec![]);
        desk.choose(Pane::Listing, &menu, "Go to");
        assert_eq!(desk.app.data_location, Some((0x1020, 3)));
        assert_eq!(desk.app.tab, Tab::Hex);
        assert_eq!(
            desk.app.table_sorts.strings.applied(),
            Some((0, theme::SortDirection::Descending))
        );
        assert_eq!(desk.app.string_filter, "dup");
    }

    #[test]
    fn menus_fit_narrow_fractional_screens_and_keep_fixed_rows() {
        let mut desk = Desk::new(menu_app());
        desk.context.set_pixels_per_point(1.25);
        // The full instruction menu exceeds this height at normal spacing.
        desk.size = egui::vec2(360.0, 260.0);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, desk.size);
        let rows = |output: &egui::FullOutput| {
            ["00001000", "00001001", "00001006", "00001007"]
                .map(|row| fixture::text_position(output, row, 0).y)
        };
        let output = desk.frame(Pane::Listing, vec![]);
        let before = rows(&output);
        // The last row, near the bottom-right corner.
        let menu = desk.open(Pane::Listing, "00001007", 7);
        for item in [
            "Comment…",
            "Clear code / data…",
            "Edit function body…",
            "Remove function…",
            "Copy address",
            "Copy file offset",
            "Copy instruction",
            "Decode bytes",
        ] {
            let point = fixture::text_position(&menu, item, 0);
            assert!(screen.contains(point), "{item} at {point:?}");
        }
        assert_eq!(rows(&menu), before, "rows keep their height under a menu");
        let output = desk.choose(Pane::Listing, &menu, "Copy address");
        assert_eq!(copies(&output), ["0x1007"]);
    }

    #[test]
    fn copied_text_is_bounded_and_utf8_safe() {
        let mut app = menu_app();
        let long = format!("{}\t\n", "é".repeat(20_000));
        app.session.as_mut().unwrap().annotations.insert(
            0x1007,
            Annotation {
                label: long.clone(),
                ..Default::default()
            },
        );
        let row = app
            .menu_copy_text(MenuSource::TreeLabel(0x1007), MenuCommand::CopyRow)
            .unwrap();
        assert!(row.len() <= 16 * 1024 && row.ends_with('…'));
        assert!(!row.contains('\t') && !row.contains('\n'));
        let line = format!("int {} = 1;", "é".repeat(20_000));
        fixture::show_code(&mut app, &line, vec![], SemanticInfo::default());
        let copied = app
            .menu_copy_text(
                MenuSource::Code {
                    entry: 0x1000,
                    line: 0,
                    byte: None,
                },
                MenuCommand::CopyLine,
            )
            .unwrap();
        assert!(copied.len() <= 16 * 1024 && copied.ends_with('…'));
        assert!(line.starts_with(copied.trim_end_matches('…')));
    }

    /// The menu view in the Program scope, with a `.data` section whose
    /// second half is zero-filled. Rows: `.text`, `entry`, three
    /// instructions, `??` 0x1008–0x1040, `next` and its pending body,
    /// `.data`, `??` 0x2000–0x2020 and a zero-filled tail.
    fn span_app() -> DesktopApp {
        let mut app = menu_app();
        let info = app.info.as_mut().unwrap();
        info.sections.push(crate::model::SectionInfo {
            arm_mode: None,
            name: ".data".into(),
            address: 0x2000,
            size: 0x40,
            file_offset: 0x100,
            file_size: 0x20,
            executable: false,
        });
        info.file_len = 0x120;
        app.result_scope = Some(0x1000);
        app.tab = Tab::Listing;
        app.set_listing_scope(super::super::program_listing::ListingScope::Program);
        app
    }

    #[test]
    fn copy_file_offset_copies_the_clicked_row_in_both_scopes_and_not_zero_fill() {
        for program in [false, true] {
            let mut app = if program { span_app() } else { menu_app() };
            let info = app.info.as_mut().unwrap();
            info.sections[0].file_offset = 0x400;
            info.file_len = 0x500;
            let mut desk = Desk::new(app);
            desk.app.select_instruction(0x1000);
            let before = position(&desk.app);
            let menu = desk.open(Pane::Listing, "00001007", 3);
            let output = desk.choose(Pane::Listing, &menu, "Copy file offset");
            assert_eq!(copies(&output), ["0x407"], "program {program}");
            assert_eq!(position(&desk.app), before, "copies never navigate");
        }
        let mut desk = Desk::new(span_app());
        // The `??` row at 0x2000 (its length column; the section header
        // also prints 00002000).
        let menu = desk.open(Pane::Listing, "20h", 0);
        let output = desk.choose(Pane::Listing, &menu, "Copy file offset");
        assert_eq!(copies(&output), ["0x100"]);
        // Zero-filled rows show the item disabled.
        let menu = desk.open(Pane::Listing, "00002020", 1);
        assert!(shows(&menu, "Copy file offset"));
        let output = desk.choose(Pane::Listing, &menu, "Copy file offset");
        assert!(copies(&output).is_empty());
        let span = MenuSource::Span {
            address: 0x2020,
            length: 0x20,
        };
        assert!(
            desk.app
                .menu_items(span)
                .iter()
                .flatten()
                .any(|item| item.command == MenuCommand::CopyFileOffset && !item.enabled)
        );
        assert_eq!(
            desk.app.menu_copy_text(span, MenuCommand::CopyFileOffset),
            None
        );
    }

    #[test]
    fn show_in_hex_selects_its_row_first_so_back_returns_there() {
        use crate::program_listing::{Rank, Row};
        let mut desk = Desk::new(span_app());
        assert_eq!(desk.app.selected, Some(0x1000));
        // A `??` row the cursor is not on: right-click alone selects nothing.
        let menu = desk.open(Pane::Listing, "00001008", 1);
        assert_eq!(desk.app.selected, Some(0x1000));
        desk.choose(Pane::Listing, &menu, "Show in Hex");
        assert_eq!(desk.app.tab, Tab::Hex);
        assert_eq!(
            desk.app.history,
            [
                Place::Listing {
                    address: 0x1008,
                    rank: Rank::Body
                },
                Place::Data {
                    address: 0x1008,
                    length: 0x38
                }
            ]
        );
        // An instruction row of the displayed function records itself.
        desk.app.tab = Tab::Listing;
        let menu = desk.open(Pane::Listing, "00001001", 3);
        desk.choose(Pane::Listing, &menu, "Show in Hex");
        assert_eq!(
            desk.app.history[1..],
            [
                Place::Code(0x1001),
                Place::Data {
                    address: 0x1001,
                    length: 5
                }
            ]
        );
        assert!(desk.app.program.follow.is_none());
        let back = egui::Event::Key {
            key: egui::Key::ArrowLeft,
            physical_key: Some(egui::Key::ArrowLeft),
            pressed: false,
            repeat: false,
            modifiers: egui::Modifiers::ALT,
        };
        desk.frame(
            Pane::Listing,
            vec![
                fixture::key_event(egui::Key::ArrowLeft, egui::Modifiers::ALT),
                back,
            ],
        );
        let layout = desk.app.program_layout().unwrap();
        assert!(matches!(
            desk.app.program_cursor(&layout),
            Some(Row::Instruction { start: 0x1001, .. })
        ));
    }

    #[test]
    fn span_menus_show_hex_expand_and_copy_from_byte_rows() {
        let mut desk = Desk::new(span_app());
        // Zero-filled bytes have nothing to show in Hex or expand.
        let menu = desk.open(Pane::Listing, "00002020", 1);
        assert!(shows(&menu, "Show in Hex") && shows(&menu, "Copy address"));
        assert!(!shows(&menu, "Expand"));
        desk.choose(Pane::Listing, &menu, "Show in Hex");
        assert_eq!(desk.app.tab, Tab::Listing, "disabled");
        // From a `??` row with the cursor on it: its exact span.
        let output = desk.frame(Pane::Listing, vec![]);
        let point = fixture::text_position(&output, "00001008", 1);
        desk.frame(Pane::Listing, fixture::pointer_events(point));
        assert_eq!(desk.app.selected, Some(0x1008));
        let menu = desk.open(Pane::Listing, "00001008", 1);
        for item in [
            "Show in Hex",
            "Expand",
            "Xrefs to address 1008",
            "Copy address",
            "Copy file offset",
        ] {
            assert!(shows(&menu, item), "{item}");
        }
        assert!(!shows(&menu, "Copy bytes") && !shows(&menu, "Collapse"));
        desk.choose(Pane::Listing, &menu, "Show in Hex");
        assert_eq!(desk.app.tab, Tab::Hex);
        assert_eq!(desk.app.data_location, Some((0x1008, 0x38)));
        assert_eq!(desk.app.hex.focused_span(), Some((0x1008, 0x38)));
        assert_eq!(
            desk.app.history,
            [
                Place::Listing {
                    address: 0x1008,
                    rank: crate::program_listing::Rank::Body
                },
                Place::Data {
                    address: 0x1008,
                    length: 0x38
                }
            ]
        );
        // Back returns the cursor to the `??` row it left: no function is
        // guessed at a non-entry executable address and nothing is sent.
        // Press and release, so the next press is not a repeat.
        let step = |desk: &mut Desk, key: egui::Key| {
            let release = egui::Event::Key {
                key,
                physical_key: Some(key),
                pressed: false,
                repeat: false,
                modifiers: egui::Modifiers::ALT,
            };
            desk.frame(
                Pane::Listing,
                vec![fixture::key_event(key, egui::Modifiers::ALT), release],
            );
        };
        let back = |desk: &mut Desk| step(desk, egui::Key::ArrowLeft);
        let cursor = |desk: &Desk| {
            let layout = desk.app.program_layout().unwrap();
            desk.app.program_cursor(&layout)
        };
        back(&mut desk);
        assert_eq!((desk.app.tab, desk.app.history_index), (Tab::Listing, 0));
        assert_eq!(desk.app.selected, Some(0x1008));
        assert_eq!(desk.app.result_scope, Some(0x1000), "nothing re-resolved");
        assert!(desk.app.queue.is_empty() && desk.app.pending.is_none());
        assert!(desk.app.data_location.is_none() && desk.app.program.follow.is_none());
        assert!(matches!(
            cursor(&desk),
            Some(crate::program_listing::Row::Undefined { start: 0x1008, .. })
        ));
        // Forward opens the recorded span again.
        step(&mut desk, egui::Key::ArrowRight);
        assert_eq!(desk.app.hex.focused_span(), Some((0x1008, 0x38)));
        // A `.data` row: Back returns to it too, without a Decode read.
        desk.app.tab = Tab::Listing;
        // Its row is just above the zero-filled tail's; the section header
        // also prints 00002000.
        let output = desk.frame(Pane::Listing, vec![]);
        let point =
            fixture::text_position(&output, "00002020", 1) - egui::vec2(0.0, theme::ROW_HEIGHT);
        desk.frame(Pane::Listing, fixture::pointer_events(point));
        assert_eq!(desk.app.selected, Some(0x2000));
        desk.frame(Pane::Listing, fixture::secondary_events(point));
        let menu = desk.frame(
            Pane::Listing,
            vec![egui::Event::PointerMoved(egui::pos2(2.0, 2.0))],
        );
        desk.choose(Pane::Listing, &menu, "Show in Hex");
        assert_eq!(desk.app.hex.focused_span(), Some((0x2000, 0x20)));
        back(&mut desk);
        assert_eq!(
            (desk.app.tab, desk.app.selected),
            (Tab::Listing, Some(0x2000))
        );
        assert!(desk.app.discovery_bytes.is_none() && desk.app.pending.is_none());
        assert!(matches!(
            cursor(&desk),
            Some(crate::program_listing::Row::Undefined { start: 0x2000, .. })
        ));
        assert_eq!(desk.app.result_scope, Some(0x1000));
        // Expand from the menu; then a byte row's own menu.
        let history = desk.app.history.clone();
        let menu = desk.open(Pane::Listing, "00001008", 1);
        desk.choose(Pane::Listing, &menu, "Expand");
        assert_eq!(
            desk.app.program.expanded.covering(0x1008),
            Some((0x1008, 0x1040))
        );
        assert_eq!(desk.app.history, history, "no history");
        let menu = desk.open(Pane::Listing, "00001009", 1);
        assert!(shows(&menu, "Collapse") && !shows(&menu, "Copy bytes"));
        assert!(shows(&menu, "Xrefs to address 1009"));
        // Once the page is loaded, its bytes copy.
        desk.app
            .program
            .bytes
            .accept(0x1000, vec![0xcc; 0x100], 0x1000, &[]);
        let menu = desk.open(Pane::Listing, "00001009", 1);
        let copied = desk.choose(Pane::Listing, &menu, "Copy bytes");
        assert_eq!(copies(&copied), [hex(&[0xcc])]);
        let menu = desk.open(Pane::Listing, "00001009", 1);
        desk.choose(Pane::Listing, &menu, "Show in Hex");
        assert_eq!(desk.app.hex.focused_span(), Some((0x1009, 1)));
        desk.app.tab = Tab::Listing;
        let menu = desk.open(Pane::Listing, "00001009", 1);
        desk.choose(Pane::Listing, &menu, "Collapse");
        assert!(desk.app.program.expanded.is_empty());
    }
}

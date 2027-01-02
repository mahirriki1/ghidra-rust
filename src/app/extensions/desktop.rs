//! Only compiled-in packages can invoke application commands. The manager,
//! shortcuts and palette all resolve to the same desktop action.
use super::*;

mod panels;

fn registration(action: Command) -> Option<(&'static str, &'static str)> {
    BUNDLED.iter().find_map(|p| {
        p.commands
            .iter()
            .find_map(|&(id, _, op)| (op == Op::Desktop(action)).then_some((p.id, id)))
    })
}

impl Package<'_> {
    pub(super) fn open_action(&self) -> Option<Command> {
        self.commands.iter().find_map(|&(_, _, op)| match op {
            Op::Desktop(action) if action.tab().is_some() => Some(action),
            _ => None,
        })
    }
}

impl Catalog {
    pub(super) fn enabled(&self, package: &str) -> bool {
        !self
            .disabled
            .iter()
            .chain(&self.removed)
            .any(|id| id == package)
    }

    pub(in crate::app) fn desktop_action(key: &str) -> Option<Command> {
        let (pkg, cmd) = key.split_once('/')?;
        let package = BUNDLED.iter().find(|m| m.id == pkg)?;
        package.commands.iter().find_map(|&(id, _, op)| match op {
            Op::Desktop(action) if id == cmd => Some(action),
            _ => None,
        })
    }

    pub(super) fn opens_tab(key: &str) -> bool {
        Self::desktop_action(key).and_then(Command::tab).is_some()
    }

    pub(in crate::app) fn action_pinned(&self, action: Command) -> bool {
        registration(action).is_some_and(|(pkg, cmd)| {
            self.pins
                .iter()
                .any(|s| s.split_once('/') == Some((pkg, cmd)))
        })
    }
}

fn tab_command(tab: Tab) -> Option<Command> {
    match tab {
        Tab::Decode => Some(Command::Decode),
        Tab::Crypto => Some(Command::Crypto),
        _ => None,
    }
}

// Session state travels with each program. Pinned commands and dock positions
// belong to desktop preferences and never enter a project snapshot.
#[derive(Default)]
pub(in crate::app) struct ToolTabs {
    state: [Visibility; Tab::ALL.len()],
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Visibility {
    #[default]
    Dormant,
    Open,
    // An in-flight request may populate its original panel without reopening it.
    Dismissed,
}

#[derive(Clone, Copy)]
pub(in crate::app) enum TabAction {
    Pin,
    Close,
}

impl DesktopApp {
    pub(in crate::app) fn action_enabled(&self, action: Command) -> bool {
        registration(action).is_none_or(|(pkg, _)| {
            self.preferences
                .catalog()
                .is_some_and(|cat| cat.enabled(pkg))
        })
    }

    pub(in crate::app) fn tab_enabled(&self, tab: Tab) -> bool {
        tab_command(tab).is_none_or(|action| self.action_enabled(action))
    }

    pub(in crate::app) fn tool_visible(&self, tab: Tab) -> bool {
        tab_command(tab).is_none_or(|action| {
            self.action_enabled(action)
                && (self.tab == tab
                    || self.tool_tabs.state[tab as usize] == Visibility::Open
                    || self
                        .preferences
                        .catalog()
                        .is_some_and(|c| c.action_pinned(action)))
        })
    }

    pub(in crate::app) fn select_tab(&mut self, tab: Tab) {
        if let Some(action) = tab_command(tab) {
            if !self.action_enabled(action) {
                return;
            }
            self.tool_tabs.state[tab as usize] = Visibility::Open;
        }
        self.tab = tab;
    }

    pub(in crate::app) fn expect_tool_result(&mut self, tab: Tab) {
        if self.tool_tabs.state[tab as usize] == Visibility::Dismissed {
            self.tool_tabs.state[tab as usize] = Visibility::Dormant;
        }
    }

    pub(in crate::app) fn focus_tool_result(&mut self, tab: Tab) {
        if self.tool_tabs.state[tab as usize] != Visibility::Dismissed {
            self.select_tab(tab);
        }
    }

    fn close_tool(&mut self, tab: Tab) {
        self.tool_tabs.state[tab as usize] = Visibility::Dismissed;
        if self.tab == tab {
            self.tab = Tab::Listing;
        }
        for selected in &mut self.split_tabs {
            if *selected == tab {
                *selected = Tab::Listing;
            }
        }
    }

    pub(in crate::app) fn reset_tool_tabs(&mut self) {
        self.tool_tabs = ToolTabs::default();
        if tab_command(self.tab).is_some() {
            self.tab = Tab::Listing;
        }
        self.reconcile_tools(true);
    }

    pub(in crate::app) fn reconcile_tools(&mut self, restore_layout: bool) {
        if !self.action_enabled(Command::FindCrypto) {
            self.queue.retain(|q| !matches!(q.request, Request::Crypto));
            if let Some(plan) = &mut self.analysis_plan {
                let before = plan.steps.len();
                plan.steps.retain(|s| *s != AnalysisStep::Crypto);
                plan.total = plan.total.saturating_sub(before - plan.steps.len());
            }
        }
        if !self.action_enabled(Command::Decode)
            && self.discovery_bytes.as_ref().is_some_and(|(_, origin)| {
                origin
                    .bytes
                    .is_some_and(|b| b.destination == ByteDestination::Decode)
            })
        {
            self.discovery_bytes = None;
        }
        for tab in [Tab::Decode, Tab::Crypto] {
            if !self.tab_enabled(tab) {
                self.close_tool(tab);
            } else if restore_layout
                && matches!(self.docks.host(tab), Some(theme::DockPane::Tab(_)))
            {
                self.tool_tabs.state[tab as usize] = Visibility::Open;
            }
        }
    }

    pub(in crate::app) fn tool_controls(
        &self,
        tab: Tab,
    ) -> Vec<theme::DockAction<'static, TabAction>> {
        let Some(action) = tab_command(tab) else {
            return vec![];
        };
        let pinned = self
            .preferences
            .catalog()
            .is_some_and(|c| c.action_pinned(action));
        let enabled = !self.navigation_commands_blocked();
        vec![
            theme::DockAction {
                id: TabAction::Close,
                label: "×",
                tooltip: if pinned {
                    "Unpin before closing this tab"
                } else {
                    "Close tab and keep results"
                },
                enabled: enabled && !pinned,
                priority: 0,
                kind: theme::DockActionKind::Button,
            },
            theme::DockAction {
                id: TabAction::Pin,
                label: "Pin",
                tooltip: "Keep this tab across programs and pin its command in the palette",
                enabled,
                priority: 1,
                kind: theme::DockActionKind::Toggle(pinned),
            },
        ]
    }

    pub(in crate::app) fn tool_control(
        &mut self,
        tab: Tab,
        control: TabAction,
        ctx: &egui::Context,
    ) {
        let Some(action) = tab_command(tab) else {
            return;
        };
        if !self.action_enabled(action) || self.navigation_commands_blocked() {
            return;
        }
        let Some(cat) = self.preferences.catalog() else {
            return;
        };
        match control {
            TabAction::Close if !cat.action_pinned(action) => self.close_tool(tab),
            TabAction::Close => return,
            TabAction::Pin => {
                let Some((pkg, cmd)) = registration(action) else {
                    return;
                };
                let mut next = cat.clone();
                toggle(&mut next.pins, &format!("{pkg}/{cmd}"));
                if let Err(error) = next.validate() {
                    self.status = error;
                    return;
                }
                self.tool_tabs.state[tab as usize] = Visibility::Open;
                self.save_extensions(next, ctx);
            }
        }
        ctx.request_repaint();
    }

    pub(in crate::app) fn puzzle_menu(&mut self, ui: &mut egui::Ui) {
        let enabled = self.preferences.ready() && !self.navigation_commands_blocked();
        let button = Icon::Puzzle.button(ui, "Bundled extensions", enabled, false);
        egui::Popup::menu(&button).show(|ui| {
            ui.set_min_width(210.);
            ui.strong("Bundled extensions");
            ui.separator();
            let Some(cat) = self.preferences.catalog() else {
                return;
            };
            let mut packages = BUNDLED
                .iter()
                .filter(|m| cat.enabled(m.id))
                .collect::<Vec<_>>();
            let pinned = |id: &str| {
                cat.pins
                    .iter()
                    .any(|k| k.split_once('/').is_some_and(|(pkg, _)| pkg == id))
            };
            packages.sort_by_key(|m| (!pinned(m.id), m.open_action().is_none()));
            let mut choice = None;
            ScrollArea::vertical()
                .max_height((ui.ctx().content_rect().height() - 110.).max(80.))
                .show(ui, |ui| {
                    for m in packages {
                        let open = m.open_action();
                        let hint = if open.is_some() {
                            "Open tab"
                        } else {
                            "Commands"
                        };
                        let button = egui::Button::new(m.name).shortcut_text(if pinned(m.id) {
                            "Pinned"
                        } else {
                            hint
                        });
                        if ui.add(button).on_hover_text(m.description).clicked() {
                            choice = Some((m.id, open));
                            ui.close();
                        }
                    }
                });
            ui.separator();
            if ui.button("Manage extensions…").clicked() {
                ui.close();
                self.run_action(Command::Extensions, ui.ctx());
            } else if let Some((id, action)) = choice {
                if let Some(action) = action {
                    self.run_action(action, ui.ctx());
                } else if enabled {
                    self.extensions.query.clear();
                    self.extensions.filter = 0;
                    self.extensions.select(id);
                    self.run_action(Command::Extensions, ui.ctx());
                }
            }
        });
    }
}

#[cfg(test)]
mod tests;

//! Keyboard events and persisted bindings share one canonical representation.
use super::Action;
use eframe::egui::{Event, Key};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::app) struct Chord {
    key: Key,
    ctrl: bool,
    alt: bool,
    shift: bool,
}

impl Chord {
    pub const fn plain(key: Key) -> Self {
        Self {
            key,
            ctrl: false,
            alt: false,
            shift: false,
        }
    }

    pub const fn ctrl(key: Key) -> Self {
        Self {
            ctrl: true,
            ..Self::plain(key)
        }
    }

    pub const fn alt(key: Key) -> Self {
        Self {
            alt: true,
            ..Self::plain(key)
        }
    }

    pub const fn shifted(self) -> Self {
        Self {
            shift: true,
            ..self
        }
    }

    pub fn pressed(event: &Event) -> Option<Self> {
        let Event::Key {
            pressed: true,
            repeat: false,
            key,
            modifiers: m,
            ..
        } = *event
        else {
            return None;
        };
        // Preserve the platform Command equivalents of Save, Undo, Types and
        // Find. Function traversal specifically requires a physical Ctrl.
        if m.mac_cmd && (m.ctrl || !m.command)
            || (m.command && !m.ctrl && matches!(key, Key::ArrowUp | Key::ArrowDown))
        {
            return None;
        }
        Some(Self {
            key,
            ctrl: m.ctrl || m.command,
            alt: m.alt,
            shift: m.shift,
        })
    }

    fn reserved(self) -> bool {
        use Key::*;
        // Never steal text editing, OS window commands, list navigation,
        // and debugger controls.
        if self.ctrl && self.alt {
            return true; // AltGr can type printable characters.
        }
        match self.key {
            Escape | Enter | Tab | Backspace | Delete | Insert | Copy | Cut | Paste | Home
            | End => true,
            PageUp | PageDown => !self.ctrl || self.alt || self.shift,
            ArrowUp | ArrowDown | ArrowLeft | ArrowRight => !self.ctrl && !self.alt,
            F5 | F6 | F9 | F10 | F11 if !self.ctrl && !self.alt => true,
            F4 | Space if self.alt => true,
            A | C | V | X | L if self.ctrl && !self.alt && !self.shift => true,
            _ => false,
        }
    }

    fn encode(self) -> String {
        let mut name = String::new();
        if self.ctrl {
            name.push_str("Ctrl+");
        }
        if self.alt {
            name.push_str("Alt+");
        }
        if self.shift {
            name.push_str("Shift+");
        }
        name.push_str(self.key.name());
        name
    }

    fn decode(text: &str) -> Result<Self, String> {
        let key = text.strip_prefix("Ctrl+").unwrap_or(text);
        let key = key.strip_prefix("Alt+").unwrap_or(key);
        let key = key.strip_prefix("Shift+").unwrap_or(key);
        let key = Key::from_name(key).ok_or("Unknown key name")?;
        let chord = Self {
            key,
            ctrl: text.starts_with("Ctrl+"),
            alt: text.contains("Alt+"),
            shift: text.contains("Shift+"),
        };
        if chord.encode() != text || chord.reserved() {
            return Err(format!("Reserved or invalid shortcut {text}"));
        }
        Ok(chord)
    }

    pub fn label(self) -> String {
        let mut name = self.encode();
        name.truncate(name.len() - self.key.name().len());
        if cfg!(target_os = "macos")
            && self.ctrl
            && !matches!(self.key, Key::ArrowUp | Key::ArrowDown)
        {
            name.replace_range(..4, "Cmd");
        }
        name.push_str(match self.key {
            Key::ArrowLeft => "Left",
            Key::ArrowRight => "Right",
            Key::ArrowUp => "Up",
            Key::ArrowDown => "Down",
            _ => self.key.symbol_or_name(),
        });
        name
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::app) struct Override {
    action: Action,
    // Keep an explicit unbound setting distinct from a missing field.
    key: KeySetting,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum KeySetting {
    Unbound,
    Bound(String),
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub(in crate::app) struct Bindings(Vec<(Action, Option<Chord>)>);

impl Bindings {
    pub fn from_overrides(entries: &[Override]) -> Result<Self, String> {
        let mut map = Self::default();
        for entry in entries {
            if map.0.iter().any(|(action, _)| *action == entry.action) {
                return Err("Duplicate action in keyboard settings".into());
            }
            let key = match &entry.key {
                KeySetting::Unbound => None,
                KeySetting::Bound(text) => Some(Chord::decode(text)?),
            };
            map.0.push((entry.action, key));
        }
        // A saved override from before the pre-comment command takes
        // precedence over its new default binding.
        if !map
            .0
            .iter()
            .any(|(action, _)| *action == Action::PreComment)
            && map
                .0
                .iter()
                .any(|(_, key)| *key == Action::PreComment.default_key())
        {
            map.0.push((Action::PreComment, None));
        }
        // Validate the final map, so swapping two bindings is order independent.
        for action in Action::all() {
            if let Some(chord) = map.get(action) {
                map.check(action, chord)?;
            }
        }
        Ok(map)
    }

    pub fn overrides(&self) -> Vec<Override> {
        self.0
            .iter()
            .map(|&(action, chord)| Override {
                action,
                key: chord.map_or(KeySetting::Unbound, |chord| {
                    KeySetting::Bound(chord.encode())
                }),
            })
            .collect()
    }

    pub fn get(&self, action: Action) -> Option<Chord> {
        self.0
            .iter()
            .find(|(a, _)| *a == action)
            .map_or_else(|| action.default_key(), |(_, key)| *key)
    }

    // Redo historically accepts either key. The alternative follows the
    // default so clearing or replacing the binding frees both combinations.
    fn chords(action: Action, primary: Chord) -> impl Iterator<Item = Chord> {
        std::iter::once(primary).chain(
            (action == Action::Redo && Some(primary) == action.default_key())
                .then_some(Chord::ctrl(Key::Z).shifted()),
        )
    }

    fn matches(&self, action: Action, key: Chord) -> bool {
        self.get(action)
            .is_some_and(|primary| Self::chords(action, primary).any(|chord| chord == key))
    }

    pub fn label(&self, action: Action) -> String {
        let Some(primary) = self.get(action) else {
            return String::new();
        };
        Self::chords(action, primary)
            .map(Chord::label)
            .collect::<Vec<_>>()
            .join(" / ")
    }

    pub fn lookup(&self, event: &Event) -> Option<Action> {
        let key = Chord::pressed(event)?;
        Action::all().find(|&a| self.matches(a, key))
    }

    fn check(&self, action: Action, primary: Chord) -> Result<(), String> {
        for key in Self::chords(action, primary) {
            if key.reserved() || Key::from_name(key.key.name()) != Some(key.key) {
                return Err(format!("{} is reserved or unsupported", key.label()));
            }
            if let Some(used) = Action::all().find(|&a| a != action && self.matches(a, key)) {
                return Err(format!(
                    "{} is assigned to {}. Clear it first.",
                    key.label(),
                    used.label()
                ));
            }
        }
        Ok(())
    }

    pub fn set(&mut self, action: Action, key: Option<Chord>) -> Result<(), String> {
        if let Some(chord) = key {
            self.check(action, chord)?;
        }
        self.0.retain(|(a, _)| *a != action);
        if key != action.default_key() {
            self.0.push((action, key));
        }
        Ok(())
    }
}

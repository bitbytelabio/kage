//! Islands building blocks shared by the tool views.

use std::rc::Rc;

use gpui::{
    component::{
        ActiveTheme, Disableable, Icon, IconName, Selectable, Sizable,
        button::{Button, ButtonVariants, Toggle},
        h_flex,
        input::{Editor, EditorState, Input, InputState},
        menu::{ContextMenuExt, DropdownMenu, PopupMenu, PopupMenuItem},
        popover::Popover,
        scroll::ScrollableElement,
        v_flex,
    },
    prelude::*,
    *,
};

use super::{
    shared::Shared,
    theme::{CALLOUT, HEADLINE, Metrics, TITLE, Typeset},
};

pub(super) fn metrics(cx: &App) -> Metrics {
    cx.global::<Shared>().metrics
}

pub(super) fn ui_size(cx: &App) -> f32 {
    cx.global::<Shared>().ui_size
}

/// The row and tab highlight colours: the stored name and its label.
pub(super) const HIGHLIGHTS: [(&str, &str); 9] = [
    ("red", "Red"),
    ("orange", "Orange"),
    ("yellow", "Yellow"),
    ("green", "Green"),
    ("cyan", "Cyan"),
    ("blue", "Blue"),
    ("purple", "Purple"),
    ("pink", "Pink"),
    ("gray", "Gray"),
];

/// The opaque colour of a `HIGHLIGHTS` name; `None` for `""` or an unknown name. Callers
/// set their own alpha (row tints `color.alpha(0.18)`, tab dots as is).
pub(super) fn highlight_color(name: &str) -> Option<Hsla> {
    let (h, s) = match name {
        "red" => (0., 0.75),
        "orange" => (30., 0.75),
        "yellow" => (55., 0.75),
        "green" => (130., 0.75),
        "cyan" => (185., 0.75),
        "blue" => (215., 0.75),
        "purple" => (275., 0.75),
        "pink" => (320., 0.75),
        "gray" => (0., 0.),
        _ => return None,
    };
    Some(hsla(h / 360., s, 0.55, 1.))
}

/// A strip of tabs; `selected` is highlighted Islands style, `small` for sub-tabs.
pub(super) fn tabs<V: 'static>(
    id: impl Into<ElementId>,
    labels: &[SharedString],
    selected: usize,
    small: bool,
    cx: &Context<V>,
    on: impl Fn(&mut V, usize, &mut Window, &mut Context<V>) + 'static,
) -> Stateful<Div> {
    let on = Rc::new(on);
    h_flex().id(id.into()).flex_none().gap_1().children(
        labels.iter().enumerate().map(|(i, label)| {
            tab_button(("tab", i), i, label, i == selected, small, cx, on.clone())
        }),
    )
}

type TabFn<V> = Rc<dyn Fn(&mut V, usize, &mut Window, &mut Context<V>)>;

fn tab_button<V: 'static>(
    id: impl Into<ElementId>,
    i: usize,
    label: &SharedString,
    active: bool,
    small: bool,
    cx: &Context<V>,
    on: TabFn<V>,
) -> Button {
    let m = metrics(cx);
    let t = cx.theme();
    let height = if small { m.control } else { m.tab - px(6.) };
    Button::new(id)
        .ghost()
        .small()
        .h(height)
        .px_3()
        .rounded(px(6.))
        .accessibility_label(label.clone())
        .selected(active)
        // Every tab has the border, so selecting one never shifts its neighbours.
        .border_1()
        .when(active, |b| {
            b.bg(m.tab_active)
                .border_color(m.tab_active_border)
                .text_color(t.accent_foreground)
        })
        .when(!active, |b| {
            b.border_color(transparent_black())
                .text_color(t.muted_foreground)
        })
        .child(
            div()
                .text_size(px(ui_size(cx)))
                .font_weight(FontWeight::MEDIUM)
                .child(label.clone()),
        )
        .on_click(cx.listener(move |view, _, window, cx| on(view, i, window, cx)))
}

/// [`tabs`] whose tabs open `menu(i, …)` on right-click.
pub(super) fn tabs_with_menu<V: 'static>(
    id: &'static str,
    labels: &[SharedString],
    selected: usize,
    small: bool,
    cx: &Context<V>,
    on: impl Fn(&mut V, usize, &mut Window, &mut Context<V>) + 'static,
    menu: impl Fn(usize, PopupMenu, &mut Window, &mut Context<PopupMenu>) -> PopupMenu + 'static,
) -> Div {
    let on: TabFn<V> = Rc::new(on);
    let menu = Rc::new(menu);
    h_flex()
        .flex_none()
        .gap_1()
        .children(labels.iter().enumerate().map(|(i, label)| {
            let menu = menu.clone();
            div()
                .id((id, labels.len() + i))
                .child(tab_button(
                    (id, i),
                    i,
                    label,
                    i == selected,
                    small,
                    cx,
                    on.clone(),
                ))
                .context_menu(move |m, window, cx| menu(i, m, window, cx))
        }))
}

/// A small on/off toggle whose on state uses the selected-tab treatment (the theme's pressed
/// fill is too faint on the Islands frame).
pub(super) fn toggle(id: &'static str, on: bool, cx: &App) -> Toggle {
    let m = metrics(cx);
    Toggle::new(id)
        .small()
        .h(m.control)
        .min_w(m.control)
        .checked(on)
        .border_1()
        .when(on, |t| {
            t.bg(m.tab_active)
                .border_color(m.tab_active_border)
                .text_color(cx.theme().accent_foreground)
        })
        .when(!on, |t| t.border_color(transparent_black()))
}

/// A rounded panel on the window frame.
pub(super) fn island(cx: &App) -> Div {
    let m = metrics(cx);
    v_flex()
        .size_full()
        .min_w_0()
        .min_h_0()
        .rounded(m.island)
        .bg(cx.theme().background)
        .overflow_hidden()
}

/// The control row at the top of an island.
pub(super) fn toolbar(cx: &App) -> Div {
    let m = metrics(cx);
    h_flex()
        .flex_none()
        .min_h(m.control + px(12.))
        .px_3()
        .gap_2()
        .bg(cx.theme().secondary)
}

/// A section title inside an island.
pub(super) fn heading(label: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .flex_none()
        .typeset(HEADLINE)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(cx.theme().accent_foreground)
        .child(label.into())
}

pub(super) fn sized_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    height: Pixels,
    text_size: f32,
) -> Button {
    let label = label.into();
    Button::new(id)
        .small()
        .h(height)
        .accessibility_label(label.clone())
        .child(
            div()
                .text_size(px(text_size))
                .font_weight(FontWeight::MEDIUM)
                .child(label),
        )
}

pub(super) fn button(id: impl Into<ElementId>, label: impl Into<SharedString>, cx: &App) -> Button {
    sized_button(id, label, metrics(cx).control, ui_size(cx))
}

/// An action button joined to a caret that opens `menu`; both halves are `metrics.control`
/// tall (gpui-component's `DropdownButton` draws a shorter caret).
pub(super) fn split_button(
    id: &'static str,
    main: Button,
    primary: bool,
    menu_label: &'static str,
    disabled: bool,
    menu: impl Fn(PopupMenu, &mut Window, &mut Context<PopupMenu>) -> PopupMenu + 'static,
    cx: &App,
) -> Div {
    let m = metrics(cx);
    let caret = Button::new((id, 1usize))
        .small()
        .h(m.control)
        .w(px(22.))
        .px_0()
        .accessibility_label(menu_label)
        .child(Icon::new(IconName::ChevronDown).xsmall())
        .rounded_tl(px(0.))
        .rounded_bl(px(0.))
        .disabled(disabled)
        .when(primary, |b| {
            b.primary()
                .border_l_1()
                .border_color(cx.theme().background.opacity(0.35))
        })
        .when(!primary, |b| b.border_l_0());
    h_flex()
        .flex_none()
        .child(main.rounded_tr(px(0.)).rounded_br(px(0.)))
        .child(caret.dropdown_menu(menu))
}

pub(super) fn sized_input(
    field: &Entity<InputState>,
    name: &'static str,
    m: Metrics,
    text_size: f32,
) -> Input {
    Input::new(field)
        .aria_label(name)
        .small()
        .min_h(m.control)
        .text_size(px(text_size))
        .bg(m.input_bg)
}

pub(super) fn input(field: &Entity<InputState>, name: &'static str, cx: &App) -> Input {
    sized_input(field, name, metrics(cx), ui_size(cx))
}

/// A small multi-line field: one item per line (header lines may hold `;`).
pub(super) fn lines_field(
    placeholder: &'static str,
    window: &mut Window,
    cx: &mut App,
) -> Entity<EditorState> {
    cx.new(|cx| {
        EditorState::new(window, cx)
            .soft_wrap(false)
            .placeholder(placeholder)
    })
}

/// Shows a [`lines_field`] `w` wide, three lines tall.
pub(super) fn lines_input(
    state: &Entity<EditorState>,
    name: &'static str,
    w: f32,
    cx: &App,
) -> Div {
    let t = cx.theme();
    div()
        .w(px(w))
        .h(px(64.))
        .rounded(t.radius)
        .border_1()
        .border_color(t.border)
        .bg(metrics(cx).input_bg)
        .overflow_hidden()
        .child(
            Editor::new(state)
                .bordered(false)
                .aria_label(name)
                .h(relative(1.)),
        )
}

/// Replaces a [`lines_field`]'s text.
pub(super) fn fill_lines(
    state: &Entity<EditorState>,
    text: impl Into<SharedString>,
    window: &mut Window,
    cx: &mut App,
) {
    let text = text.into();
    state.update(cx, |s, cx| s.set_value(text, window, cx));
}

/// The non-empty trimmed lines of a [`lines_field`].
pub(super) fn field_lines(state: &Entity<EditorState>, cx: &App) -> Vec<String> {
    state
        .read(cx)
        .value()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A muted label before a control.
pub(super) fn label(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .flex_none()
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// The muted label of a property row or form field.
pub(super) fn prop_label(label: &'static str, cx: &App) -> Div {
    div()
        .flex_none()
        .w(px(112.))
        .text_color(cx.theme().muted_foreground)
        .child(label)
}

/// [`prop_label`] followed by an info icon.
pub(super) fn prop_label_help(label: &'static str, help: Popover, cx: &App) -> Div {
    h_flex()
        .flex_none()
        .w(px(112.))
        .gap_1()
        .text_color(cx.theme().muted_foreground)
        .child(label)
        .child(help)
}

/// Help behind an info icon: what a field, script or section does, in full.
pub(super) struct Help {
    pub(super) title: &'static str,
    /// Paragraphs, in order.
    pub(super) text: &'static [&'static str],
    /// Term and meaning rows (script fields, query keys); terms use the mono font.
    pub(super) terms: &'static [(&'static str, &'static str)],
    /// Code shown last in the mono font.
    pub(super) example: Option<&'static str>,
}

/// An info icon that opens `help` in a popover on click.
pub(super) fn help(id: impl Into<ElementId>, help: &'static Help) -> Popover {
    help_popover(id.into(), help.title.into(), move |cx| {
        let t = cx.theme();
        v_flex()
            .gap_2()
            .children(help.text.iter().map(|p| div().child(*p)))
            .when(!help.terms.is_empty(), |el| {
                el.child(
                    v_flex()
                        .gap_1()
                        .children(help.terms.iter().map(|(term, meaning)| {
                            h_flex()
                                .items_start()
                                .gap_3()
                                .child(
                                    div()
                                        .w(px(150.))
                                        .flex_none()
                                        .font_family(t.mono_font_family.clone())
                                        .child(*term),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_color(t.muted_foreground)
                                        .child(*meaning),
                                )
                        })),
                )
            })
            .when_some(help.example, |el, ex| {
                el.child(
                    div()
                        .p_2()
                        .rounded(px(4.))
                        .bg(t.muted)
                        .font_family(t.mono_font_family.clone())
                        .child(ex),
                )
            })
            .into_any_element()
    })
}

/// [`help`] for one paragraph known at run time.
pub(super) fn help_text(
    id: impl Into<ElementId>,
    title: impl Into<SharedString>,
    text: impl Into<SharedString>,
) -> Popover {
    let text = text.into();
    help_popover(id.into(), title.into(), move |_| {
        div().child(text.clone()).into_any_element()
    })
}

fn help_popover(
    id: ElementId,
    title: SharedString,
    body: impl Fn(&App) -> AnyElement + 'static,
) -> Popover {
    Popover::new(id)
        .anchor(Anchor::TopLeft)
        .trigger(
            Button::new("help")
                .ghost()
                .xsmall()
                .icon(IconName::Info)
                .accessibility_label(SharedString::from(format!("Help: {title}"))),
        )
        .content(move |_, _, cx| {
            v_flex()
                .w(px(420.))
                .max_h(px(600.))
                .gap_2()
                .typeset(CALLOUT)
                .child(div().font_weight(FontWeight::SEMIBOLD).child(title.clone()))
                .child(body(cx))
                .overflow_y_scrollbar()
        })
}

/// A label and a value on one line; the value truncates.
pub(super) fn prop(label: &'static str, value: String, cx: &App) -> Div {
    h_flex()
        .gap_2()
        .min_w_0()
        .child(prop_label(label, cx))
        .child(div().flex_1().min_w_0().truncate().child(value))
}

/// A centered empty state: bold title over a muted explanation.
pub(super) fn empty(title: &'static str, body: &'static str, cx: &App) -> Div {
    v_flex()
        .size_full()
        .items_center()
        .justify_center()
        .gap_2()
        .p_4()
        .child(
            div()
                .typeset(TITLE)
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(cx.theme().accent_foreground)
                .child(title),
        )
        .child(
            div()
                .max_w(px(420.))
                .text_center()
                .text_color(cx.theme().muted_foreground)
                .child(body),
        )
}

/// An inline message strip (errors, notes).
pub(super) fn banner(text: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .flex_none()
        .mx_2()
        .my_1()
        .px_3()
        .py_1()
        .rounded(px(6.))
        .bg(color.alpha(0.13))
        .text_color(color)
        .child(text.into())
}

/// A dropdown button showing `options[selected]`; picking an option calls `on`.
pub(super) fn choice<V: 'static>(
    id: impl Into<ElementId>,
    options: &'static [&'static str],
    selected: usize,
    cx: &Context<V>,
    on: impl Fn(&mut V, usize, &mut Window, &mut Context<V>) + 'static,
) -> impl IntoElement {
    let options: Vec<SharedString> = options.iter().map(|&o| o.into()).collect();
    choice_list(id, options, selected, cx, on)
}

/// [`choice`] over options known at run time.
pub(super) fn choice_list<V: 'static>(
    id: impl Into<ElementId>,
    options: Vec<SharedString>,
    selected: usize,
    cx: &Context<V>,
    on: impl Fn(&mut V, usize, &mut Window, &mut Context<V>) + 'static,
) -> impl IntoElement {
    choice_list_opts(id, options, selected, false, None, cx, on)
}

/// Called with the owning view when a [`choice_list_opts`] menu opens.
pub(super) type OnOpen<V> = Rc<dyn Fn(&mut V, &mut Window, &mut Context<V>)>;

/// [`choice_list`] that can be `disabled` and runs `on_open` each time its menu opens.
pub(super) fn choice_list_opts<V: 'static>(
    id: impl Into<ElementId>,
    options: Vec<SharedString>,
    selected: usize,
    disabled: bool,
    on_open: Option<OnOpen<V>>,
    cx: &Context<V>,
    on: impl Fn(&mut V, usize, &mut Window, &mut Context<V>) + 'static,
) -> impl IntoElement {
    let on = Rc::new(on);
    let view = cx.weak_entity();
    let opened = view.clone();
    let current = options.get(selected).cloned().unwrap_or_default();
    button(id, current, cx)
        .ghost()
        .bg(metrics(cx).input_bg)
        .border_1()
        .border_color(cx.theme().input)
        .child(Icon::new(IconName::ChevronDown).xsmall())
        .disabled(disabled)
        .dropdown_menu(move |mut menu, _, _| {
            if options.len() > 16 {
                menu = menu.scrollable(true).max_h(px(360.));
            }
            for (i, option) in options.iter().enumerate() {
                let on = on.clone();
                let view = view.clone();
                menu = menu.item(
                    PopupMenuItem::new(option.clone())
                        .checked(i == selected)
                        .on_click(move |_, window, cx| {
                            let _ = view.update(cx, |v, cx| on(v, i, window, cx));
                        }),
                );
            }
            menu
        })
        .on_open_change(move |open, window, cx| {
            if *open && let Some(f) = &on_open {
                let _ = opened.update(cx, |v, cx| f(v, window, cx));
            }
        })
}

/// `bytes` as canonical `hexdump -C` lines: offset, two groups of 8 hex bytes, `|ASCII|`
/// (`.` if not printable).
pub(super) fn hexdump(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() / 16 * 80 + 80);
    for (line, chunk) in bytes.chunks(16).enumerate() {
        if line > 0 {
            out.push('\n');
        }
        out.push_str(&format!("{:08x}  ", line * 16));
        let mut hex = String::with_capacity(48);
        for (i, b) in chunk.iter().enumerate() {
            if i == 8 {
                hex.push(' ');
            }
            if i > 0 {
                hex.push(' ');
            }
            hex.push_str(&format!("{b:02x}"));
        }
        out.push_str(&format!("{hex:<48}  |"));
        out.extend(chunk.iter().map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            }
        }));
        out.push('|');
    }
    out
}

/// The bytes of a [`hexdump`] (as edited): strips an optional leading `>=4` hex-digit offset
/// and trailing `|ASCII|` preview (or legacy double-space ASCII column), then parses every
/// two-hex-digit token; `Err` holds the first line (1-based) with an invalid token.
pub(super) fn parse_hexdump(text: &str) -> Result<Vec<u8>, usize> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let hex_prefix = trimmed.bytes().take_while(u8::is_ascii_hexdigit).count();
        let (had_offset, mut rest) = if hex_prefix >= 4 && trimmed[hex_prefix..].starts_with("  ") {
            (true, &trimmed[hex_prefix..])
        } else {
            (false, trimmed)
        };
        if let Some(i) = rest.find("  |").or_else(|| rest.find(" |")) {
            rest = &rest[..i];
        } else if had_offset {
            let body = rest.trim_start();
            rest = if let Some(i) = body.find("   ") {
                &body[..i]
            } else if let Some(first) = body.find("  ")
                && let Some(second) = body[first + 2..].find("  ")
            {
                &body[..first + 2 + second]
            } else {
                body
            };
        }
        for token in rest.split_whitespace() {
            let byte = (token.len() == 2)
                .then(|| u8::from_str_radix(token, 16).ok())
                .flatten()
                .ok_or(n + 1)?;
            out.push(byte);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    // `gpui::*` exports its own `test` attribute; tests here are plain ones.
    use std::prelude::v1::test;

    #[test]
    fn hexdump_lines() {
        let dump = hexdump(b"0123456789abcdef\n");
        let lines: Vec<_> = dump.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            "00000000  30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 66  |0123456789abcdef|"
        );
        assert_eq!(lines[1], format!("00000010  0a{}  |.|", " ".repeat(46)));
        assert_eq!(hexdump(b""), "");
    }

    #[test]
    fn hexdump_round_trips() {
        for n in [0usize, 15, 16, 17, 300] {
            let bytes: Vec<u8> = (0..n).map(|i| (i * 37 % 256) as u8).collect();
            assert_eq!(parse_hexdump(&hexdump(&bytes)), Ok(bytes), "{n} bytes");
        }
        assert_eq!(parse_hexdump("00000000  0g"), Err(1));
    }

    #[test]
    fn parse_hexdump_handles_edits_and_offsetless_lines() {
        // Deleting a byte on a line whose ASCII preview looks like hex (`ab`) must not parse `ab`.
        let edited_delete = format!("00000000  61{}  |ab|", " ".repeat(46));
        assert_eq!(parse_hexdump(&edited_delete), Ok(vec![0x61]));
        assert_eq!(parse_hexdump("00000000  61  |ab|"), Ok(vec![0x61]));
        assert_eq!(parse_hexdump("00000000  |ab|"), Ok(vec![]));

        // Inserting a 17th byte onto a full 16-byte line must not truncate past column 58.
        let line17 =
            "00000000  30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 66 ff  |0123456789abcdef|";
        let mut expected = b"0123456789abcdef".to_vec();
        expected.push(0xff);
        assert_eq!(parse_hexdump(line17), Ok(expected));

        // Offset-less hex input is accepted verbatim.
        assert_eq!(parse_hexdump("ff 00"), Ok(vec![0xff, 0x00]));
        assert_eq!(
            parse_hexdump("de ad be ef\n01 02"),
            Ok(vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02])
        );

        // ASCII preview containing `"  |"` itself still strips at the opening preview pipe.
        assert_eq!(parse_hexdump(&hexdump(b"  |")), Ok(b"  |".to_vec()));

        // Legacy (un-piped) hexdump lines still parse cleanly.
        let legacy16 =
            "00000000  30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 66  0123456789abcdef";
        assert_eq!(parse_hexdump(legacy16), Ok(b"0123456789abcdef".to_vec()));
        let legacy_short = format!("00000000  61{}  ab", " ".repeat(46));
        assert_eq!(parse_hexdump(&legacy_short), Ok(vec![0x61]));
    }
}

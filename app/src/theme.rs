use std::borrow::Cow;

use gpui_kit::{
    App, Hsla, Pixels, Styled,
    component::{Theme, ThemeMode},
    px, rgb,
};

use super::{
    preferences::{Density, Preferences, Preset, Tile, hex},
    shared::Shared,
};

pub(super) const SWATCHES: [&str; 5] = ["#3871E1", "#DB612F", "#E07A38", "#2AACB8", "#57A866"];
/// JetBrains Islands blue, the default accent.
const BLUE: u32 = 0x3871e1;

/// Inter, the default UI font, in the weights the views use. GPUI lays out the system font
/// without its small-size tracking, so text set in it looks cramped; Inter's text cut is
/// spaced for 11–15 px.
const INTER: [&[u8]; 4] = [
    include_bytes!("../../assets/fonts/Inter-Regular.ttf"),
    include_bytes!("../../assets/fonts/Inter-Medium.ttf"),
    include_bytes!("../../assets/fonts/Inter-SemiBold.ttf"),
    include_bytes!("../../assets/fonts/Inter-Bold.ttf"),
];

/// Registers the bundled fonts; without them the UI falls back to the system font.
pub(super) fn load_fonts(cx: &App) {
    if let Err(e) = cx
        .text_system()
        .add_fonts(INTER.iter().map(|&font| Cow::Borrowed(font)).collect())
    {
        eprintln!("Cannot load the bundled Inter font: {e:#}");
    }
}

/// One step of the type scale: font size and line height, in points.
#[derive(Clone, Copy)]
pub(super) struct TextStyle {
    size: f32,
    line: f32,
}

/// Secondary metadata: status bar, counters, captions under controls.
pub(super) const CAPTION: TextStyle = TextStyle {
    size: 11.,
    line: 14.,
};
/// Dense rows (event log, issue lists).
pub(super) const CALLOUT: TextStyle = TextStyle {
    size: 12.,
    line: 16.,
};
/// Section titles inside an island.
pub(super) const HEADLINE: TextStyle = TextStyle {
    size: 13.,
    line: 18.,
};
/// Pane and detail titles.
pub(super) const TITLE: TextStyle = TextStyle {
    size: 15.,
    line: 20.,
};
/// Dialog titles.
pub(super) const TITLE2: TextStyle = TextStyle {
    size: 18.,
    line: 24.,
};
/// The launcher subtitle.
pub(super) const TITLE1: TextStyle = TextStyle {
    size: 22.,
    line: 28.,
};
/// The launcher wordmark.
pub(super) const DISPLAY: TextStyle = TextStyle {
    size: 39.,
    line: 44.,
};

/// Sets text from the type scale, so sizes and line heights stay in step across views.
pub(super) trait Typeset: Styled + Sized {
    fn typeset(self, style: TextStyle) -> Self {
        self.text_size(px(style.size)).line_height(px(style.line))
    }
}

impl<E: Styled> Typeset for E {}

#[derive(Clone, Copy)]
pub(super) struct Metrics {
    pub title: Pixels,
    pub tab: Pixels,
    pub status: Pixels,
    pub gutter: Pixels,
    pub control: Pixels,
    pub row: Pixels,
    pub input_bg: Hsla,
    pub icon: Hsla,
    pub tile: Hsla,
    pub ink: Hsla,
    pub shade: Hsla,
    /// The window frame around the islands (title bar, tab strip, status bar, gutters).
    pub frame: Hsla,
    /// Corner radius of an island panel.
    pub island: Pixels,
    pub tab_active: Hsla,
    pub tab_active_border: Hsla,
}

fn contrast(bg: Hsla) -> Hsla {
    let c = bg.to_rgb();
    let linear = |v: f32| {
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    let luminance = 0.2126 * linear(c.r) + 0.7152 * linear(c.g) + 0.0722 * linear(c.b);
    rgb(if luminance > 0.179 {
        0x08090a
    } else {
        0xffffff
    })
    .into()
}

pub(super) fn validate_custom(text: &str, base: &Theme) -> anyhow::Result<()> {
    let file: serde_json::Value = serde_json::from_str(text)?;
    let tokens = file["tokens"]
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("Expected a tokens object."))?;
    anyhow::ensure!(
        tokens.keys().any(|k| matches!(
            k.as_str(),
            "colors" | "typography" | "radius" | "spacing" | "shadow"
        )),
        "No semantic tokens found."
    );
    if let Some(colors) = file["tokens"]["colors"].as_object() {
        for (key, value) in colors {
            let s = value.as_str().unwrap_or_default();
            anyhow::ensure!(
                s.starts_with('#')
                    && matches!(s.len(), 7 | 9)
                    && s[1..].bytes().all(|b| b.is_ascii_hexdigit()),
                "Invalid color: {key}"
            );
        }
    }
    base.clone().apply_semantic_config_str(text)?;
    Ok(())
}

pub(super) fn apply(
    p: &Preferences,
    custom: Option<&str>,
    fonts: &[String],
    cx: &mut App,
) -> Metrics {
    let dark = p.preset == Preset::Dark;
    let pair = |a, b| Hsla::from(rgb(if dark { a } else { b }));
    let [title, tab, status, gutter, control, row, island] = match p.density {
        Density::Compact => [30., 30., 24., 4., 24., 24., 8.],
        Density::Default => [34., 34., 26., 6., 28., 28., 10.],
        Density::Comfortable => [38., 36., 28., 8., 32., 32., 10.],
    }
    .map(px);
    Theme::change(
        if dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        },
        None,
        cx,
    );
    Theme::update(cx, |t| {
        t.radius = px(4.);
        t.radius_lg = px(8.);
        t.title_bar = pair(0x26282c, 0xececec);
        t.title_bar_border = t.title_bar;
        t.tab_bar = pair(0x26282c, 0xfafafa);
        t.background = pair(0x191a1c, 0xffffff);
        t.secondary = pair(0x212326, 0xfafafa);
        t.table_head = pair(0x212326, 0xededed);
        t.table_even = pair(0x1e1f22, 0xf4f4f4);
        t.foreground = pair(0xd1d3d9, 0x303030);
        t.popover = pair(0x26282c, 0xfafafa);
        t.popover_foreground = t.foreground;
        t.secondary_foreground = t.foreground;
        t.muted_foreground = pair(0x9fa2a8, 0x555555);
        t.accent_foreground = pair(0xdddfe4, 0x101010);
        t.border = pair(0x33353b, 0xd5d5d5);
        t.input = pair(0x40434a, 0xbfbfbf);
        t.list_active = pair(0x2a4371, 0xcadff5);
        t.list_hover = pair(0x28292b, 0xe6f1fb);
        t.secondary_hover = t.list_hover;
        t.table = t.background;
        t.table_row_border = t.background;
        t.table_active = t.list_active;
        t.table_hover = t.list_hover;
        t.tab_active = pair(0x233558, 0xd0dffe);
        t.status_bar = t.title_bar;
        t.success = pair(0x6db083, 0x2e8540);
        t.warning = pair(0xd59637, 0xb88014);
        t.danger = pair(0xe4656e, 0xcf3636);
        t.info = pair(0x71a1fe, 0x2675bf);
        t.primary = rgb(BLUE).into();
        t.primary_hover = rgb(0x538af9).into();
        t.primary_active = rgb(0x2f5eb9).into();
        if let Some(text) = custom {
            t.apply_semantic_config_str(text)
                .expect("validated semantic theme");
        }
        let accent = p.accent.as_deref().and_then(hex);
        if let Some(color) = accent {
            t.primary = rgb(color).into();
        }
        if custom.is_none() || accent.is_some() {
            t.ring = t.primary;
        }
        if t.primary != Hsla::from(rgb(BLUE)) {
            t.primary_hover = Hsla {
                l: (t.primary.l + 0.07).min(1.),
                ..t.primary
            };
            t.primary_active = Hsla {
                l: (t.primary.l - 0.07).max(0.),
                ..t.primary
            };
        }
        t.primary_foreground = if t.primary == Hsla::from(rgb(BLUE)) {
            rgb(0xffffff).into()
        } else {
            contrast(t.primary)
        };
        t.button = pair(0x191a1c, 0xededed);
        t.button_hover = pair(0x2e2f32, 0xe1e1e1);
        t.button_active = t.list_active;
        t.button_foreground = t.foreground;
        t.button_primary = t.primary;
        t.button_primary_hover = t.primary_hover;
        t.button_primary_active = t.primary_active;
        t.button_primary_foreground = t.primary_foreground;
        t.font_family = if fonts.contains(&p.ui_font) {
            p.ui_font.clone().into()
        } else {
            ".SystemUIFont".into()
        };
        t.mono_font_family = if fonts.contains(&p.mono_font) {
            p.mono_font.clone().into()
        } else {
            "SF Mono".into()
        };
        t.font_size = px(p.ui_size);
        t.mono_font_size = px(p.mono_size);
    });
    let t = Theme::global(cx);
    let tile = match p.tile {
        Tile::Neutral => pair(0x48494b, 0xdfe1e5),
        Tile::Accent => t.primary,
        Tile::Transparent => t.title_bar.alpha(0.),
    };
    let metrics = Metrics {
        title,
        tab,
        status,
        gutter,
        control,
        row,
        tile,
        ink: contrast(if p.tile == Tile::Transparent {
            t.title_bar
        } else {
            tile
        }),
        icon: pair(0xc4c7c8, 0x505050),
        input_bg: pair(0x191a1c, 0xffffff),
        shade: pair(0x08090a, 0x1e1f22).alpha(0.46),
        frame: t.title_bar,
        island,
        tab_active: pair(0x233558, 0xd0dffe),
        tab_active_border: pair(0x2e4d89, 0xa7c5ff),
    };
    if cx.has_global::<Shared>() {
        let shared = cx.global_mut::<Shared>();
        shared.metrics = metrics;
        shared.ui_size = p.ui_size;
    }
    metrics
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_theme_is_not_an_empty_or_partial_override() {
        let t = Theme::default();
        for bad in [
            "{",
            "{}",
            r##"{"tokens":{"colors":{"primary":"#ZZZZZZ"}}}"##,
        ] {
            assert!(validate_custom(bad, &t).is_err());
        }
        validate_custom(r##"{"tokens":{"colors":{"primary":"#ABCDEF"}}}"##, &t).unwrap();
    }
}

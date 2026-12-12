use gpui_kit::{
    App, Hsla, Pixels,
    component::{Theme, ThemeMode},
    px, rgb,
};

use super::preferences::{Density, Preferences, Preset, Tile, hex};

pub(super) const SWATCHES: [&str; 5] = ["#DB612F", "#3574F0", "#E07A38", "#2AACB8", "#57A866"];
const ORANGE: u32 = 0xdb612f;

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
    let [title, tab, status, gutter, control, row] = match p.density {
        Density::Compact => [30., 30., 24., 5., 24., 24.],
        Density::Default => [34., 34., 26., 6., 28., 28.],
        Density::Comfortable => [38., 36., 28., 8., 32., 32.],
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
        t.radius_lg = px(4.);
        t.title_bar = pair(0x141414, 0xececec);
        t.title_bar_border = t.title_bar;
        t.tab_bar = pair(0x323334, 0xfafafa);
        t.background = pair(0x2b2b2b, 0xffffff);
        t.secondary = pair(0x323334, 0xfafafa);
        t.table_head = pair(0x424244, 0xededed);
        t.table_even = pair(0x333333, 0xf4f4f4);
        t.foreground = pair(0xced2d3, 0x303030);
        t.popover = t.secondary;
        t.popover_foreground = t.foreground;
        t.secondary_foreground = t.foreground;
        t.muted_foreground = pair(0xaeb0b2, 0x555555);
        t.accent_foreground = pair(0xd6d9da, 0x101010);
        t.border = pair(0x545557, 0xd5d5d5);
        t.input = pair(0x68696b, 0xbfbfbf);
        t.list_active = pair(0x244d70, 0xcadff5);
        t.list_hover = pair(0x3c434b, 0xe6f1fb);
        t.secondary_hover = t.list_hover;
        t.success = pair(0x57a866, 0x2e8540);
        t.warning = pair(0xe0a838, 0xb88014);
        t.danger = pair(0xe05252, 0xcf3636);
        t.info = pair(0x56a8f5, 0x2675bf);
        t.primary = rgb(ORANGE).into();
        t.ring = pair(0x2484c6, 0x2266a5);
        t.primary_hover = rgb(0xee713c).into();
        t.primary_active = rgb(0xbe4b1c).into();
        if let Some(text) = custom {
            t.apply_semantic_config_str(text)
                .expect("validated semantic theme");
        }
        if let Some(color) = p.accent.as_deref().and_then(hex) {
            t.primary = rgb(color).into();
            t.ring = t.primary;
        }
        if t.primary != Hsla::from(rgb(ORANGE)) {
            t.primary_hover = Hsla {
                l: (t.primary.l + 0.07).min(1.),
                ..t.primary
            };
            t.primary_active = Hsla {
                l: (t.primary.l - 0.07).max(0.),
                ..t.primary
            };
        }
        t.primary_foreground = if t.primary == Hsla::from(rgb(ORANGE)) {
            rgb(0xffffff).into()
        } else {
            contrast(t.primary)
        };
        t.button = t.table_head;
        t.button_hover = pair(0x505154, 0xe1e1e1);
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
    Metrics {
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
        input_bg: pair(0x303032, 0xffffff),
        shade: pair(0x08090a, 0x1e1f22).alpha(0.46),
    }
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

use std::{f32::consts::PI, sync::Arc, time::Duration};

use anyhow::Context as _;
use gpui_kit::{
    Animation, AnimationExt, AnyElement, DevicePixels, Div, Hsla, IntoElement, ObjectFit,
    ParentElement, RenderImage, Styled, StyledImage, SvgRenderer, SvgSize, div, img, px, size,
};
use image::{Frame, RgbaImage};

/// The logo: the head with its eyes cut out. It is split in two layers, the head in the theme
/// ink and the eyes in the accent, so the eyes can blink.
const HEAD: &str = include_str!("../../assets/brand/kage-head.svg");
/// Vertical centre of the eyes, as a fraction of the head's height; lids close toward it.
const EYE_LINE: f32 = 0.587;

/// Eye-lid keyframes: openness (1 = open) and how long it holds, in milliseconds.
/// Each pattern ends open, resting until the next one.
pub(super) const BLINKS: [&[(f32, u64)]; 4] = [
    &[(0.45, 35), (0.08, 60), (0.45, 35), (1., 3200)],
    &[
        (0.3, 40),
        (1., 70),
        (0.3, 40),
        (1., 90),
        (0.55, 30),
        (1., 2600),
    ],
    &[(0.45, 35), (0.08, 60), (0.45, 35), (1., 4200)],
    &[(0.08, 70), (1., 120), (0.08, 70), (1., 3600)],
];

/// Head and eyes, each at the small (22 px) and large (40 px) size.
type Layers = [[Arc<RenderImage>; 2]; 2];
/// Head in `ink`, eyes in `glow`, and the head again in `glow` for the flames.
type Tinted = [[Arc<RenderImage>; 2]; 3];
/// How long the head burns after a click.
const FLARE: Duration = Duration::from_millis(1400);

pub(super) struct Brand {
    source: Layers,
    /// The layers recoloured for `(ink, glow)`.
    tinted: Option<((Hsla, Hsla), Tinted)>,
    /// How open the eyes are: 1 is open, 0 shut.
    pub lid: f32,
    /// Clicks on the logo; each one restarts the flare.
    pub flare: usize,
    pub scale: f32,
}

fn render(buffer: RgbaImage) -> Arc<RenderImage> {
    Arc::new(RenderImage::new([Frame::new(buffer)]))
}

/// Paints every pixel of `src` in `color`, keeping its alpha.
fn recolour(src: &RenderImage, color: Hsla) -> Arc<RenderImage> {
    let c = color.to_rgb();
    let side = src.size(0).width.0 as u32;
    let mut pixels = RgbaImage::from_raw(side, side, src.as_bytes(0).unwrap().to_vec()).unwrap();
    for pixel in pixels.pixels_mut() {
        pixel.0[..3].copy_from_slice(&[(c.b * 255.) as u8, (c.g * 255.) as u8, (c.r * 255.) as u8]);
    }
    render(pixels)
}

impl Brand {
    pub(super) fn load(renderer: &SvgRenderer, scale: f32) -> anyhow::Result<Self> {
        let path = HEAD
            .split_once(" d=\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(d, _)| d)
            .context("logo without a path")?;
        let (outline, eyes) = path.split_once(" M").context("logo without eyes")?;
        let layer = |d: &str| -> anyhow::Result<_> {
            let svg = renderer.parse_svg(HEAD.replacen(path, d, 1).as_bytes())?;
            let slot = |side: f32| -> anyhow::Result<_> {
                let edge = DevicePixels((side * scale).round() as i32);
                Ok(renderer.render_parsed(&svg, SvgSize::ExactSize(size(edge, edge)))?)
            };
            Ok([slot(22.)?, slot(40.)?])
        };
        Ok(Self {
            source: [layer(outline)?, layer(&format!("M{eyes}"))?],
            tinted: None,
            lid: 1.,
            flare: 0,
            scale,
        })
    }

    /// Recolours the head with `ink` and the eyes with `glow`.
    pub(super) fn tint(&mut self, ink: Hsla, glow: Hsla) {
        if self.tinted.as_ref().map(|(colors, _)| *colors) == Some((ink, glow)) {
            return;
        }
        let [head, eyes] = &self.source;
        let layers = [
            head.each_ref().map(|src| recolour(src, ink)),
            eyes.each_ref().map(|src| recolour(src, glow)),
            head.each_ref().map(|src| recolour(src, glow)),
        ];
        self.tinted = Some(((ink, glow), layers));
    }

    pub(super) fn mark(&self, large: bool) -> AnyElement {
        let slot = usize::from(large);
        let [head, eyes, aura] = match &self.tinted {
            Some((_, layers)) => layers.each_ref().map(|layer| layer[slot].clone()),
            None => {
                [&self.source[0], &self.source[1], &self.source[0]].map(|layer| layer[slot].clone())
            }
        };
        let side = if large { 40. } else { 22. };
        let tile = div().flex_none().relative().size(px(side));
        if self.flare == 0 {
            return face(tile, head, eyes, side, self.lid, 0., 0.).into_any_element();
        }
        // Burning: the eyes stay wide open, the head shakes, and copies of it in the glow
        // lick upward as flames over an ember shadow, all dying out by the end.
        tile.with_animation(
            ("flare", self.flare),
            Animation::new(FLARE),
            move |tile, p| {
                let fade = 1. - p;
                let shadow = 1.45 + 0.1 * (p * 9. * PI).sin();
                let mut tile = tile.child(flame(&aura, side, shadow, 0., 0.3 * fade));
                for k in 0..3 {
                    let rise = (p * 3. + k as f32 / 3.) % 1.;
                    let flicker = 0.75 + 0.25 * (p * 70. + k as f32 * 2.1).sin();
                    tile = tile.child(flame(
                        &aura,
                        side,
                        1.05 + 0.3 * rise,
                        side * 0.4 * rise,
                        (1. - rise) * fade * flicker * 0.85,
                    ));
                }
                let shake = side * 0.07 * fade * (p * 22. * PI).sin();
                let jump = -side * 0.08 * (p * PI).sin();
                face(tile, head.clone(), eyes.clone(), side, 1., shake, jump)
            },
        )
        .into_any_element()
    }
}

/// The head with its eyes, `lid` open, moved by `(dx, dy)`.
fn face(
    tile: Div,
    head: Arc<RenderImage>,
    eyes: Arc<RenderImage>,
    side: f32,
    lid: f32,
    dx: f32,
    dy: f32,
) -> Div {
    let lid = lid.clamp(0., 1.);
    tile.child(img(head).absolute().top(px(dy)).left(px(dx)).size(px(side)))
        .child(
            img(eyes)
                .absolute()
                .left(px(dx))
                .top(px(dy + side * EYE_LINE * (1. - lid)))
                .w(px(side))
                .h(px(side * lid))
                .object_fit(ObjectFit::Fill),
        )
}

/// A glowing copy of the head, `scale` times larger, raised by `rise`, anchored at its chin.
fn flame(
    aura: &Arc<RenderImage>,
    side: f32,
    scale: f32,
    rise: f32,
    opacity: f32,
) -> impl IntoElement {
    let size = side * scale;
    img(aura.clone())
        .absolute()
        .left(px((side - size) / 2.))
        .top(px(side - size - rise))
        .size(px(size))
        .opacity(opacity.clamp(0., 1.))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_and_eyes_are_tinted_apart_on_clear_ground() {
        let renderer = SvgRenderer::new(Arc::new(gpui_kit::assets::Assets));
        let mut logo = Brand::load(&renderer, 1.).unwrap();
        assert_eq!(logo.source[0][0].size(0).width.0, 22);
        logo.tint(
            gpui_kit::rgb(0xff0000).into(),
            gpui_kit::rgb(0x0000ff).into(),
        );
        let (_, [head, eyes, _]) = logo.tinted.expect("the logo follows the theme");
        let painted = |image: &RenderImage, channel: usize| {
            let pixels = image.as_bytes(0).unwrap();
            assert_eq!(pixels[3], 0, "no ground behind the logo");
            pixels
                .as_chunks::<4>()
                .0
                .iter()
                .any(|p| p[3] == 255 && p[channel] == 255)
        };
        // Pixels are BGRA.
        assert!(painted(&head[1], 2), "the head is painted in the ink");
        assert!(painted(&eyes[1], 0), "the eyes are painted in the glow");
    }
}

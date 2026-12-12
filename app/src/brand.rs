use std::{fs, path::Path, sync::Arc};

use gpui_kit::{
    DevicePixels, Div, Hsla, ParentElement, RenderImage, Styled, SvgRenderer, SvgSize, div, img,
    prelude::FluentBuilder as _, px, size,
};
use image::{Frame, ImageFormat, RgbaImage, imageops};

use super::theme::Metrics;

/// The default logo: the whole head on no ground, always tinted with the theme ink.
const HEAD: &[u8] = include_bytes!("../../assets/brand/kage-head.svg");

pub(super) struct Brand {
    source: [Arc<RenderImage>; 2],
    tinted: Option<(Hsla, [Arc<RenderImage>; 2])>,
    /// The default head: no tile, always tinted.
    default: bool,
    pub scale: f32,
}

fn render(buffer: RgbaImage) -> Arc<RenderImage> {
    Arc::new(RenderImage::new([Frame::new(buffer)]))
}

fn centered(side: u32, fitted: RgbaImage) -> Arc<RenderImage> {
    let (width, height) = fitted.dimensions();
    if (width, height) == (side, side) {
        return render(fitted);
    }
    let mut square = RgbaImage::new(side, side);
    imageops::replace(
        &mut square,
        &fitted,
        ((side - width) / 2).into(),
        ((side - height) / 2).into(),
    );
    render(square)
}

impl Brand {
    pub(super) fn load(
        path: Option<&Path>,
        renderer: &SvgRenderer,
        scale: f32,
    ) -> anyhow::Result<Self> {
        let bytes = path.map(fs::read).transpose()?;
        let bytes = bytes.as_deref().unwrap_or(HEAD);
        let default = path.is_none();
        // The head fills the whole tile slot (side + 4); other logos sit on a tile.
        let (small, large) = if default { (22., 40.) } else { (18., 36.) };
        let small = (small * scale).round() as u32;
        let large = (large * scale).round() as u32;
        let source = if bytes.starts_with(b"\x89PNG") {
            let png = image::load_from_memory_with_format(bytes, ImageFormat::Png)?.into_rgba8();
            [small, large].map(|side| {
                let ratio = side as f32 / png.width().max(png.height()) as f32;
                let width = ((png.width() as f32 * ratio).round() as u32).max(1);
                let height = ((png.height() as f32 * ratio).round() as u32).max(1);
                let mut fitted =
                    imageops::resize(&png, width, height, imageops::FilterType::Lanczos3);
                for pixel in fitted.pixels_mut() {
                    pixel.0.swap(0, 2);
                }
                centered(side, fitted)
            })
        } else {
            let svg = renderer.parse_svg(bytes)?;
            // ExactSize stretches both axes. Measure once with the aspect-preserving mode.
            let probe = if path.is_some() {
                let edge = DevicePixels(large as i32);
                Some(renderer.render_parsed(&svg, SvgSize::Size(size(edge, edge)))?)
            } else {
                None
            };
            let slot = |side: u32| -> anyhow::Result<_> {
                let edge = DevicePixels(side as i32);
                let Some(probe) = &probe else {
                    return Ok(renderer.render_parsed(&svg, SvgSize::ExactSize(size(edge, edge)))?);
                };
                let dimensions = probe.size(0);
                let w = dimensions.width.0 as f32;
                let h = dimensions.height.0 as f32;
                let fit =
                    |v: f32| DevicePixels((v * side as f32 / w.max(h)).round().max(1.) as i32);
                let target = size(fit(w), fit(h));
                let image = if dimensions == target {
                    probe.clone()
                } else {
                    renderer.render_parsed(&svg, SvgSize::ExactSize(target))?
                };
                if target == size(edge, edge) {
                    return Ok(image);
                }
                let fitted = RgbaImage::from_raw(
                    target.width.0 as u32,
                    target.height.0 as u32,
                    image.as_bytes(0).unwrap().to_vec(),
                )
                .unwrap();
                Ok(centered(side, fitted))
            };
            [slot(small)?, slot(large)?]
        };
        Ok(Self {
            source,
            tinted: None,
            default,
            scale,
        })
    }

    /// Recolours the logo with `ink`: the default head always, other logos when `auto`.
    pub(super) fn tint(&mut self, ink: Hsla, auto: bool) {
        let ink = (self.default || auto).then_some(ink);
        if self.tinted.as_ref().map(|(color, _)| *color) == ink {
            return;
        }
        self.tinted = ink.map(|ink| {
            let c = ink.to_rgb();
            let images = self.source.each_ref().map(|src| {
                let side = src.size(0).width.0 as u32;
                let mut pixels =
                    RgbaImage::from_raw(side, side, src.as_bytes(0).unwrap().to_vec()).unwrap();
                for pixel in pixels.pixels_mut() {
                    pixel.0[..3].copy_from_slice(&[
                        (c.b * 255.) as u8,
                        (c.g * 255.) as u8,
                        (c.r * 255.) as u8,
                    ]);
                }
                render(pixels)
            });
            (ink, images)
        });
    }

    pub(super) fn mark(&self, m: Metrics, large: bool) -> Div {
        let images = self
            .tinted
            .as_ref()
            .map_or(&self.source, |(_, images)| images);
        let side = if large { 36. } else { 18. };
        div()
            .flex_none()
            .flex()
            .items_center()
            .justify_center()
            .size(px(side + 4.))
            .rounded(px(if large { 8. } else { 5. }))
            .when(!self.default, |d| d.bg(m.tile))
            .child(
                img(images[usize::from(large)].clone()).size(px(if self.default {
                    side + 4.
                } else {
                    side
                })),
            )
    }

    /// Whether the default head shows (tile style and tint apply to custom logos only).
    pub(super) fn is_default(&self) -> bool {
        self.default
    }
}

#[cfg(test)]
mod tests {
    use super::super::project::Fixture;
    use super::*;

    #[test]
    fn wide_svg_is_centered_and_brand_png_loads() {
        let renderer = SvgRenderer::new(Arc::new(gpui_kit::assets::Assets));
        let tmp = Fixture::new("wide");
        let path = tmp.0.join("wide.svg");
        fs::write(&path,r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 10"><rect width="40" height="10"/></svg>"#).unwrap();
        let logo = Brand::load(Some(&path), &renderer, 1.).unwrap();
        let pixels = logo.source[1].as_bytes(0).unwrap();
        assert_eq!(pixels[3], 0);
        assert_eq!(pixels[18 * 36 * 4 + 3], 255);
        let icon =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../assets/brand/icons/kage-icon-192.png");
        let png = Brand::load(Some(&icon), &renderer, 2.).unwrap();
        assert!(
            png.source[0]
                .as_bytes(0)
                .unwrap()
                .as_chunks::<4>()
                .0
                .iter()
                .any(|p| p[3] > 0)
        );
    }

    #[test]
    fn missing_logo_leaves_cached_mark_intact() {
        let renderer = SvgRenderer::new(Arc::new(gpui_kit::assets::Assets));
        let mut mark = Brand::load(None, &renderer, 2.).unwrap();
        let old = mark.source.clone();
        let tmp = Fixture::new("logo");
        let path = tmp.0.join("missing.png");
        if let Ok(replacement) = Brand::load(Some(&path), &renderer, 2.) {
            mark = replacement;
        }
        assert!(mark.source == old);
        assert_eq!(mark.source[1].size(0).width.0, 80);
        let png = RgbaImage::from_pixel(4, 2, image::Rgba([10, 20, 30, 255]));
        png.save(&path).unwrap();
        let mut logo = Brand::load(Some(&path), &renderer, 1.).unwrap();
        let bytes = logo.source[0].as_bytes(0).unwrap();
        assert_eq!(bytes[3], 0);
        assert_eq!(&bytes[648..652], &[30, 20, 10, 255]);
        let red = gpui_kit::rgb(0xff0000).into();
        logo.tint(red, false);
        assert!(
            logo.tinted.is_none(),
            "custom logos keep their colours without auto-tint"
        );
        logo.tint(red, true);
        assert_eq!(
            &logo.tinted.unwrap().1[0].as_bytes(0).unwrap()[648..652],
            &[0, 0, 255, 255]
        );
    }

    #[test]
    fn default_head_is_always_tinted_with_clear_ground() {
        let renderer = SvgRenderer::new(Arc::new(gpui_kit::assets::Assets));
        let mut head = Brand::load(None, &renderer, 1.).unwrap();
        assert_eq!(head.source[0].size(0).width.0, 22);
        head.tint(gpui_kit::rgb(0xff0000).into(), false);
        let (_, images) = head.tinted.expect("the head follows the theme ink");
        let pixels = images[1].as_bytes(0).unwrap();
        assert_eq!(pixels[3], 0, "no ground behind the head");
        assert!(
            pixels
                .as_chunks::<4>()
                .0
                .iter()
                .any(|p| p[3] == 255 && p[2] == 255),
            "the head is painted in the ink"
        );
    }
}

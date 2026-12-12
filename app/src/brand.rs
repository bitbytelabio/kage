use std::sync::Arc;

use gpui_kit::{
    DevicePixels, Div, Hsla, ParentElement, RenderImage, Styled, SvgRenderer, SvgSize, div, img,
    px, size,
};
use image::{Frame, RgbaImage};

/// The logo: the whole head on no ground, always tinted with the theme ink.
const HEAD: &[u8] = include_bytes!("../../assets/brand/kage-head.svg");

pub(super) struct Brand {
    source: [Arc<RenderImage>; 2],
    tinted: Option<(Hsla, [Arc<RenderImage>; 2])>,
    /// The hanko seal tile behind the head.
    seal: Hsla,
    pub scale: f32,
}

fn render(buffer: RgbaImage) -> Arc<RenderImage> {
    Arc::new(RenderImage::new([Frame::new(buffer)]))
}

impl Brand {
    pub(super) fn load(renderer: &SvgRenderer, scale: f32) -> anyhow::Result<Self> {
        let svg = renderer.parse_svg(HEAD)?;
        let slot = |side: f32| -> anyhow::Result<_> {
            let edge = DevicePixels((side * scale).round() as i32);
            Ok(renderer.render_parsed(&svg, SvgSize::ExactSize(size(edge, edge)))?)
        };
        Ok(Self {
            source: [slot(16.)?, slot(30.)?],
            tinted: None,
            seal: Hsla::default(),
            scale,
        })
    }

    /// Recolours the head with `ink` on a `seal` tile.
    pub(super) fn tint(&mut self, ink: Hsla, seal: Hsla) {
        self.seal = seal;
        if self.tinted.as_ref().map(|(color, _)| *color) == Some(ink) {
            return;
        }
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
        self.tinted = Some((ink, images));
    }

    pub(super) fn mark(&self, large: bool) -> Div {
        let images = self
            .tinted
            .as_ref()
            .map_or(&self.source, |(_, images)| images);
        let side = if large { 40. } else { 22. };
        div()
            .flex_none()
            .flex()
            .items_center()
            .justify_center()
            .size(px(side))
            .rounded(px(if large { 9. } else { 5. }))
            .bg(self.seal)
            .child(img(images[usize::from(large)].clone()).size(px(if large { 30. } else { 16. })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_head_is_always_tinted_with_clear_ground() {
        let renderer = SvgRenderer::new(Arc::new(gpui_kit::assets::Assets));
        let mut head = Brand::load(&renderer, 1.).unwrap();
        assert_eq!(head.source[0].size(0).width.0, 16);
        head.tint(
            gpui_kit::rgb(0xff0000).into(),
            gpui_kit::rgb(0x000000).into(),
        );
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

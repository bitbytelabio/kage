#[cfg(not(target_os = "macos"))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Kage Desktop requires macOS",
    ))
}

#[cfg(target_os = "macos")]
extern crate gpui_kit as gpui;

#[cfg(target_os = "macos")]
mod desktop;

#[cfg(target_os = "macos")]
fn main() -> anyhow::Result<()> {
    desktop::run()
}

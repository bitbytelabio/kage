#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Kage Proxy requires macOS or Linux",
    ))
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
extern crate gpui_kit as gpui;

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod desktop;

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    desktop::run()
}

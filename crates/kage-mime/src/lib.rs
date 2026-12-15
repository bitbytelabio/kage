//! # mimetype-detector
//!
//! A comprehensive Rust library for detecting MIME types and file extensions based on magic numbers.
//! This library provides fast, accurate, and thread-safe MIME type detection for ~450 file formats
//! across all major categories.
//!
//! ## Features
//!
//! - **Fast and precise** MIME type detection using magic number analysis
//! - **~570 supported formats** including images, audio, video, documents, archives, and more
//! - **Thread-safe** operations over a static tree
//! - **Zero unsafe code**
//! - **Memory efficient** - reads only first 3KB of files
//! - **Zero dependencies** - pure Rust implementation
//!
//! ## Quick Start
//!
//! ```rust
//! use kage_mime::detect;
//!
//! // Detect from byte data
//! let data = b"\x89PNG\r\n\x1a\n";
//! let mime_type = detect(data);
//! println!("MIME type: {}", mime_type); // image/png
//! println!("Name: {}", mime_type.name()); // Portable Network Graphics
//! println!("Extension: {}", mime_type.extension()); // .png
//! assert!(!mime_type.name().is_empty());
//! println!("Kind: {}", mime_type.kind()); // IMAGE
//! ```
//!
//! ## HTTP layer
//!
//! [kage-mime] Kage reads HTTP bodies through four functions over the same table:
//! [`lookup`] resolves a `Content-Type` (aliases and `+suffix` included), [`by_extension`] a
//! file extension, [`is_binary`] gives the text/binary verdict for a declared type and a body
//! head, and [`sniff_content_type`] names an undeclared body conservatively.
//!
//! ## Architecture
//!
//! The library uses a hierarchical tree structure for MIME type detection:
//!
//! - **Tree-based detection**: Organizes formats by priority and relationships
//! - **Private matchers**: Detection algorithms are encapsulated and not exposed
//! - **Static lifetime**: All MIME type data lives for the entire program duration
//!
//! ## Supported Formats
//!
//! - **Images**: PNG, JPEG, GIF, WebP, TIFF, BMP, SVG, DDS, PCX, KTX, ASTC, and 20+ others
//! - **Audio**: MP3, FLAC, WAV, OGG, AAC, WavPack, TTA, DSF, DFF, and 15+ others
//! - **Video**: MP4, WebM, AVI, MKV, MPEG, and 8+ others
//! - **Documents**: PDF, HTML, XML, Office formats, and more
//! - **Archives**: ZIP, TAR, 7Z, RAR, GZIP, LZ4, and 15+ others
//! - **Executables**: ELF, PE/EXE, Mach-O, Java CLASS, WASM
//! - **Fonts**: TTF, OTF, WOFF, WOFF2, EOT, TTC
//! - **3D/CAD**: Blender (.blend), PLY, GLB, GLTF, DWG, DXF
//! - **Network/Debug**: PCAP, PCAPNG for packet capture analysis
//! - **And many more**: See documentation for complete list

pub mod mime_type;
pub use mime_type::MimeType;

pub mod kind;
pub use kind::MimeKind;

pub mod constants;
pub use constants::*;

#[macro_use]
mod macros;

mod tree;
use tree::ROOT;

mod http;
pub use http::{by_extension, is_binary, lookup, sniff_content_type};

/// Default maximum number of bytes to read for MIME type detection.
///
/// This limit is used by `detect()`, [`is_binary`] and [`sniff_content_type`].
/// For a custom read limit, use `detect_with_limit(data, limit)`.
///
/// # Default Read Limit
///
/// The default limit is set to 3072 bytes for performance and memory efficiency.
///
/// ⚠️ **Warning**: Some formats may not be detected correctly with this limit:
/// - **OLE Compound File v4** (modern MSI/MSP files): Requires ~4176 bytes for CLSID extraction.
///   With 3072 bytes, these files will be detected as generic `application/x-ole-storage`
///   instead of specific formats like `application/x-ms-installer`.
/// - **Sega Game ROM formats** (Game Gear, Master System): Signatures at 8KB-32KB offsets.
/// - **Large header formats**: Any format with signatures beyond 3KB.
pub const READ_LIMIT: usize = 3072;

/// Detects the MIME type of the given byte data.
///
/// This function examines the first 3072 bytes of the provided data
/// to determine its MIME type using magic number detection.
///
/// # Arguments
///
/// * `data` - A byte slice containing the data to analyze
///
/// # Returns
///
/// A reference to the detected MIME type
pub fn detect(data: &[u8]) -> &'static MimeType {
    detect_with_limit(data, READ_LIMIT)
}

/// Detects the MIME type of the given byte data with a custom read limit.
///
/// This function examines the first `limit` bytes of the provided data
/// to determine its MIME type using magic number detection.
///
/// # Arguments
///
/// * `data` - A byte slice containing the data to analyze
/// * `limit` - Maximum number of bytes to read from the data
///
/// # Returns
///
/// A reference to the detected MIME type
pub fn detect_with_limit(data: &[u8], limit: usize) -> &'static MimeType {
    let input = if data.len() > limit {
        &data[..limit]
    } else {
        data
    };
    ROOT.match_bytes(input)
}

/// Checks if a MIME type equals any of the provided types.
///
/// Normalizes all MIME types by removing parameters (everything after ';')
/// before comparison.
///
/// # Arguments
///
/// * `mime_type` - The MIME type to check
/// * `types` - A slice of MIME type strings to compare against
///
/// # Returns
///
/// `true` if the MIME type matches any in the list, `false` otherwise
pub fn equals_any(mime_type: &str, types: &[&str]) -> bool {
    let normalized = normalize_mime_type(mime_type);
    types.iter().any(|&t| normalized == normalize_mime_type(t))
}

fn normalize_mime_type(mime_type: &str) -> &str {
    mime_type.split(';').next().unwrap_or("").trim()
}

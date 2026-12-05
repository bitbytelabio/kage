//! Properties of `parse_path_query`, `has_connection_header`, `header_target` and
//! `header_value` on fuzzer strings.
#![no_main]

mod common;

use arbitrary::{Result, Unstructured};
use kage_http::canonical_key;
use kage_rewrite::{
    ActionError, has_connection_header, header_target, header_value, header_values,
    is_valid_token, parse_path_query,
};
use libfuzzer_sys::fuzz_target;

fn check(u: &mut Unstructured<'_>) -> Result<()> {
    match u.int_in_range(0..=3)? {
        0 => {
            let s = if u.ratio(1, 2)? {
                format!("/{}", u.arbitrary::<String>()?)
            } else {
                common::pick(u, common::PATHS)?
            };
            if let Some(pq) = parse_path_query(&s) {
                assert!(s.starts_with('/'), "{s:?}");
                assert!(s.starts_with(pq.as_str()), "{s:?} parsed as {pq:?}");
            }
        }
        1 => {
            let header = common::header(u)?;
            let name = canonical_key(&common::pick(u, common::HNAMES)?);
            if has_connection_header(&header, &name) {
                assert!(
                    !header_values(&header, "Connection").is_empty(),
                    "{header:?}"
                );
            }
        }
        2 => {
            let name = common::pick(u, common::HNAMES)?;
            match header_target(&name) {
                Ok(canonical) => {
                    assert!(is_valid_token(&name), "{name:?}");
                    assert_eq!(canonical, canonical_key(&name));
                    assert_eq!(header_target(&canonical), Ok(canonical.clone()));
                }
                Err(_) if !is_valid_token(&name) => {}
                Err(e) => assert!(
                    matches!(e, ActionError::HeaderNotRewritable { .. }),
                    "{name:?}: {e}"
                ),
            }
        }
        _ => {
            let v = u.arbitrary::<&[u8]>()?;
            let clean = !v.iter().any(|c| matches!(c, b'\r' | b'\n' | 0));
            assert_eq!(header_value(v).is_ok(), clean, "{v:?}");
        }
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = check(&mut Unstructured::new(data));
});

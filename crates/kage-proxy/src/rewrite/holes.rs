//! What stands behind the placeholders of a text whose values were hidden, and putting it back
//! after the text was edited.

use memchr::memmem;

fn split<'a>(text: &'a [u8], mask: &[u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut at = 0;
    for i in memmem::find_iter(text, mask) {
        out.push(&text[at..i]);
        at = i + mask.len();
    }
    out.push(&text[at..]);
    out
}

/// What `real` has where `shown` has `mask`, in order. `None` when `shown` has none, or it fits
/// `real` in no way or in more than one.
fn behind<'r>(shown: &[u8], real: &'r [u8], mask: &[u8]) -> Option<Vec<&'r [u8]>> {
    let parts = split(shown, mask);
    let [first, between @ .., last] = parts.as_slice() else {
        return None;
    };
    let real = real.strip_prefix(*first)?.strip_suffix(*last)?;
    let mut starts = Vec::with_capacity(between.len());
    let mut at = 0;
    for p in between {
        if p.is_empty() {
            return None;
        }
        let i = at + memmem::find(&real[at..], p)?;
        starts.push(i);
        at = i + p.len();
    }
    let mut end = real.len();
    for (p, &i) in between.iter().zip(&starts).rev() {
        if memmem::rfind(&real[..end], p)? != i {
            return None;
        }
        end = i;
    }
    let mut out = Vec::with_capacity(between.len() + 1);
    let mut at = 0;
    for (p, &i) in between.iter().zip(&starts) {
        out.push(&real[at..i]);
        at = i + p.len();
    }
    out.push(&real[at..]);
    Some(out)
}

/// What names each placeholder in `text`: the text before it, back to the last separator.
fn labels<'a>(text: &'a [u8], mask: &[u8]) -> Vec<&'a [u8]> {
    let parts = split(text, mask);
    let before = parts[..parts.len() - 1].iter();
    let label = |p: &&'a [u8]| {
        let i = p.iter().rposition(|b| b"&,;{[?\n".contains(b));
        p[i.map_or(0, |i| i + 1)..].trim_ascii()
    };
    before.map(label).collect()
}

/// `given`, an edited copy of `shown`, with what `real` has behind each `mask`. `None` when it is
/// not clear which value belongs where.
pub(crate) fn put_back(given: &[u8], shown: &[u8], real: &[u8], mask: &[u8]) -> Option<Vec<u8>> {
    if given == shown {
        return Some(real.to_vec());
    }
    if shown == mask {
        // All of it was hidden: what stands beside the placeholder was added, but a placeholder
        // within a new text stands for a part nobody can tell.
        let rest = given.strip_prefix(mask)?;
        let alone = memmem::find(rest, mask).is_none();
        return alone.then(|| [real, rest].concat());
    }
    let values = behind(shown, real, mask)?;
    let (wanted, known) = (labels(given, mask), labels(shown, mask));
    let one = values.windows(2).all(|w| w[0] == w[1]);
    let same_order = wanted == known;
    let mut out = Vec::with_capacity(given.len() + real.len());
    for (i, p) in split(given, mask).into_iter().enumerate() {
        out.extend_from_slice(p);
        let Some(label) = wanted.get(i) else { break };
        let at = if one || same_order {
            i.min(values.len() - 1)
        } else {
            let mut at = (0..known.len()).filter(|&k| known[k] == *label);
            let first = at.next()?;
            if at.next().is_some() {
                return None;
            }
            first
        };
        out.extend_from_slice(values[at]);
    }
    Some(out)
}

/// [`put_back`] of a header value hidden whole that was typed with its own scheme before the
/// placeholder (`Bearer <sensitive>`).
pub(crate) fn after_scheme(given: &str, real: &str, mask: &str) -> Option<String> {
    let (scheme, rest) = given.split_once(mask)?;
    let own = scheme.ends_with(' ') && !rest.contains(mask) && real.starts_with(scheme);
    own.then(|| format!("{real}{rest}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_go_back_only_where_they_belong() {
        let back = |given: &str, shown: &str, real: &str| {
            let out = put_back(given.as_bytes(), shown.as_bytes(), real.as_bytes(), b"<s>");
            out.map(|o| String::from_utf8(o).unwrap())
        };
        let (shown, real) = ("k=<s>&n=1", "k=v1&n=1");
        assert_eq!(back("k=<s>&n=2", shown, real).unwrap(), "k=v1&n=2");
        assert_eq!(back("n=2&q=<s>", shown, real).unwrap(), "n=2&q=v1");
        let (shown, real) = ("a=<s>&b=<s>&c", "a=v1&b=v2&c");
        assert_eq!(back("a=<s>&b=<s>", shown, real).unwrap(), "a=v1&b=v2");
        assert_eq!(back("b=<s>&a=<s>", shown, real).unwrap(), "b=v2&a=v1");
        assert_eq!(back("b=<s>", shown, real).unwrap(), "b=v2");
        assert_eq!(back("x=<s>", shown, real), None);
        // The client sent no such field, or it is not clear where the value ends.
        assert_eq!(back("k=<s>&n=2", "k=<s>&n=1", "n=1"), None);
        assert_eq!(back("<s>-<s>!", "<s>-<s>", "a-b-c"), None);
        assert_eq!(back("<s>-<s>", "<s>-<s>", "a-b-c").unwrap(), "a-b-c");
        // A text hidden whole has no parts.
        assert_eq!(back("<s>&n=2", "<s>", "a=1").unwrap(), "a=1&n=2");
        for given in [r#"{"t":"<s>","n":2}"#, "a=<s>", "<s>&b=<s>"] {
            assert_eq!(back(given, "<s>", "a=1"), None, "{given}");
        }
    }
}

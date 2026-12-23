//! The literals every match of a regex contains, so a substring index can narrow a scan
//! before the regex reads the text.

use std::iter::Peekable;
use std::str::Chars;

/// Characters of a literal kept: a longer one is no more selective, only a longer index query.
const MAX_LITERAL: usize = 32;
/// Alternatives one group lists; a wider alternation is not worth an index query.
const MAX_ALTERNATIVES: usize = 16;
/// Nested groups read before giving up.
const MAX_DEPTH: usize = 32;

/// Groups of literals: a match contains at least one literal of every group.
type Groups = Vec<Vec<String>>;

/// The groups of literals `pattern` requires: every text it matches contains at least one
/// literal of each group, compared case-insensitively. Empty when no literal is required or
/// the pattern uses syntax this does not read, so the caller has to scan.
///
/// `pattern` is one [`regex::Regex`] compiled, with no builder flag that changes its syntax
/// (`ignore_whitespace`, `octal`). Literals have at least `min_chars` characters, all of which
/// `usable` accepts: any other character ends the literal it stands in.
#[must_use]
pub fn required(pattern: &str, min_chars: usize, usable: fn(char) -> bool) -> Vec<Vec<String>> {
    let mut p = Reader {
        chars: pattern.chars().peekable(),
        min_chars,
        usable,
    };
    match p.alternation(0) {
        // An unbalanced `)` means the pattern was misread.
        Some(groups) if p.chars.peek().is_none() => groups,
        _ => Vec::new(),
    }
}

/// One piece of a concatenation.
enum Atom {
    /// A character that matches itself.
    Char(char),
    Group(Groups),
    /// Matches text (or a position) that names no literal.
    Opaque,
    /// `(?i)`: matches nothing and separates nothing.
    Flags,
}

struct Reader<'p> {
    chars: Peekable<Chars<'p>>,
    min_chars: usize,
    usable: fn(char) -> bool,
}

/// The methods return `None` on syntax they do not read.
impl Reader<'_> {
    /// Branches separated by `|`, up to the `)` that closes them or the end.
    fn alternation(&mut self, depth: usize) -> Option<Groups> {
        if depth > MAX_DEPTH {
            return None;
        }
        let first = self.concat(depth)?;
        if self.chars.peek() != Some(&'|') {
            return Some(first);
        }
        // A match takes one branch: it contains a literal of that branch's best group.
        let mut any = best_group(first);
        while self.chars.next_if_eq(&'|').is_some() {
            let branch = best_group(self.concat(depth)?);
            any = any.zip(branch).map(|(mut a, b)| {
                a.extend(b);
                a
            });
        }
        Some(
            any.filter(|a| a.len() <= MAX_ALTERNATIVES)
                .into_iter()
                .collect(),
        )
    }

    fn concat(&mut self, depth: usize) -> Option<Groups> {
        let mut out = Groups::new();
        let mut run = String::new();
        while let Some(&c) = self.chars.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.atom(depth)?;
            if matches!(atom, Atom::Flags) {
                continue;
            }
            let (required, once) = self.repetition()?;
            match atom {
                Atom::Char(c) if required => {
                    run.push(c);
                    if !once {
                        // `ab+c`: the first `b` follows `a`, the last one precedes `c`.
                        self.flush(&mut run, &mut out);
                        run.push(c);
                    }
                }
                Atom::Group(groups) if required => {
                    self.flush(&mut run, &mut out);
                    out.extend(groups);
                }
                _ => self.flush(&mut run, &mut out),
            }
        }
        self.flush(&mut run, &mut out);
        Some(out)
    }

    /// Ends the literal `run`, keeping it when it is long enough.
    fn flush(&self, run: &mut String, out: &mut Groups) {
        if run.chars().count() >= self.min_chars {
            out.push(vec![run.chars().take(MAX_LITERAL).collect()]);
        }
        run.clear();
    }

    /// The repetition after an atom: whether the atom occurs at least once, and whether it
    /// occurs exactly once.
    fn repetition(&mut self) -> Option<(bool, bool)> {
        let (mut required, mut once) = (true, true);
        while let Some(op) = self.chars.next_if(|c| matches!(c, '?' | '*' | '+' | '{')) {
            once = false;
            required &= match op {
                '+' => true,
                '{' => {
                    let mut bounds = String::new();
                    loop {
                        match self.chars.next()? {
                            '}' => break,
                            c => bounds.push(c),
                        }
                    }
                    let min = bounds.split(',').next().unwrap_or_default().trim();
                    min.parse::<u32>().ok()? > 0
                }
                _ => false,
            };
            // The lazy form of the operator.
            self.chars.next_if_eq(&'?');
        }
        Some((required, once))
    }

    fn atom(&mut self, depth: usize) -> Option<Atom> {
        Some(match self.chars.next()? {
            '.' | '^' | '$' => Atom::Opaque,
            '[' => {
                self.class(0)?;
                Atom::Opaque
            }
            '(' => return self.group(depth),
            '\\' => return self.escape(),
            c => self.literal(c),
        })
    }

    fn literal(&self, c: char) -> Atom {
        if (self.usable)(c) {
            Atom::Char(c)
        } else {
            Atom::Opaque
        }
    }

    /// The rest of a `(…)`, after its `(`.
    fn group(&mut self, depth: usize) -> Option<Atom> {
        if self.chars.next_if_eq(&'?').is_some() {
            self.chars.next_if_eq(&'P');
            if self.chars.next_if_eq(&'<').is_some() {
                // The name; `<=` and `<!` would be look-behinds, which `regex` refuses.
                self.skip_past('>')?;
            } else {
                loop {
                    match self.chars.next()? {
                        ':' => break,
                        ')' => return Some(Atom::Flags),
                        'i' | 'm' | 's' | 'U' | 'u' | 'R' | '-' => {}
                        // `x` makes blanks and `#` syntax.
                        _ => return None,
                    }
                }
            }
        }
        let groups = self.alternation(depth + 1)?;
        self.chars.next_if_eq(&')')?;
        Some(Atom::Group(groups))
    }

    /// The rest of an escape, after its `\`.
    fn escape(&mut self) -> Option<Atom> {
        Some(match self.chars.next()? {
            // Word boundaries; a brace after `\b` names its kind (`\b{start}`).
            '<' | '>' | 'B' | 'A' | 'z' => Atom::Opaque,
            'b' => {
                if self.chars.next_if_eq(&'{').is_some() {
                    self.skip_past('}')?;
                }
                Atom::Opaque
            }
            c if c.is_ascii_punctuation() => self.literal(c),
            'd' | 'D' | 's' | 'S' | 'w' | 'W' | 'n' | 't' | 'r' | 'a' | 'f' | 'v' => Atom::Opaque,
            'p' | 'P' => {
                if self.chars.next()? == '{' {
                    self.skip_past('}')?;
                }
                Atom::Opaque
            }
            'x' => self.code_point(2)?,
            'u' => self.code_point(4)?,
            'U' => self.code_point(8)?,
            _ => return None,
        })
    }

    /// `{…}` or exactly `digits` hex digits, as the character they name.
    fn code_point(&mut self, digits: usize) -> Option<Atom> {
        let mut hex = String::new();
        if self.chars.next_if_eq(&'{').is_some() {
            loop {
                match self.chars.next()? {
                    '}' => break,
                    c => hex.push(c),
                }
            }
        } else {
            for _ in 0..digits {
                hex.push(self.chars.next()?);
            }
        }
        let c = char::from_u32(u32::from_str_radix(hex.trim(), 16).ok()?)?;
        Some(self.literal(c))
    }

    /// The rest of a `[…]`, after its `[`.
    fn class(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.chars.next_if_eq(&'^');
        // A `]` right after the opening is a member.
        self.chars.next_if_eq(&']');
        loop {
            match self.chars.next()? {
                ']' => return Some(()),
                '[' => self.class(depth + 1)?,
                '\\' => {
                    self.chars.next()?;
                }
                _ => {}
            }
        }
    }

    fn skip_past(&mut self, end: char) -> Option<()> {
        self.chars.by_ref().find(|&c| c == end).map(drop)
    }
}

/// The group whose shortest literal is longest: the one that narrows best.
fn best_group(groups: Groups) -> Option<Vec<String>> {
    groups
        .into_iter()
        .max_by_key(|g| g.iter().map(String::len).min())
}

#[cfg(test)]
mod tests {
    use regex::RegexBuilder;

    use super::*;

    fn groups(pattern: &str) -> Vec<Vec<String>> {
        required(pattern, 3, |c| c.is_ascii_graphic() || c == ' ')
    }

    #[test]
    fn literals_a_match_must_contain() {
        for (pattern, want) in [
            ("needle", vec![vec!["needle"]]),
            (r"a\.test\/x", vec![vec!["a.test/x"]]),
            (r"role.{0,5}admin", vec![vec!["role"], vec!["admin"]]),
            (r"token=\w+&next", vec![vec!["token="], vec!["&next"]]),
            ("abcd?ef", vec![vec!["abc"]]),
            ("abcd+efg", vec![vec!["abcd"], vec!["defg"]]),
            ("abcd{2}efg", vec![vec!["abcd"], vec!["defg"]]),
            ("abcd{0,2}efg", vec![vec!["abc"], vec!["efg"]]),
            ("(?i)Secret(?-i)Key", vec![vec!["SecretKey"]]),
            ("(?:alpha|beta) x", vec![vec!["alpha", "beta"]]),
            ("(?P<n>alpha)(?<m>beta)?", vec![vec!["alpha"]]),
            ("alpha|be", vec![]),
            ("(alpha)*gamma", vec![vec!["gamma"]]),
            ("[]a]foo[^]b]bar", vec![vec!["foo"], vec!["bar"]]),
            ("[[:alpha:]x]foo", vec![vec!["foo"]]),
            (r"[\]]foo", vec![vec!["foo"]]),
            (r"\bfoo\b{end}bar", vec![vec!["foo"], vec!["bar"]]),
            (r"say \x22hi\x{22}", vec![vec!["say \"hi\""]]),
            (r"\p{Greek}foo\pLbar", vec![vec!["foo"], vec!["bar"]]),
            ("foo\nbar", vec![vec!["foo"], vec!["bar"]]),
            // Not read: verbose mode.
            ("(?x)foo bar", vec![]),
            ("[0-9]{30}", vec![]),
            ("ab", vec![]),
            ("", vec![]),
        ] {
            assert!(regex::Regex::new(pattern).is_ok(), "{pattern} compiles");
            assert_eq!(groups(pattern), want, "{pattern}");
        }
        assert_eq!(groups(&"a".repeat(100))[0][0].len(), MAX_LITERAL);
        let wide: Vec<String> = (0..=MAX_ALTERNATIVES).map(|i| format!("word{i}")).collect();
        assert!(
            groups(&wide.join("|")).is_empty(),
            "one alternative over the cap"
        );
    }

    /// Whatever a pattern matches contains its required literals: checked over patterns and
    /// texts put together from the same pieces.
    #[test]
    fn every_match_contains_the_literals() {
        const PIECES: &[&str] = &[
            "ab", "abc", "bca", "c", " ", "|", "(", ")", "(?:", "(?i)", "(?i:", "(?P<x>", "*", "+",
            "?", "{2}", "{0,1}", "{1,}", ".", "[ab]", "[^c]", "[]a]", r"\b", r"\w", r"\x61", r"\.",
            "^", "$",
        ];
        const TEXTS: &[&str] = &["ab", "abc", "bca", "c", " ", "ABC", "a", ".", "]"];
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut pick = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % n as u64).expect("index")
        };
        let mut narrowed = 0;
        for _ in 0..20_000 {
            let pattern: String = (0..=pick(7)).map(|_| PIECES[pick(PIECES.len())]).collect();
            let Ok(re) = RegexBuilder::new(&pattern).case_insensitive(true).build() else {
                continue;
            };
            let need = groups(&pattern);
            for _ in 0..8 {
                let text: String = (0..=pick(8)).map(|_| TEXTS[pick(TEXTS.len())]).collect();
                if !re.is_match(&text) {
                    continue;
                }
                narrowed += usize::from(!need.is_empty());
                let text = text.to_lowercase();
                for g in &need {
                    assert!(
                        g.iter().any(|l| text.contains(&l.to_lowercase())),
                        "{pattern:?} matches {text:?} without any of {g:?}"
                    );
                }
            }
        }
        assert!(narrowed > 500, "the pieces make patterns with literals");
    }
}

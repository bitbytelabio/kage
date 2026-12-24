//! Polling and turning the three interaction buckets into attributed [`crate::Interaction`]s.

use std::collections::{HashMap, HashSet};

use jiff::{SignedDuration, Timestamp};

use crate::id::{self, is_nonce_ci};
use crate::{Error, Interaction, PollBatch, Session, Source};

/// Shared entries this much older than the registration still count: a proxy in front of the
/// server may answer with its own clock.
const CLOCK_SLACK: SignedDuration = SignedDuration::from_mins(1);

pub(crate) struct PollInner {
    pub batch: PollBatch,
    /// Any `tlddata` entry came back, which means the server records names without an id.
    pub wildcard_seen: bool,
}

impl Session {
    /// `GET /poll` and decrypts every interaction received since the last poll.
    pub async fn poll(&self) -> Result<PollBatch, Error> {
        Ok(self.poll_inner().await?.batch)
    }

    pub(crate) async fn poll_inner(&self) -> Result<PollInner, Error> {
        let resp = self.fetch().await?;
        let mut batch = PollBatch {
            skipped: resp.skipped,
            ..PollBatch::default()
        };
        let lengths = self.lengths();
        let cid = self.correlation_id().to_ascii_lowercase();
        let registered_at = self.registered_at();
        let older_than = |it: &Interaction, limit: Option<Timestamp>| match (limit, it.timestamp) {
            (Some(limit), Some(at)) => at < limit,
            _ => false,
        };
        // What names this session is no backlog, however old: it came before a server restart
        // made this client register again.
        let own_nonce = |it: &Interaction| {
            find_nonce(it, &cid, lengths.nonce)
                .or_else(|| find_nonce_in_hex_fields(&it.raw_request, &cid, lengths.nonce))
        };
        let domains = self.domains();
        let backlog_end = registered_at.map(|at| at - CLOCK_SLACK);
        let is_backlog = |it: &Interaction| older_than(it, backlog_end) && own_nonce(it).is_none();

        // Rule 1: data entries belong to this session; the nonce follows the correlation id.
        let mut interactions = Vec::new();
        if !resp.data.is_empty() {
            let key_b64 = resp
                .aes_key
                .as_deref()
                .ok_or_else(|| Error::Decode("poll body missing aes_key".into()))?;
            let aes_key = crate::crypto::decrypt_aes_key(self.key(), key_b64)?;
            for entry in &resp.data {
                match decrypt_interaction(&aes_key, entry) {
                    Ok(mut it) => {
                        it.source = Source::Session;
                        it.nonce = data_nonce(&it.unique_id, &cid);
                        interactions.push(it);
                    }
                    Err(_) => batch.skipped += 1,
                }
            }
        }

        // Rule 2: extra entries of one connection become one shared interaction. Rule 5: what a
        // shared LDAP connection repeats of the data hits adds nothing.
        let mut extra_entries = Vec::new();
        for plain in resp.extra {
            match parse_interaction(plain.as_bytes()) {
                Ok(it) => extra_entries.push(it),
                Err(_) => batch.skipped += 1,
            }
        }
        let data_requests: HashSet<String> = interactions
            .iter()
            .filter(|it| it.protocol.eq_ignore_ascii_case("ldap"))
            .map(|it| it.raw_request.clone())
            .collect();
        for mut shared in group_extra(extra_entries, &data_requests) {
            if is_backlog(&shared) {
                batch.backlog += 1;
                continue;
            }
            shared.source = Source::Shared;
            interactions.push(shared);
        }

        // Rule 3: tlddata entries are wildcard hits, except payload hits already seen or
        // belonging to another client. A hit from after a server restart and before this client
        // registered again is only here.
        let wildcard_seen = !resp.tld_data.is_empty();
        for plain in resp.tld_data {
            let mut it = match parse_interaction(plain.as_bytes()) {
                Ok(it) => it,
                Err(_) => {
                    batch.skipped += 1;
                    continue;
                }
            };
            if is_backlog(&it) {
                batch.backlog += 1;
                continue;
            }
            it.source = Source::Wildcard;
            it.nonce = None;
            let is_own = find_nonce_in_text(&it.full_id, &cid, lengths.nonce).is_some();
            if is_own && !older_than(&it, registered_at) {
                continue;
            }
            // Payloads have their id left of the domain: an id-shaped label further left is data
            // that somebody sends out. Below an unknown domain any label may be the id.
            let label = payload_label(&it.full_id, &domains);
            let payload = label.as_deref().unwrap_or(&it.full_id);
            if !is_own && id::find_id(payload, lengths).is_some() {
                batch.foreign += 1;
                continue;
            }
            interactions.push(it);
        }

        // Rule 4: find the probe nonce in the text, in a hex field, or from a sibling entry
        // of the same connection.
        for it in &mut interactions {
            if it.nonce.is_none() {
                it.nonce = own_nonce(it);
            }
        }
        let by_address: HashMap<String, String> = interactions
            .iter()
            .filter(|it| has_port(&it.remote_address))
            .filter_map(|it| it.nonce.clone().map(|n| (it.remote_address.clone(), n)))
            .collect();
        for it in &mut interactions {
            if it.nonce.is_none() && has_port(&it.remote_address) {
                it.nonce = by_address.get(&it.remote_address).cloned();
            }
        }

        batch.interactions = interactions;
        Ok(PollInner {
            batch,
            wildcard_seen,
        })
    }
}

fn data_nonce(unique_id: &str, cid: &str) -> Option<String> {
    if unique_id.len() <= cid.len() || !unique_id.is_char_boundary(cid.len()) {
        return None;
    }
    if !unique_id[..cid.len()].eq_ignore_ascii_case(cid) {
        return None;
    }
    let nonce = &unique_id[cid.len()..];
    (!nonce.is_empty()).then(|| nonce.to_ascii_lowercase())
}

type ConnectionKey = (String, String);
type ExtraGroup = (Option<ConnectionKey>, Vec<Interaction>);

/// Groups entries of one connection (same protocol and remote address with a port), in order.
/// An LDAP connection that only repeats a search of `data_requests` is dropped.
fn group_extra(entries: Vec<Interaction>, data_requests: &HashSet<String>) -> Vec<Interaction> {
    let mut order: Vec<ExtraGroup> = Vec::new();
    let mut index: HashMap<ConnectionKey, usize> = HashMap::new();
    for entry in entries {
        let key = has_port(&entry.remote_address)
            .then(|| (entry.protocol.clone(), entry.remote_address.clone()));
        match key {
            Some(key) => {
                if let Some(&i) = index.get(&key) {
                    order[i].1.push(entry);
                } else {
                    index.insert(key.clone(), order.len());
                    order.push((Some(key), vec![entry]));
                }
            }
            None => order.push((None, vec![entry])),
        }
    }
    order
        .into_iter()
        .filter_map(|(_, mut group)| {
            if group[0].protocol.eq_ignore_ascii_case("ldap") {
                if group.iter().any(is_ldap_request) {
                    group.retain(is_ldap_request);
                }
                if group
                    .iter()
                    .any(|it| data_requests.contains(&it.raw_request))
                {
                    group.retain(|it| {
                        !data_requests.contains(&it.raw_request)
                            && !only_carries_a_search(&it.raw_request)
                    });
                }
            }
            let texts: Vec<&str> = group.iter().map(|it| it.raw_request.as_str()).collect();
            let raw_request = texts.join("\n");
            let mut merged = group.into_iter().next()?;
            merged.raw_request = raw_request;
            Some(merged)
        })
        .collect()
}

/// The server logs an LDAP request as `Type=…` lines, next to lines about the connection itself.
fn is_ldap_request(it: &Interaction) -> bool {
    it.raw_request.lines().any(|line| line.starts_with("Type="))
}

/// The anonymous bind before and the unbind after a search: every LDAP client sends them.
fn only_carries_a_search(raw_request: &str) -> bool {
    let has = |wanted: &str| raw_request.lines().any(|line| line.trim_end() == wanted);
    has("Type=UnbindRequest") || (has("Type=Bind") && has("User=") && has("Pass="))
}

fn find_nonce(it: &Interaction, cid: &str, nonce_len: usize) -> Option<String> {
    for text in [&it.full_id, &it.smtp_from, &it.raw_request] {
        if let Some(nonce) = find_nonce_in_text(text, cid, nonce_len) {
            return Some(nonce);
        }
    }
    None
}

fn find_nonce_in_text(text: &str, cid: &str, nonce_len: usize) -> Option<String> {
    let bytes = text.as_bytes();
    let cid_bytes = cid.as_bytes();
    let needed = cid_bytes.len() + nonce_len;
    if cid_bytes.is_empty() || bytes.len() < needed {
        return None;
    }
    for i in 0..=bytes.len() - needed {
        if !bytes[i..i + cid_bytes.len()].eq_ignore_ascii_case(cid_bytes) {
            continue;
        }
        if !text.is_char_boundary(i + cid_bytes.len()) || !text.is_char_boundary(i + needed) {
            continue;
        }
        let tail = &text[i + cid_bytes.len()..i + needed];
        if is_nonce_ci(tail) {
            return Some(tail.to_ascii_lowercase());
        }
    }
    None
}

fn find_nonce_in_hex_fields(raw: &str, cid: &str, nonce_len: usize) -> Option<String> {
    hex_texts(raw).find_map(|text| find_nonce_in_text(&text, cid, nonce_len))
}

/// The hex fields of an NTLM capture as text; their UTF-16 loses its zero bytes.
fn hex_texts(raw: &str) -> impl Iterator<Item = String> {
    raw.split(':').filter_map(|field| {
        let field = field.trim();
        if field.len() < 2
            || !field.len().is_multiple_of(2)
            || !field.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let mut bytes = decode_hex(field)?;
        bytes.retain(|b| *b != 0);
        Some(String::from_utf8_lossy(&bytes).into_owned())
    })
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

/// Whether a remote address has a port (`ip:port` or `[ipv6]:port`).
fn has_port(addr: &str) -> bool {
    if let Some(rest) = addr.strip_prefix('[') {
        let Some((_, port)) = rest.split_once("]:") else {
            return false;
        };
        return !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    }
    if addr.matches(':').count() != 1 {
        return false;
    }
    let Some((host, port)) = addr.rsplit_once(':') else {
        return false;
    };
    !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
}

impl Interaction {
    /// For [`Source::Wildcard`]: the name a short probe can be hit by, lower case: the label
    /// left of one of `domains` (`<name>.<domain>`, `x.<name>.<domain>` too), or the first path
    /// segment of an HTTP request to the bare domain.
    pub fn short_name(&self, domains: &[String]) -> Option<String> {
        if self.source != Source::Wildcard {
            return None;
        }
        payload_label(&self.full_id, domains).or_else(|| {
            let host = queried_host(&self.full_id);
            let bare = domains
                .iter()
                .any(|domain| host == domain.trim_end_matches('.').to_ascii_lowercase());
            (bare && self.protocol.starts_with("http"))
                .then(|| first_path_segment(&self.raw_request))
                .flatten()
        })
    }

    /// Whether the interaction names one of the sessions with these correlation ids (lower
    /// case), in clear or in a hex field of an NTLM capture.
    pub fn names_session(&self, ids: &HashSet<String>) -> bool {
        let mut lengths: Vec<usize> = ids.iter().map(String::len).collect();
        lengths.sort_unstable();
        lengths.dedup();
        let named = |text: &str| names_id(text, ids, &lengths);
        [&self.full_id, &self.smtp_from, &self.raw_request]
            .into_iter()
            .any(|text| named(text))
            || hex_texts(&self.raw_request).any(|text| named(&text))
    }
}

/// Whether one of `ids`, which have these `lengths`, is in `text`.
fn names_id(text: &str, ids: &HashSet<String>, lengths: &[usize]) -> bool {
    let text = text.to_ascii_lowercase();
    // How many characters up to here could belong to an id.
    let mut run = 0;
    text.bytes().enumerate().any(|(i, b)| {
        run = if id::is_xid_byte(b) { run + 1 } else { 0 };
        lengths
            .iter()
            .take_while(|len| **len <= run)
            .any(|len| ids.contains(&text[i + 1 - len..=i]))
    })
}

/// Keeps the oldest of `waiting` that fit into `max_bytes` of memory, for interactions that a
/// caller cannot store yet. Returns how many it dropped.
pub fn keep_within(waiting: &mut Vec<Interaction>, max_bytes: usize) -> usize {
    let before = waiting.len();
    let mut room = max_bytes;
    waiting.retain(|it| {
        let size = size_of::<Interaction>() + it.raw_request.len() + it.raw_response.len();
        let left = room.checked_sub(size);
        room = left.unwrap_or(room);
        left.is_some()
    });
    before - waiting.len()
}

/// The host of a wildcard entry, lower case: the server records mail as `@<domain>` and adds the
/// final dot of a DNS name and the port of an HTTP host.
fn queried_host(full_id: &str) -> String {
    let host = full_id
        .trim_start_matches('@')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    strip_port(&host).to_owned()
}

/// The label directly left of one of `domains`, the longest that matches.
fn payload_label(full_id: &str, domains: &[String]) -> Option<String> {
    let host = queried_host(full_id);
    let prefix = domains
        .iter()
        .filter_map(|domain| {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            host.strip_suffix(&domain)?.strip_suffix('.')
        })
        .min_by_key(|prefix| prefix.len())?;
    let label = prefix.rsplit('.').next()?;
    (!label.is_empty()).then(|| label.to_owned())
}

fn strip_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((inside, _)) = rest.split_once("]:") {
            return inside;
        }
        return host;
    }
    if host.matches(':').count() == 1
        && let Some((name, port)) = host.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return name;
    }
    host
}

fn first_path_segment(raw_request: &str) -> Option<String> {
    let target = raw_request.lines().next()?.split_whitespace().nth(1)?;
    let path = if let Some((_, rest)) = target.split_once("://") {
        rest.split_once('/').map_or("", |(_, p)| p)
    } else {
        target.trim_start_matches('/')
    };
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let segment = path.split('/').next().unwrap_or_default().trim();
    (!segment.is_empty()).then(|| segment.to_ascii_lowercase())
}

fn decrypt_interaction(aes_key: &[u8], entry: &str) -> Result<Interaction, Error> {
    let plain = crate::crypto::decrypt_entry(aes_key, entry, crate::crypto::Mode::Ctr)?;
    match parse_interaction(&plain) {
        Ok(it) => Ok(it),
        Err(err) => crate::crypto::decrypt_entry(aes_key, entry, crate::crypto::Mode::Cfb)
            .ok()
            .and_then(|p| parse_interaction(&p).ok())
            .ok_or(err),
    }
}

pub(crate) fn parse_interaction(plain: &[u8]) -> Result<Interaction, Error> {
    serde_json::from_slice(plain).map_err(|e| Error::Decode(format!("interaction json: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_nonce_lookup_reads_utf16le_hosts() {
        let cid = "a23456789a";
        let nonce = "ybndrfg8e";
        let host = format!("cifs/{cid}{nonce}.oast.test");
        let utf16: Vec<u8> = host.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let hex: String = utf16.iter().map(|b| format!("{b:02x}")).collect();
        let line = format!("user::domain:1122334455667788:00112233445566778899aabbccddeeff:{hex}");
        assert_eq!(
            find_nonce_in_hex_fields(&line, cid, nonce.len()),
            Some(nonce.to_owned())
        );
    }

    #[test]
    fn nonce_text_search_accepts_any_case() {
        assert_eq!(
            find_nonce_in_text("Host: A23456789AYBNDRFG8E.oast.test", "a23456789a", 9),
            Some("ybndrfg8e".into())
        );
        assert_eq!(find_nonce_in_text("no id here", "a23456789a", 9), None);
    }

    #[test]
    fn ports_are_recognised() {
        assert!(has_port("203.0.113.7:1234"));
        assert!(has_port("[2001:db8::1]:25"));
        assert!(!has_port("203.0.113.7"));
        assert!(!has_port("2001:db8::1"));
    }
}

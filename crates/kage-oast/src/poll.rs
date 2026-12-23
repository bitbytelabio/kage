//! Polling and turning the three interaction buckets into attributed [`crate::Interaction`]s.

use std::collections::{HashMap, HashSet};

use crate::id::{self, is_nonce_ci};
use crate::{Error, Interaction, PollBatch, PollResponse, Session, Source};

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
        let mut url = self.endpoint().url("/poll");
        url.query_pairs_mut()
            .append_pair("id", self.correlation_id())
            .append_pair("secret", self.secret_key());
        let body = self.send(self.client().get(url)).await?;
        let resp: PollResponse = if body.iter().all(u8::is_ascii_whitespace) {
            PollResponse::default()
        } else {
            serde_json::from_slice(&body).map_err(|e| Error::Decode(format!("poll body: {e}")))?
        };
        let mut batch = PollBatch::default();
        let lengths = self.lengths();
        let cid = self.correlation_id().to_ascii_lowercase();

        // Rule 1: data entries belong to this session; the nonce follows the correlation id.
        let mut interactions = Vec::new();
        let data = resp.data.unwrap_or_default();
        if !data.is_empty() {
            let key_b64 = resp
                .aes_key
                .as_deref()
                .ok_or_else(|| Error::Decode("poll body missing aes_key".into()))?;
            let aes_key = crate::crypto::decrypt_aes_key(self.key(), key_b64)?;
            for entry in &data {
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

        // Rule 2: extra entries of one connection become one shared interaction.
        let extra_raw = resp.extra.unwrap_or_default();
        let mut extra_entries = Vec::new();
        for plain in extra_raw {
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
        for mut shared in group_extra(extra_entries) {
            shared.source = Source::Shared;
            // Rule 5: a shared LDAP search that duplicates a data hit adds nothing.
            if shared.protocol.eq_ignore_ascii_case("ldap")
                && data_requests.contains(&shared.raw_request)
            {
                continue;
            }
            interactions.push(shared);
        }

        // Rule 3: tlddata entries are wildcard hits, except payload hits already seen or
        // belonging to another client.
        let tld_raw = resp.tld_data.unwrap_or_default();
        let wildcard_seen = !tld_raw.is_empty();
        let mut wildcard_entries = Vec::new();
        for plain in tld_raw {
            let mut it = match parse_interaction(plain.as_bytes()) {
                Ok(it) => it,
                Err(_) => {
                    batch.skipped += 1;
                    continue;
                }
            };
            it.source = Source::Wildcard;
            it.nonce = None;
            if let Some(found) = id::find_id(&it.full_id, lengths) {
                if found.starts_with(&cid) {
                    continue;
                }
                batch.foreign += 1;
                continue;
            }
            wildcard_entries.push(it);
        }
        interactions.append(&mut wildcard_entries);

        // Rule 4: find the probe nonce in the text, in a hex field, or from a sibling entry
        // of the same connection.
        for it in &mut interactions {
            if it.nonce.is_some() {
                continue;
            }
            it.nonce = find_nonce(it, &cid, lengths.nonce)
                .or_else(|| find_nonce_in_hex_fields(&it.raw_request, &cid, lengths.nonce));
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
fn group_extra(entries: Vec<Interaction>) -> Vec<Interaction> {
    if entries.is_empty() {
        return entries;
    }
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
        .map(|(_, mut group)| {
            if group.len() == 1 {
                return group.remove(0);
            }
            let selected = if group[0].protocol.eq_ignore_ascii_case("ldap") {
                let typed: Vec<usize> = group
                    .iter()
                    .enumerate()
                    .filter(|(_, it)| it.raw_request.lines().any(|line| line.starts_with("Type=")))
                    .map(|(i, _)| i)
                    .collect();
                if typed.is_empty() {
                    (0..group.len()).collect()
                } else {
                    typed
                }
            } else {
                (0..group.len()).collect()
            };
            let mut merged = group[selected[0]].clone();
            merged.timestamp = group[selected[0]].timestamp;
            merged.raw_request = selected
                .iter()
                .map(|&i| group[i].raw_request.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            merged
        })
        .collect()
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
    for field in raw.split(':') {
        let field = field.trim();
        if field.len() < 2
            || !field.len().is_multiple_of(2)
            || !field.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        let Some(decoded) = decode_hex(field) else {
            continue;
        };
        let without_nuls: Vec<u8> = decoded.into_iter().filter(|b| *b != 0).collect();
        let text = String::from_utf8_lossy(&without_nuls);
        if let Some(nonce) = find_nonce_in_text(&text, cid, nonce_len) {
            return Some(nonce);
        }
    }
    None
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
    /// For [`Source::Wildcard`]: the names a short probe can be hit by, lower case: the label
    /// left of one of `domains` (`<name>.<domain>`, `x.<name>.<domain>` too) and the first path
    /// segment of an HTTP request to the bare domain.
    pub fn short_names(&self, domains: &[String]) -> Vec<String> {
        if self.source != Source::Wildcard {
            return Vec::new();
        }
        let host = self
            .full_id
            .trim_start_matches('@')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let host = strip_port(&host);
        let mut names = Vec::new();
        let mut bare = false;
        for domain in domains {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            if host == domain {
                bare = true;
            } else if let Some(prefix) = host.strip_suffix(&format!(".{domain}"))
                && let Some(label) = prefix.rsplit('.').next()
                && !label.is_empty()
            {
                push_unique(&mut names, label.to_owned());
            }
        }
        if bare
            && self.protocol.starts_with("http")
            && let Some(segment) = first_path_segment(&self.raw_request)
        {
            push_unique(&mut names, segment);
        }
        names
    }
}

fn push_unique(out: &mut Vec<String>, value: String) {
    if !out.contains(&value) {
        out.push(value);
    }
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

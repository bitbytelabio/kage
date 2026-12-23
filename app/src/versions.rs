//! The two versions of a message Intercept, a rule or a hook edited: which one a view shows,
//! who changed it, and how a hand-off names the version it means.

use kage_query::Sides;
use serde::Deserialize;

use super::{message::Part, websocket::WsMsg};

const EXCHANGE: &str = "kage://ex/";

/// The exchange id in an id or `kage://ex/<id>[?version=…]` handle.
pub(super) fn plain_id(id: &str) -> &str {
    let id = id.strip_prefix(EXCHANGE).unwrap_or(id);
    id.split_once('?').map_or(id, |(id, _)| id)
}

/// Exchange `id` read in `version`: a handle kaged takes in place of an id. `None`: what the
/// server got and gave, which the plain id means.
pub(super) fn exchange_at(id: &str, version: Option<&str>) -> String {
    match version {
        Some(v) => format!("{EXCHANGE}{}?version={v}", plain_id(id)),
        None => id.to_owned(),
    }
}

/// What a view shows of an edited message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Shown {
    /// Before any edit: the client's request, the server's response.
    Original,
    /// After every edit: the request the server got, the response the client got.
    #[default]
    Edited,
    /// The original against the edited one.
    Diff,
}

impl Shown {
    /// The choices of a view of `part`, in order.
    pub(super) fn choices(part: Part) -> [Self; 3] {
        match part {
            Part::Req => [Self::Edited, Self::Original, Self::Diff],
            Part::Resp => [Self::Original, Self::Edited, Self::Diff],
        }
    }

    /// The `version` kaged reads for it; `None`: its default (the request the server got, the
    /// response it gave), which Diff hands on too.
    pub(super) fn version(self, part: Part) -> Option<&'static str> {
        (self == Self::apart(part)).then(|| Self::apart_version(part))
    }

    /// The version that is not kaged's default.
    fn apart(part: Part) -> Self {
        match part {
            Part::Req => Self::Original,
            Part::Resp => Self::Edited,
        }
    }

    /// The `version` of the one that is not kaged's default.
    pub(super) fn apart_version(part: Part) -> &'static str {
        match part {
            Part::Req => "original",
            Part::Resp => "edited",
        }
    }
}

/// Someone who changed or dropped a message.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub(super) struct EditedBy {
    /// `intercept` (by hand), `rule`, `hook` or `guard`.
    pub kind: String,
    pub id: i64,
    pub name: String,
    /// What it changed (`method`, `url`, `status`, `body`, `headers`, `header:<Name>`); empty
    /// when it dropped or answered the message.
    pub fields: Vec<String>,
}

impl EditedBy {
    /// `Intercept`, `Rule #3 name`, `Hook #2 name`.
    pub(super) fn label(&self) -> String {
        let kind = match self.kind.as_str() {
            "intercept" => return "Intercept".to_owned(),
            "guard" => return "the request guard".to_owned(),
            "hook" => "Hook",
            _ => "Rule",
        };
        if self.name.is_empty() {
            format!("{kind} #{}", self.id)
        } else {
            format!("{kind} #{} {}", self.id, self.name)
        }
    }

    /// `Changed URL, body, header X-Id`; `None` when it changed no field.
    pub(super) fn changed(&self) -> Option<String> {
        if self.fields.is_empty() {
            return None;
        }
        let fields: Vec<String> = self
            .fields
            .iter()
            .map(|f| match f.split_once(':') {
                Some(("header", name)) => format!("header {name}"),
                _ if f == "url" => "URL".to_owned(),
                _ => f.clone(),
            })
            .collect();
        Some(format!("Changed {}", fields.join(", ")))
    }
}

/// `history.edits`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Edits {
    edited: Sides,
    dropped: Sides,
    original_only: Sides,
    masked: Sides,
    request_by: Vec<EditedBy>,
    response_by: Vec<EditedBy>,
}

/// What happened to one message on its way through the proxy.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct MessageEdits {
    edited: bool,
    /// Of an edited message only the original is recorded.
    original_only: bool,
    /// `<sensitive>` stands for a value in the edited version.
    masked: bool,
    /// Its receiver never got it.
    dropped: bool,
    /// A response whose request the server never got.
    unsent: bool,
    /// The proxy answered the request itself.
    answered: bool,
    pub by: Vec<EditedBy>,
}

impl MessageEdits {
    /// Of a WebSocket message; `None` when nothing touched it.
    pub(super) fn of_frame(m: &WsMsg) -> Option<Self> {
        (m.edited || m.dropped).then(|| Self {
            edited: m.edited,
            dropped: m.dropped,
            masked: m.masked,
            by: m.edited_by.clone(),
            ..Self::default()
        })
    }

    /// Whether both versions can be read.
    pub(super) fn both(&self) -> bool {
        self.edited && !self.original_only
    }

    /// Whether a view offers the versions: an answer the proxy made has no original.
    pub(super) fn choosable(&self) -> bool {
        self.both() && !self.unsent
    }

    /// The choice `shown` on the selector.
    pub(super) fn choice_label(&self, part: Part, shown: Shown) -> &'static str {
        match shown {
            Shown::Original => "Original",
            Shown::Edited if part == Part::Req && !self.dropped => "Sent",
            Shown::Edited => "Edited",
            Shown::Diff => "Diff",
        }
    }

    pub(super) fn badge(&self) -> &'static str {
        match (self.edited, self.dropped) {
            _ if self.unsent && !self.answered => "Not sent",
            _ if self.unsent => "Answered by the proxy",
            (true, true) if self.answered => "Edited, answered by the proxy",
            (false, true) if self.answered => "Answered by the proxy",
            (true, true) => "Edited, then dropped",
            (false, true) => "Dropped",
            (_, false) => "Edited",
        }
    }

    /// What the view of `part` shows, in words; `noun` names the message.
    pub(super) fn note(&self, part: Part, shown: Shown, noun: &str) -> String {
        let mut note = self.version_note(part, shown, noun);
        if self.masked && shown != Shown::Original {
            note.push_str(". <sensitive> stands for a rule's secret value, which is not stored");
        }
        note
    }

    fn version_note(&self, part: Part, shown: Shown, noun: &str) -> String {
        if self.unsent {
            return "The server never got the request".to_owned();
        }
        let version = match (part, shown) {
            _ if !self.edited => "",
            (Part::Req, _) if self.original_only => {
                "Showing what the client sent; the edited version was not recorded"
            }
            (Part::Resp, _) if self.original_only => {
                "Showing what the server sent; the edited version was not recorded"
            }
            (Part::Req, Shown::Original) => "Showing what the client sent",
            (Part::Resp, Shown::Original) => "Showing what the server sent",
            (Part::Req, Shown::Edited) if self.dropped => "Showing the edited version",
            (Part::Req, Shown::Edited) => "Showing what the server got",
            (Part::Resp, Shown::Edited) if self.dropped => "Showing the edited version",
            (Part::Resp, Shown::Edited) => "Showing what the client got, not what the server sent",
            (Part::Req, Shown::Diff) if !self.dropped => "Original → sent",
            (_, Shown::Diff) => "Original → edited",
        };
        if !self.dropped {
            return version.to_owned();
        }
        let receiver = match part {
            Part::Req => "server",
            Part::Resp => "client",
        };
        let dropped = format!("The {receiver} never got this {noun}");
        if version.is_empty() {
            dropped
        } else {
            format!("{dropped}. {version}")
        }
    }
}

impl Edits {
    /// What happened to side `part`; `None` when nothing touched it.
    pub(super) fn into_side(self, part: Part) -> Option<MessageEdits> {
        let side = match part {
            Part::Req => Sides::REQ,
            Part::Resp => Sides::RESP,
        };
        let unsent = part == Part::Resp && self.dropped.has(Sides::REQ);
        let mut out = MessageEdits {
            edited: self.edited.has(side),
            original_only: self.original_only.has(side),
            masked: self.masked.has(side),
            dropped: self.dropped.has(side),
            unsent,
            answered: self.dropped.has(Sides::REQ) && self.edited.has(Sides::RESP),
            by: Vec::new(),
        };
        if !(out.edited || out.dropped || out.unsent) {
            return None;
        }
        out.by = match part {
            // Who kept the request from the server changed no field of it.
            Part::Resp if unsent => self
                .request_by
                .into_iter()
                .filter(|e| e.fields.is_empty())
                .collect(),
            Part::Req => self.request_by,
            Part::Resp => self.response_by,
        };
        Some(out)
    }
}

/// The `version` a view of `part` showing `shown` has on screen, which it hands to other tools
/// and reads more of; `None`: kaged's default.
pub(super) fn shown_version(
    part: Part,
    shown: Shown,
    edits: Option<&MessageEdits>,
) -> Option<&'static str> {
    shown
        .version(part)
        .filter(|_| edits.is_some_and(MessageEdits::both))
}

/// The Edited cell of a history row: `✎` the edited sides, `✕` the dropped ones.
pub(super) fn mark(edited: Sides, dropped: Sides) -> String {
    let sides = |s: Sides| match (s.has(Sides::REQ), s.has(Sides::RESP)) {
        (true, true) => "Req+Resp",
        (true, false) => "Req",
        (false, _) => "Resp",
    };
    match (edited.is_empty(), dropped.is_empty()) {
        (true, true) => String::new(),
        (false, true) => format!("✎ {}", sides(edited)),
        (true, false) => format!("✕ {}", sides(dropped)),
        (false, false) => format!("✎ {} ✕ {}", sides(edited), sides(dropped)),
    }
}

/// [`mark`] in words, and which edited versions are missing; empty when nothing touched the
/// exchange.
pub(super) fn mark_words(edited: Sides, dropped: Sides, original_only: Sides) -> String {
    let unsent = dropped.has(Sides::REQ);
    let mut words = Vec::new();
    if edited.has(Sides::REQ) {
        words.push(if original_only.has(Sides::REQ) {
            "The request was edited; only the client's version is recorded"
        } else {
            "The request was edited"
        });
    }
    if unsent {
        words.push("The server never got the request");
    }
    if edited.has(Sides::RESP) {
        words.push(if unsent {
            "The proxy answered it"
        } else if original_only.has(Sides::RESP) {
            "The response was edited; only the server's version is recorded"
        } else {
            "The response was edited"
        });
    }
    if dropped.has(Sides::RESP) {
        words.push("The client never got the response");
    }
    words.join(". ")
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn side(edits: Value, part: Part) -> Option<MessageEdits> {
        serde_json::from_value::<Edits>(edits)
            .expect("a history.edits reply")
            .into_side(part)
    }

    /// The id a view of `part` in mode `shown` hands on.
    fn handed(edits: &Value, part: Part, shown: Shown) -> String {
        let edits = side(edits.clone(), part);
        exchange_at("7-1", shown_version(part, shown, edits.as_ref()))
    }

    #[test]
    fn hand_offs_name_the_version_on_screen() {
        let both = json!({"edited": "req,resp"});
        for (part, shown, id) in [
            (Part::Req, Shown::Edited, "7-1"),
            (Part::Req, Shown::Original, "kage://ex/7-1?version=original"),
            (Part::Req, Shown::Diff, "7-1"),
            (Part::Resp, Shown::Original, "7-1"),
            (Part::Resp, Shown::Edited, "kage://ex/7-1?version=edited"),
            (Part::Resp, Shown::Diff, "7-1"),
        ] {
            assert_eq!(handed(&both, part, shown), id, "{part:?} {shown:?}");
        }
        // One version only: the plain id, whatever the view would show by default.
        for edits in [
            json!({}),
            json!({"edited": "req"}),
            json!({"edited": "resp", "original_only": "resp"}),
        ] {
            assert_eq!(handed(&edits, Part::Resp, Shown::default()), "7-1");
        }
    }

    #[test]
    fn handles_give_their_id_back() {
        for id in ["7-1", "kage://ex/7-1", "kage://ex/7-1?version=original"] {
            assert_eq!(plain_id(id), "7-1");
        }
        assert_eq!(
            exchange_at("kage://ex/7-1?version=edited", Some("original")),
            "kage://ex/7-1?version=original"
        );
    }

    #[test]
    fn an_answered_request_has_no_original_response() {
        let edits = json!({
            "edited": "req,resp",
            "dropped": "req",
            "request_by": [
                {"kind": "intercept", "id": 0, "fields": ["url", "header:X-Id"]},
                {"kind": "rule", "id": 3, "name": "block ads"},
            ],
        });
        let resp = side(edits.clone(), Part::Resp).expect("the proxy answered");
        assert!(!resp.choosable());
        assert_eq!(resp.badge(), "Answered by the proxy");
        let by: Vec<String> = resp.by.iter().map(EditedBy::label).collect();
        assert_eq!(by, ["Rule #3 block ads"], "an editor did not answer");
        assert_eq!(
            handed(&edits, Part::Resp, Shown::default()),
            "kage://ex/7-1?version=edited",
            "the answer is what is on screen"
        );

        let req = side(edits, Part::Req).expect("edited, then answered");
        assert!(req.choosable());
        assert_eq!(req.badge(), "Edited, answered by the proxy");
        assert_eq!(
            req.choice_label(Part::Req, Shown::Edited),
            "Edited",
            "an unsent request is not called Sent"
        );
        assert_eq!(
            req.by[0].changed().as_deref(),
            Some("Changed URL, header X-Id")
        );
        assert_eq!(req.by[1].changed(), None);
    }
}

//! Recording a browser login: the page script that reports the operator's actions, and their
//! translation into [`BrowserStep`]s whose fill values are placeholders, not secrets.

use serde_json::Value;

use crate::BrowserStep;

/// The isolated world the recorder and its binding live in.
pub const RECORDER_WORLD: &str = "kage-recorder";

/// Captures clicks, form changes and Enter presses with stable selectors and reports them
/// through the `__kageRec` binding. Runs in the isolated world [`RECORDER_WORLD`]: page scripts
/// share the DOM but can neither see the binding nor forge steps.
pub const RECORDER_JS: &str = r#"(() => {
  if (window.__kageRecOn) return; window.__kageRecOn = true;
  const send = (o) => { try { window.__kageRec(JSON.stringify(o)); } catch (e) {} };
  const unique = (s) => { try { return document.querySelectorAll(s).length === 1; } catch (e) { return false; } };
  const q = (v) => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  const volatile = /\d{3,}|[0-9a-f]{8,}/i;
  const path = (el) => {
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && parts.length < 6) {
      if (cur !== el && cur.id && !volatile.test(cur.id) && unique('#' + CSS.escape(cur.id))) {
        parts.unshift('#' + CSS.escape(cur.id));
        break;
      }
      if (cur === document.body) { parts.unshift('body'); break; }
      const tag = cur.tagName.toLowerCase();
      let n = 1, sib = cur;
      while ((sib = sib.previousElementSibling)) if (sib.tagName === cur.tagName) n++;
      parts.unshift(tag + ':nth-of-type(' + n + ')');
      cur = cur.parentElement;
    }
    return parts.join(' > ');
  };
  const sel = (el) => {
    const tag = el.tagName.toLowerCase();
    if (el.id && !volatile.test(el.id) && unique('#' + CSS.escape(el.id))) return '#' + CSS.escape(el.id);
    const name = el.getAttribute('name');
    if (name && unique(tag + '[name=' + q(name) + ']')) return tag + '[name=' + q(name) + ']';
    for (const a of ['data-testid', 'data-test', 'data-qa', 'aria-label']) {
      const v = el.getAttribute(a);
      if (v && unique('[' + a + '=' + q(v) + ']')) return '[' + a + '=' + q(v) + ']';
    }
    const type = el.getAttribute('type'), ph = el.getAttribute('placeholder');
    if (tag === 'input' && type && ph) {
      const s = 'input[type=' + q(type) + '][placeholder=' + q(ph) + ']';
      if (unique(s)) return s;
    }
    return path(el);
  };
  const field = (el) => el && (el.tagName === 'INPUT' || el.tagName === 'SELECT' || el.tagName === 'TEXTAREA');
  const fill = (el) => {
    const type = (el.getAttribute('type') || '').toLowerCase();
    if (type === 'checkbox' || type === 'radio') {
      send({action: 'check', selector: sel(el), checked: el.checked});
      return;
    }
    if (el.__kageLast === el.value) return;
    el.__kageLast = el.value;
    const auto = (el.getAttribute('autocomplete') || '').toLowerCase();
    const secret = el.__kagePw || type === 'password' || ['current-password', 'new-password', 'one-time-code'].includes(auto);
    send({action: el.tagName === 'SELECT' ? 'select' : 'fill', selector: sel(el), value: el.value, input_type: secret ? 'password' : type});
  };
  // Only the operator's own input is recorded: the page's synthetic events (isTrusted false)
  // could plant steps.
  document.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    const t = e.target && e.target.closest && e.target.closest('button,a,[role=button],input[type=submit],input[type=button],[onclick],label,summary');
    if (!t) return;
    if (t.tagName === 'LABEL' && t.control && ['checkbox', 'radio'].includes((t.control.type || '').toLowerCase())) return;
    send({action: 'click', selector: sel(t)});
  }, true);
  // A field that ever was a password stays secret ("show password" toggles its type).
  document.addEventListener('focusin', (e) => { if (e.isTrusted && field(e.target) && (e.target.getAttribute('type') || '').toLowerCase() === 'password') e.target.__kagePw = true; }, true);
  document.addEventListener('change', (e) => { if (e.isTrusted && field(e.target)) fill(e.target); }, true);
  document.addEventListener('keydown', (e) => {
    if (!e.isTrusted || e.key !== 'Enter') return;
    if (field(e.target) && e.target.tagName !== 'SELECT') fill(e.target);
    send({action: 'press', key: 'Enter'});
  }, true);
})()"#;

/// Most steps a recording keeps: the most [`crate::BrowserLogin::validate`] accepts.
pub const MAX_RECORDED_STEPS: usize = 200;

/// The account values recorded fill values are matched against, and where a secret one goes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordValues {
    /// The account the login is recorded for; empty: none, so no value becomes an
    /// `{{acct:…}}` placeholder.
    pub account: String,
    pub password: String,
    pub username: String,
    pub email: String,
    /// The account's TOTP codes accepted as current (its window and neighbours).
    pub totp: Vec<String>,
    /// The vault label the next secret fill value is stored under (`rec-PROFILE-N`): the
    /// recorded step refers to it as `{{secret:[ACCOUNT/]LABEL}}`.
    pub secret_label: String,
}

/// What a recorded fill value becomes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recorded {
    /// An `{{acct:ACCOUNT.FIELD}}` placeholder: the account's password, username, email or
    /// current TOTP.
    Placeholder(String),
    /// The value as typed.
    Literal(String),
    /// A value for the vault: another password field's value, or text with placeholder syntax
    /// (the page can set a field's value), which replay must type as written.
    VaultPassword(String),
}

/// A recorded fill value of a field of `field_type` (`password` for any secret field) as a
/// placeholder when it is one of the account's values.
#[must_use]
pub fn recorded_value(v: &str, field_type: &str, vals: &RecordValues) -> Recorded {
    let account = vals.account.as_str();
    if !account.is_empty() {
        for (field, own) in [
            ("password", &vals.password),
            ("username", &vals.username),
            ("email", &vals.email),
        ] {
            if !own.is_empty() && own == v {
                return Recorded::Placeholder(format!("{{{{acct:{account}.{field}}}}}"));
            }
        }
        if (6..=8).contains(&v.len())
            && v.bytes().all(|b| b.is_ascii_digit())
            && vals.totp.iter().any(|t| t == v)
        {
            return Recorded::Placeholder(format!("{{{{acct:{account}.totp}}}}"));
        }
    }
    if field_type != "password" && !v.contains("{{") {
        return Recorded::Literal(v.to_owned());
    }
    Recorded::VaultPassword(v.to_owned())
}

/// The `{{secret:…}}` placeholder of vault label `label` of `account` (empty: a global one).
fn secret_placeholder(account: &str, label: &str) -> String {
    if account.is_empty() {
        format!("{{{{secret:{label}}}}}")
    } else {
        format!("{{{{secret:{account}/{label}}}}}")
    }
}

/// Turns a `__kageRec` payload into a step, fill values as placeholders. The second value is
/// a secret the caller stores in the vault under `vals.secret_label` (the step already refers
/// to it). `None` for an unknown action.
#[must_use]
pub fn recorded_step(
    payload: &Value,
    vals: &RecordValues,
) -> Option<(BrowserStep, Option<String>)> {
    let s = |k: &str| payload[k].as_str().unwrap_or_default().to_owned();
    let fill_value = |field_type: &str| {
        let v = payload["value"].as_str().unwrap_or_default();
        match recorded_value(v, field_type, vals) {
            Recorded::Placeholder(v) | Recorded::Literal(v) => (v, None),
            Recorded::VaultPassword(secret) => (
                secret_placeholder(&vals.account, &vals.secret_label),
                Some(secret),
            ),
        }
    };
    Some(match payload["action"].as_str()? {
        "click" => (
            BrowserStep::Click {
                selector: s("selector"),
            },
            None,
        ),
        "fill" => {
            let (value, secret) = fill_value(payload["input_type"].as_str().unwrap_or_default());
            (
                BrowserStep::Fill {
                    selector: s("selector"),
                    value,
                },
                secret,
            )
        }
        "select" => {
            let (value, secret) = fill_value("select");
            (
                BrowserStep::Select {
                    selector: s("selector"),
                    value,
                },
                secret,
            )
        }
        "check" => (
            BrowserStep::Check {
                selector: s("selector"),
                checked: payload["checked"].as_bool().unwrap_or(true),
            },
            None,
        ),
        "press" => (BrowserStep::Press { key: s("key") }, None),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn alice() -> RecordValues {
        RecordValues {
            account: "alice".into(),
            password: "Pa55word!".into(),
            username: "al".into(),
            email: "al@example.com".into(),
            totp: vec!["123456".into(), "654321".into()],
            secret_label: "rec-p-1".into(),
        }
    }

    #[test]
    fn the_accounts_values_become_placeholders() {
        let v = alice();
        let ph = |s: &str| Recorded::Placeholder(s.to_owned());
        assert_eq!(
            recorded_value("Pa55word!", "password", &v),
            ph("{{acct:alice.password}}")
        );
        assert_eq!(
            recorded_value("al", "text", &v),
            ph("{{acct:alice.username}}")
        );
        assert_eq!(
            recorded_value("al@example.com", "email", &v),
            ph("{{acct:alice.email}}")
        );
        assert_eq!(
            recorded_value("654321", "password", &v),
            ph("{{acct:alice.totp}}")
        );
        assert_eq!(
            recorded_value("hello", "text", &v),
            Recorded::Literal("hello".into())
        );
        assert_eq!(
            recorded_value("12345", "text", &v),
            Recorded::Literal("12345".into()),
            "not a TOTP"
        );
        assert_eq!(
            recorded_value("other-secret", "password", &v),
            Recorded::VaultPassword("other-secret".into())
        );
        assert_eq!(
            recorded_value("{{acct:bob.password}}", "text", &v),
            Recorded::VaultPassword("{{acct:bob.password}}".into()),
            "placeholder syntax the page typed is never expanded"
        );
        let nobody = RecordValues {
            account: String::new(),
            ..alice()
        };
        assert_eq!(
            recorded_value("Pa55word!", "password", &nobody),
            Recorded::VaultPassword("Pa55word!".into()),
            "no account: no acct placeholder"
        );
        assert_eq!(
            recorded_value("", "text", &RecordValues::default()),
            Recorded::Literal(String::new())
        );
    }

    #[test]
    fn payloads_become_steps() {
        let v = alice();
        let password = |value: &str| json!({"action": "fill", "selector": "#pw", "value": value, "input_type": "password"});
        assert_eq!(
            recorded_step(&password("Pa55word!"), &v),
            Some((
                BrowserStep::Fill {
                    selector: "#pw".into(),
                    value: "{{acct:alice.password}}".into()
                },
                None
            ))
        );
        assert_eq!(
            recorded_step(&password("s3cr3t"), &v),
            Some((
                BrowserStep::Fill {
                    selector: "#pw".into(),
                    value: "{{secret:alice/rec-p-1}}".into()
                },
                Some("s3cr3t".into())
            ))
        );
        let nobody = RecordValues {
            account: String::new(),
            ..alice()
        };
        assert_eq!(
            recorded_step(
                &json!({"action": "select", "selector": "#s", "value": "{{x}}"}),
                &nobody
            ),
            Some((
                BrowserStep::Select {
                    selector: "#s".into(),
                    value: "{{secret:rec-p-1}}".into()
                },
                Some("{{x}}".into())
            ))
        );
        assert_eq!(
            recorded_step(&json!({"action": "click", "selector": "button"}), &v),
            Some((
                BrowserStep::Click {
                    selector: "button".into()
                },
                None
            ))
        );
        assert_eq!(
            recorded_step(&json!({"action": "check", "selector": "#c"}), &v),
            Some((
                BrowserStep::Check {
                    selector: "#c".into(),
                    checked: true
                },
                None
            ))
        );
        assert_eq!(
            recorded_step(&json!({"action": "press", "key": "Enter"}), &v),
            Some((
                BrowserStep::Press {
                    key: "Enter".into()
                },
                None
            ))
        );
        assert_eq!(recorded_step(&json!({"action": "hover"}), &v), None);
        assert_eq!(recorded_step(&json!({}), &v), None);
    }
}

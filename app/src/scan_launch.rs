//! New scan…: the active-scan launcher (`job.start {kind: "scan"}`), opened from the Dashboard,
//! the History and Site map menus, and Scripts (an inline check).

use std::collections::BTreeSet;

use gpui::{
    component::{
        ActiveTheme, Disableable,
        button::ButtonVariants,
        checkbox::Checkbox,
        h_flex,
        input::{Editor, EditorState, InputState},
        v_flex,
    },
    prelude::*,
    *,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    field, fill, identity,
    intruder::Personas,
    net_settings::{project_relative, project_root},
    preferences::Tool,
    shared::{self, Shared, ToolEvent},
    widgets,
};

const STRENGTHS: [&str; 4] = ["Default", "low", "medium", "high"];
const THRESHOLDS: [&str; 4] = ["Default", "tentative", "firm", "certain"];
const CUSTOM: [&str; 3] = ["None", "File or folder", "Inline source"];
/// Built-in checks that trace pages in a browser.
pub(super) const DOM_CHECKS: [&str; 3] = ["dom-xss", "dom-redirect", "postmessage"];

const HELP_TARGET: widgets::Help = widgets::Help {
    title: "What to scan",
    text: &[
        "A scan replays captured requests (exchanges) with attack payloads; it never crawls.",
        "Exchanges: ids from History or Site map, e.g. 12, 40, 41. When filled, Host is ignored.",
        "or host: scans the most recent exchanges captured for that host (e.g. api.example.com), up to Limit (1–1000).",
    ],
    terms: &[],
    example: None,
};
const HELP_CUSTOM: widgets::Help = widgets::Help {
    title: "Custom checks",
    text: &["Run your own Rhai checks instead of the built-in ones."],
    terms: &[
        ("None", "use built-in checks"),
        (
            "File or folder",
            "a .rhai file or a folder of them, inside the project",
        ),
        ("Inline source", "a check written here: fn check(ex) { … }"),
    ],
    example: None,
};
const HELP_BUILTIN: widgets::Help = widgets::Help {
    title: "Built-in checks",
    text: &[
        "Active checks shipped with Kage (SQLi, XSS, SSRF, …). Untick All built-in to pick some.",
        "DOM checks (dom-xss, dom-redirect, postmessage) load pages in a browser and need a Browser profile.",
    ],
    terms: &[],
    example: None,
};
const HELP_STRENGTH: widgets::Help = widgets::Help {
    title: "Strength and threshold",
    text: &["Default uses the project's scan policy (Settings)."],
    terms: &[
        (
            "Strength",
            "how many payloads each check sends: low is fast and quiet, high is thorough and noisy (policy default: medium)",
        ),
        (
            "Threshold",
            "least confidence a finding needs to be filed: tentative files everything, certain only confirmed issues (policy default: tentative)",
        ),
    ],
    example: None,
};
const HELP_SEND_AS: widgets::Help = widgets::Help {
    title: "Send as",
    text: &[],
    terms: &[
        (
            "Persona",
            "replays requests with that persona's session (cookies, headers) instead of the captured ones; No persona keeps them as captured",
        ),
        (
            "Browser profile",
            "the browser DOM checks run in; None skips DOM checks",
        ),
    ],
    example: None,
};
const HELP_RATE: widgets::Help = widgets::Help {
    title: "Rate and label",
    text: &[],
    terms: &[
        (
            "RPS",
            "most requests per second this scan sends; blank = no extra limit",
        ),
        (
            "Pool",
            "resource pool sharing concurrency and throttling with other jobs; blank = default",
        ),
        ("Label", "a name for this scan on the Dashboard"),
    ],
    example: None,
};

/// A `scan.rules` item.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Rule {
    id: String,
    name: String,
    kind: String,
}

#[derive(Deserialize)]
struct Rules {
    items: Vec<Rule>,
}

/// Whether DOM checks would run without a browser: every built-in, or one named.
fn dom_without_browser(all: bool, chosen: &BTreeSet<String>, browser: &str) -> bool {
    browser.is_empty() && (all || DOM_CHECKS.iter().any(|c| chosen.contains(*c)))
}

/// Parses an optional RPS input: blank means unset, otherwise a finite number above 0.
fn parse_rps(raw: &str) -> Result<Option<f64>, &'static str> {
    let rps = raw.trim();
    if rps.is_empty() {
        return Ok(None);
    }
    rps.parse::<f64>()
        .ok()
        .filter(|n| n.is_finite() && *n > 0.0)
        .map(Some)
        .ok_or("RPS: enter a number above 0.")
}

/// What a scan is launched on.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct ScanTarget {
    pub ids: Vec<String>,
    pub host: Option<String>,
    /// An inline check (Scripts' "Run as scan check…").
    pub source: Option<String>,
}

pub(super) struct ScanLauncher {
    ids: Entity<InputState>,
    host: Entity<InputState>,
    limit: Entity<InputState>,
    all_builtin: bool,
    rules: Vec<Rule>,
    chosen: BTreeSet<String>,
    custom: usize,
    checks: Entity<InputState>,
    source: Entity<EditorState>,
    strength: usize,
    threshold: usize,
    personas: Personas,
    persona: String,
    browsers: Vec<String>,
    /// Index into `browsers` + 1; 0 = none.
    browser: usize,
    rps: Entity<InputState>,
    pool: Entity<InputState>,
    label: Entity<InputState>,
    error: Option<String>,
    load_task: Option<Task<()>>,
    start_task: Option<Task<()>>,
    /// The checks file picker: apart from `load_task`, which `open` replaces.
    picker: Option<Task<()>>,
}

impl EventEmitter<ToolEvent> for ScanLauncher {}

impl ScanLauncher {
    pub(super) fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let limit = field("100", window, cx);
        fill(&limit, "100", window, cx);
        Self {
            ids: field("Exchange ids (comma-separated)", window, cx),
            host: field("Host (recent exchanges)", window, cx),
            limit,
            all_builtin: true,
            rules: Vec::new(),
            chosen: BTreeSet::new(),
            custom: 0,
            checks: field("checks/ or my-check.rhai (inside the project)", window, cx),
            source: cx.new(|cx| {
                EditorState::new(window, cx)
                    .line_number(true)
                    .placeholder("fn check(ex) { … }")
            }),
            strength: 0,
            threshold: 0,
            personas: Personas::default(),
            persona: String::new(),
            browsers: Vec::new(),
            browser: 0,
            rps: field("unlimited", window, cx),
            pool: field("default", window, cx),
            label: field("Name shown on the Dashboard", window, cx),
            error: None,
            load_task: None,
            start_task: None,
            picker: None,
        }
    }

    /// Forgets the previous project's lists and entries.
    pub(super) fn clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for f in [
            &self.ids,
            &self.host,
            &self.checks,
            &self.rps,
            &self.pool,
            &self.label,
        ] {
            fill(f, "", window, cx);
        }
        fill(&self.limit, "100", window, cx);
        self.source.update(cx, |e, cx| e.set_value("", window, cx));
        self.all_builtin = true;
        self.rules.clear();
        self.chosen.clear();
        self.custom = 0;
        self.strength = 0;
        self.threshold = 0;
        self.personas = Personas::default();
        self.persona.clear();
        self.browsers.clear();
        self.browser = 0;
        self.error = None;
        self.load_task = None;
        self.start_task = None;
        self.picker = None;
        cx.notify();
    }

    /// Opens on `target`, reloading the rule, persona and browser lists.
    pub(super) fn open(&mut self, target: ScanTarget, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        fill(&self.ids, target.ids.join(", "), window, cx);
        fill(&self.host, target.host.unwrap_or_default(), window, cx);
        // An inline check opens on Inline source; any other target without custom checks.
        match target.source {
            Some(source) => {
                self.custom = 2;
                self.source
                    .update(cx, |e, cx| e.set_value(source, window, cx));
            }
            None => self.custom = 0,
        }
        self.personas
            .load(|v: &mut Self| &mut v.personas, window, cx);
        self.load_task = Some(shared::spawn(
            window,
            cx,
            |mut api| async move {
                let rules: Rules =
                    super::live::call(&mut api, false, "scan.rules", json!({})).await?;
                let browsers = identity::names(&mut api, "browser.ls", "name").await?;
                Ok((rules.items, browsers))
            },
            |view: &mut Self, result: Result<(Vec<Rule>, Vec<String>), String>, _, cx| {
                view.load_task = None;
                match result {
                    Ok((rules, browsers)) => {
                        view.rules = rules.into_iter().filter(|r| r.kind == "active").collect();
                        view.browsers = browsers;
                        view.browser = view.browser.min(view.browsers.len());
                    }
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn browser_name(&self) -> &str {
        self.browser
            .checked_sub(1)
            .and_then(|i| self.browsers.get(i))
            .map_or("", String::as_str)
    }

    fn args(&self, cx: &App) -> Result<Value, String> {
        let mut args = json!({"kind": "scan"});
        let ids: Vec<String> = self
            .ids
            .read(cx)
            .value()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let host = self.host.read(cx).value().trim().to_owned();
        match (ids.is_empty(), host.is_empty()) {
            (false, _) => args["ids"] = json!(ids),
            (true, false) => {
                args["host"] = json!(host);
                let limit: i64 = self
                    .limit
                    .read(cx)
                    .value()
                    .trim()
                    .parse()
                    .ok()
                    .filter(|n| (1..=1000).contains(n))
                    .ok_or("Limit: enter 1 to 1000 exchanges.")?;
                args["limit"] = json!(limit);
            }
            (true, true) => return Err("Enter exchange ids or a host to scan.".to_owned()),
        }
        match self.custom {
            1 => {
                let path = self.checks.read(cx).value().trim().to_owned();
                if path.is_empty() {
                    return Err("Enter the check script file or folder.".to_owned());
                }
                args["checks"] = json!(path);
            }
            2 => {
                let source = self.source.read(cx).value().to_string();
                if source.trim().is_empty() {
                    return Err("Write the inline check (fn check(ex) { … }).".to_owned());
                }
                args["source"] = json!(source);
            }
            _ if self.all_builtin => args["builtin"] = json!(["all"]),
            _ if self.chosen.is_empty() => {
                return Err("Pick built-in checks, or All built-in.".to_owned());
            }
            _ => args["builtin"] = json!(self.chosen.iter().collect::<Vec<_>>()),
        }
        if self.strength > 0 {
            args["strength"] = json!(STRENGTHS[self.strength]);
        }
        if self.threshold > 0 {
            args["threshold"] = json!(THRESHOLDS[self.threshold]);
        }
        Personas::arg(&mut args, &self.persona);
        let browser = self.browser_name();
        if !browser.is_empty() {
            args["browser"] = json!(browser);
        }
        if let Some(n) = parse_rps(&self.rps.read(cx).value())? {
            args["rps"] = json!(n);
        }
        for (key, input) in [("pool", &self.pool), ("label", &self.label)] {
            let v = input.read(cx).value().trim().to_owned();
            if !v.is_empty() {
                args[key] = json!(v);
            }
        }
        Ok(args)
    }

    fn start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let args = match self.args(cx) {
            Ok(args) => args,
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                return;
            }
        };
        self.error = None;
        self.start_task = Some(shared::request(
            window,
            cx,
            true,
            "job.start",
            args,
            |view: &mut Self, result: Result<Value, String>, _, cx| {
                view.start_task = None;
                match result {
                    Ok(_) => cx.emit(ToolEvent::Show(Tool::Dashboard)),
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    /// Picks a check file or folder inside the project (DR-3).
    fn pick_checks(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(data) = cx.global::<Shared>().data.clone() else {
            return;
        };
        let root = project_root(&data);
        let paths = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: true,
            multiple: false,
            prompt: Some("Choose".into()),
        });
        self.picker = Some(cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = paths.await else {
                return;
            };
            let Some(path) = paths.into_iter().next() else {
                return;
            };
            let _ = this.update_in(cx, |view, window, cx| {
                match project_relative(&root, &path) {
                    Ok(rel) => fill(&view.checks, rel, window, cx),
                    Err(e) => view.error = Some(e),
                }
                cx.notify();
            });
        }));
    }
}

impl Render for ScanLauncher {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = cx.theme();
        let row = |label: &'static str, help: &'static widgets::Help| {
            h_flex().gap_2().child(widgets::prop_label_help(
                label,
                widgets::help(SharedString::from(format!("scan-help-{label}")), help),
                cx,
            ))
        };
        let browsers: Vec<SharedString> = std::iter::once(SharedString::from("None"))
            .chain(self.browsers.iter().map(|b| b.clone().into()))
            .collect();
        let warn = self.custom == 0
            && dom_without_browser(self.all_builtin, &self.chosen, self.browser_name());
        let rules = self.rules.iter().map(|r| {
            let id = r.id.clone();
            Checkbox::new(SharedString::from(format!("scan-rule-{}", r.id)))
                .label(format!("{} ({})", r.name, r.id))
                .checked(self.chosen.contains(&r.id))
                .disabled(self.all_builtin)
                .on_click(cx.listener(move |view, on: &bool, _, cx| {
                    if *on {
                        view.chosen.insert(id.clone());
                    } else {
                        view.chosen.remove(&id);
                    }
                    cx.notify();
                }))
        });
        v_flex()
            .size_full()
            .p_4()
            .gap_2()
            .child(widgets::heading("New scan", cx))
            .child(
                row("Exchanges", &HELP_TARGET).child(div().flex_1().child(widgets::input(
                    &self.ids,
                    "Exchange ids",
                    cx,
                ))),
            )
            .child(
                row("or host", &HELP_TARGET)
                    .child(div().flex_1().child(widgets::input(&self.host, "Host", cx)))
                    .child(widgets::label("Limit", cx))
                    .child(
                        div()
                            .w(px(70.))
                            .child(widgets::input(&self.limit, "Limit", cx)),
                    ),
            )
            .child(
                row("Custom checks", &HELP_CUSTOM)
                    .child(widgets::choice(
                        "scan-custom",
                        &CUSTOM,
                        self.custom,
                        cx,
                        |view, i, _, cx| {
                            view.custom = i;
                            cx.notify();
                        },
                    ))
                    .when(self.custom == 1, |el| {
                        el.child(div().flex_1().child(widgets::input(
                            &self.checks,
                            "Checks path",
                            cx,
                        )))
                        .child(
                            widgets::button("scan-checks-pick", "Choose…", cx)
                                .ghost()
                                .on_click(
                                    cx.listener(|view, _, window, cx| view.pick_checks(window, cx)),
                                ),
                        )
                    }),
            )
            .when(self.custom == 2, |el| {
                el.child(
                    div()
                        .h(px(140.))
                        .rounded(px(6.))
                        .border_1()
                        .border_color(t.border)
                        .overflow_hidden()
                        .child(
                            Editor::new(&self.source)
                                .bordered(false)
                                .aria_label("Inline check")
                                .h(relative(1.)),
                        ),
                )
            })
            .when(self.custom == 0, |el| {
                el.child(
                    row("Built-in checks", &HELP_BUILTIN).child(
                        Checkbox::new("scan-all")
                            .label("All built-in")
                            .checked(self.all_builtin)
                            .on_click(cx.listener(|view, on: &bool, _, cx| {
                                view.all_builtin = *on;
                                cx.notify();
                            })),
                    ),
                )
                .when(!self.all_builtin, |el| {
                    el.child(
                        div()
                            .id("scan-rules")
                            .max_h(px(150.))
                            .overflow_y_scroll()
                            .child(v_flex().gap_1().pl(px(120.)).children(rules)),
                    )
                })
            })
            .child(
                row("Strength", &HELP_STRENGTH)
                    .child(widgets::choice(
                        "scan-strength",
                        &STRENGTHS,
                        self.strength,
                        cx,
                        |view, i, _, cx| {
                            view.strength = i;
                            cx.notify();
                        },
                    ))
                    .child(widgets::label("Threshold", cx))
                    .child(widgets::choice(
                        "scan-threshold",
                        &THRESHOLDS,
                        self.threshold,
                        cx,
                        |view, i, _, cx| {
                            view.threshold = i;
                            cx.notify();
                        },
                    )),
            )
            .child(
                row("Send as", &HELP_SEND_AS)
                    .child(self.personas.dropdown(
                        "scan-persona",
                        &self.persona,
                        |v: &mut Self| &mut v.personas,
                        cx,
                        |view: &mut Self, key, _, cx| {
                            view.persona = key;
                            cx.notify();
                        },
                    ))
                    .child(widgets::label("Browser profile", cx))
                    .child(widgets::choice_list(
                        "scan-browser",
                        browsers,
                        self.browser,
                        cx,
                        |view, i, _, cx| {
                            view.browser = i;
                            cx.notify();
                        },
                    )),
            )
            .when(warn, |el| {
                el.child(widgets::banner(
                    "DOM checks are skipped without a browser profile".to_owned(),
                    t.warning,
                ))
            })
            .child(
                row("RPS", &HELP_RATE)
                    .child(div().w(px(70.)).child(widgets::input(&self.rps, "RPS", cx)))
                    .child(widgets::label("Pool", cx))
                    .child(
                        div()
                            .w(px(110.))
                            .child(widgets::input(&self.pool, "Pool", cx)),
                    )
                    .child(widgets::label("Label", cx))
                    .child(
                        div()
                            .flex_1()
                            .child(widgets::input(&self.label, "Label", cx)),
                    ),
            )
            .when_some(self.error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger))
            })
            .child(div().flex_1())
            .child(
                h_flex().justify_end().child(
                    widgets::button("scan-start", "Start scan", cx)
                        .primary()
                        .disabled(self.start_task.is_some())
                        .on_click(cx.listener(|view, _, window, cx| view.start(window, cx))),
                ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn dom_checks_need_a_browser() {
        let none = BTreeSet::new();
        assert!(
            dom_without_browser(true, &none, ""),
            "All built-in includes DOM checks"
        );
        assert!(!dom_without_browser(true, &none, "default"));
        let sqli: BTreeSet<String> = ["sqli".to_owned()].into();
        assert!(!dom_without_browser(false, &sqli, ""));
        let dom: BTreeSet<String> = ["sqli".to_owned(), "postmessage".to_owned()].into();
        assert!(dom_without_browser(false, &dom, ""));
    }

    #[test]
    fn parse_rps_rejects_non_finite() {
        assert_eq!(parse_rps(""), Ok(None));
        assert_eq!(parse_rps("5"), Ok(Some(5.0)));
        for bad in ["0", "-2", "inf", "Infinity", "NaN"] {
            assert!(parse_rps(bad).is_err(), "expected error for {bad:?}");
        }
    }
}

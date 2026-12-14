//! Settings › Proxy listener: runtime listeners (`listen.ls`, `listen.add`, `listen.rm`;
//! DR-18). Settings › Connections: client certificates (`net.show`, `net.cert_add`,
//! `net.cert_rm`); PKCS#11 modules only from kaged's `--pkcs11-module` allowlist (DR-6).

use std::path::{Path, PathBuf};

use gpui::component::checkbox::Checkbox;
use gpui::component::input::{Editor, EditorState};
use serde::Deserialize;

use super::*;

/// Listener kinds `listen.add` starts.
pub(super) const KINDS: &[&str] = &[
    "reverse",
    "tcp_reverse",
    "quic_reverse",
    "transparent",
    "transparent_udp",
    "dns",
    "socks5",
];
const CERT_KINDS: &[&str] = &["PEM", "PKCS#12", "PKCS#11"];

/// A `listen.ls` item.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct ListenerRow {
    pub id: String,
    pub kind: String,
    pub listen: String,
    pub bound: String,
    pub target: String,
    pub upstream: String,
    pub public: bool,
    pub source: String,
    pub hint: Option<String>,
}

/// The parts of `net.show` these pages read.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct NetShow {
    pub client_certs: Vec<CertRow>,
    pub pkcs11_modules: Vec<String>,
    pub upstream_cli: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct CertRow {
    pub host: String,
    pub cert: String,
    pub key: String,
    pub pkcs11: Option<Value>,
}

/// Where the project's files live: the parent of `kage-data/`, else the data dir (DR-3).
pub(super) fn project_root(data: &Path) -> PathBuf {
    match (data.file_name(), data.parent()) {
        (Some(n), Some(p)) if n == "kage-data" => p.to_path_buf(),
        _ => data.to_path_buf(),
    }
}

/// `path` relative to the project folder `root`; an error naming the folder when it is
/// outside.
pub(super) fn project_relative(root: &Path, path: &Path) -> Result<String, String> {
    let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let (root, path) = (canon(root), canon(path));
    path.strip_prefix(&root)
        .ok()
        .filter(|r| !r.as_os_str().is_empty())
        .map(|r| r.to_string_lossy().into_owned())
        .ok_or_else(|| format!("Pick a file inside the project folder ({})", root.display()))
}

/// Which certificate file a picker fills.
#[derive(Clone, Copy)]
enum CertFile {
    Cert,
    Key,
}

pub(super) struct NetForms {
    pub listeners: Vec<ListenerRow>,
    listen_task: Option<Task<()>>,
    /// `listen.ls`: apart from `listen_task`, so a listener event's reload never drops an
    /// add or remove in flight.
    ls_task: Option<Task<()>>,
    listen_error: Option<String>,
    /// What a started listener still needs (pf rules), shown copyable.
    hint: Option<Entity<EditorState>>,
    adding: bool,
    kind: usize,
    listen: Entity<InputState>,
    target: Entity<InputState>,
    upstream: Entity<InputState>,
    udp: bool,
    public: bool,
    persist: bool,
    pub net: Option<NetShow>,
    net_task: Option<Task<()>>,
    cert_adding: bool,
    cert_kind: usize,
    host: Entity<InputState>,
    cert: Option<String>,
    key: Option<String>,
    password: Entity<InputState>,
    module: usize,
    token: Entity<InputState>,
    key_label: Entity<InputState>,
    pin: Entity<InputState>,
    cert_error: Option<String>,
    cert_task: Option<Task<()>>,
    picker: Option<Task<()>>,
}

impl NetForms {
    pub(super) fn new(window: &mut Window, cx: &mut App) -> Self {
        Self {
            listeners: Vec::new(),
            listen_task: None,
            ls_task: None,
            listen_error: None,
            hint: None,
            adding: false,
            kind: 0,
            listen: field("127.0.0.1:8081", window, cx),
            target: field("http://127.0.0.1:9000", window, cx),
            upstream: field("resolver ip:port (default: the system's)", window, cx),
            udp: false,
            public: false,
            persist: true,
            net: None,
            net_task: None,
            cert_adding: false,
            cert_kind: 0,
            host: field(
                "host rule: api.example.com, *.corp, 10.0.0.0/8:443",
                window,
                cx,
            ),
            cert: None,
            key: None,
            password: secret_field("{{secret:NAME}} or the password", window, cx),
            module: 0,
            token: field(
                "token label (default: the first holding the key)",
                window,
                cx,
            ),
            key_label: field("key label on the token", window, cx),
            pin: field("{{secret:NAME}}", window, cx),
            cert_error: None,
            cert_task: None,
            picker: None,
        }
    }
}

impl NetForms {
    /// Forgets the previous project's listeners and network settings.
    pub(super) fn clear(&mut self) {
        self.listeners.clear();
        self.listen_task = None;
        self.ls_task = None;
        self.listen_error = None;
        self.hint = None;
        self.net = None;
        self.net_task = None;
        self.module = 0;
        self.cert = None;
        self.key = None;
        self.cert_error = None;
        self.cert_task = None;
        self.picker = None;
    }
}

fn reverse_kind(kind: &str) -> bool {
    matches!(kind, "reverse" | "tcp_reverse" | "quic_reverse")
}

impl Desktop {
    /// Reads the listeners and `net.show` for the Proxy and Connections pages.
    pub(super) fn load_net(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if cx.global::<Shared>().api.is_none() {
            self.settings.net.clear();
            cx.notify();
            return;
        }
        self.settings.net.ls_task = Some(shared::request(
            window,
            cx,
            false,
            "listen.ls",
            json!({}),
            |app: &mut Self, r: Result<shared::Items<ListenerRow>, String>, _, cx| {
                let n = &mut app.settings.net;
                n.ls_task = None;
                match r {
                    Ok(items) => n.listeners = items.items,
                    Err(e) => n.listen_error = Some(e),
                }
                cx.notify();
            },
        ));
        self.settings.net.net_task = Some(shared::request(
            window,
            cx,
            false,
            "net.show",
            json!({}),
            |app: &mut Self, r: Result<NetShow, String>, _, cx| {
                let n = &mut app.settings.net;
                n.net_task = None;
                match r {
                    Ok(show) => {
                        n.module = n.module.min(show.pkcs11_modules.len().saturating_sub(1));
                        n.net = Some(show);
                    }
                    Err(e) => n.cert_error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    fn add_listener(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let n = &self.settings.net;
        let kind = KINDS[n.kind];
        let mut args = json!({
            "kind": kind,
            "listen": n.listen.read(cx).value().trim(),
            "public": n.public,
            "persist": n.persist,
        });
        let missing = if args["listen"] == "" {
            Some("Enter the address to listen on (ip:port).")
        } else if reverse_kind(kind) && n.target.read(cx).value().trim().is_empty() {
            Some("Enter the target clients are forwarded to.")
        } else {
            None
        };
        if let Some(msg) = missing {
            self.settings.net.listen_error = Some(msg.into());
            cx.notify();
            return;
        }
        if reverse_kind(kind) {
            args["target"] = json!(n.target.read(cx).value().trim());
        }
        if kind == "dns" {
            args["upstream"] = json!(n.upstream.read(cx).value().trim());
        }
        if kind == "socks5" {
            args["udp"] = json!(n.udp);
        }
        self.settings.net.listen_error = None;
        self.settings.net.listen_task = Some(shared::request(
            window,
            cx,
            true,
            "listen.add",
            args,
            |app: &mut Self, r: Result<ListenerRow, String>, window, cx| {
                app.settings.net.listen_task = None;
                match r {
                    Ok(l) => {
                        app.settings.net.adding = false;
                        app.settings.net.hint = l.hint.map(|h| {
                            let state = cx.new(|cx| EditorState::new(window, cx).soft_wrap(true));
                            state.update(cx, |s, cx| s.set_value(h, window, cx));
                            state
                        });
                        app.load_net(window, cx);
                    }
                    Err(e) => app.settings.net.listen_error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn remove_listener(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        self.settings.net.listen_error = None;
        self.settings.net.listen_task = Some(shared::request(
            window,
            cx,
            true,
            "listen.rm",
            json!({"id": id}),
            |app: &mut Self, r: Result<Value, String>, window, cx| {
                app.settings.net.listen_task = None;
                match r {
                    Ok(_) => app.load_net(window, cx),
                    Err(e) => app.settings.net.listen_error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    fn pick_cert_file(&mut self, which: CertFile, window: &mut Window, cx: &mut Context<Self>) {
        let Some(data) = cx.global::<Shared>().data.clone() else {
            return;
        };
        let root = project_root(&data);
        self.settings.net.picker = Some(shared::pick_path(
            window,
            cx,
            "Choose",
            move |app: &mut Self, path, _, cx| {
                let n = &mut app.settings.net;
                n.picker = None;
                let Some(path) = path else {
                    return;
                };
                match project_relative(&root, &path) {
                    Ok(rel) => {
                        n.cert_error = None;
                        match which {
                            CertFile::Cert => n.cert = Some(rel),
                            CertFile::Key => n.key = Some(rel),
                        }
                    }
                    Err(e) => n.cert_error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    fn add_cert(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let n = &self.settings.net;
        let text = |i: &Entity<InputState>| i.read(cx).value().trim().to_owned();
        let host = text(&n.host);
        let mut args = json!({"host": host});
        let mut missing = None;
        match CERT_KINDS[n.cert_kind] {
            "PEM" => {
                match &n.cert {
                    Some(c) => args["cert"] = json!(c),
                    None => missing = Some("Choose the PEM certificate file"),
                }
                if let Some(k) = &n.key {
                    args["key"] = json!(k);
                }
            }
            "PKCS#12" => {
                match &n.cert {
                    Some(c) => args["cert"] = json!(c),
                    None => missing = Some("Choose the .p12/.pfx file"),
                }
                let pass = text(&n.password);
                if !pass.is_empty() {
                    args["password"] = json!(pass);
                }
            }
            _ => {
                let modules = n
                    .net
                    .as_ref()
                    .map(|s| s.pkcs11_modules.clone())
                    .unwrap_or_default();
                let pin = text(&n.pin);
                match modules.get(n.module.min(modules.len().saturating_sub(1))) {
                    Some(module) => {
                        args["pkcs11_module"] = json!(module);
                        if !pin.starts_with("{{secret:") {
                            missing = Some("The PIN must be a vault reference: {{secret:NAME}}");
                        }
                    }
                    None => {
                        missing =
                            Some("No PKCS#11 modules are allowed by kaged (--pkcs11-module).");
                    }
                }
                args["pkcs11_key"] = json!(text(&n.key_label));
                args["pkcs11_pin"] = json!(pin);
                let token = text(&n.token);
                if !token.is_empty() {
                    args["pkcs11_token"] = json!(token);
                }
                if let Some(c) = &n.cert {
                    args["cert"] = json!(c);
                }
            }
        }
        if host.is_empty() {
            missing = Some("Enter the host rule");
        }
        if let Some(m) = missing {
            self.settings.net.cert_error = Some(m.into());
            cx.notify();
            return;
        }
        self.settings.net.cert_error = None;
        self.settings.net.cert_task = Some(shared::request(
            window,
            cx,
            true,
            "net.cert_add",
            args,
            |app: &mut Self, r: Result<Value, String>, window, cx| {
                app.settings.net.cert_task = None;
                match r {
                    Ok(_) => {
                        let n = &mut app.settings.net;
                        n.cert_adding = false;
                        n.cert = None;
                        n.key = None;
                        app.load_net(window, cx);
                        app.load_config(window, cx);
                    }
                    Err(e) => app.settings.net.cert_error = Some(e),
                }
                cx.notify();
            },
        ));
        cx.notify();
    }

    fn remove_cert(&mut self, host: String, window: &mut Window, cx: &mut Context<Self>) {
        self.settings.net.cert_task = Some(shared::request(
            window,
            cx,
            true,
            "net.cert_rm",
            json!({"host": host}),
            |app: &mut Self, r: Result<Value, String>, window, cx| {
                app.settings.net.cert_task = None;
                match r {
                    Ok(_) => {
                        app.load_net(window, cx);
                        app.load_config(window, cx);
                    }
                    Err(e) => app.settings.net.cert_error = Some(e),
                }
                cx.notify();
            },
        ));
    }

    /// One table row: cells with fixed widths, then trailing actions.
    fn net_row(cells: Vec<(f32, SharedString)>, cx: &App) -> Div {
        let t = cx.theme();
        h_flex()
            .min_h(px(28.))
            .gap_2()
            .border_b_1()
            .border_color(t.border)
            .children(cells.into_iter().map(|(w, text)| {
                div()
                    .w(px(w))
                    .flex_none()
                    .overflow_hidden()
                    .text_ellipsis()
                    .whitespace_nowrap()
                    .child(text)
            }))
    }

    /// Settings › Proxy listener: the running listeners and the add form.
    pub(super) fn listeners_section(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let n = &self.settings.net;
        let ready = cx.global::<Shared>().api.is_some();
        let header = Self::net_row(
            ["Kind", "Listen", "Bound", "Target / upstream", "Source"]
                .iter()
                .zip([100., 130., 130., 200., 70.])
                .map(|(l, w)| (w, SharedString::from(*l)))
                .collect(),
            cx,
        )
        .text_color(t.muted_foreground)
        .typeset(CAPTION);
        let rows = n.listeners.iter().map(|l| {
            let id = l.id.clone();
            let cli = l.source == "cli";
            let via = if l.upstream.is_empty() {
                l.target.clone()
            } else {
                l.upstream.clone()
            };
            Self::net_row(
                vec![
                    (100., l.kind.clone().into()),
                    (130., l.listen.clone().into()),
                    (130., l.bound.clone().into()),
                    (200., via.into()),
                    (
                        70.,
                        format!("{}{}", l.source, if l.public { " · public" } else { "" }).into(),
                    ),
                ],
                cx,
            )
            .child(
                self.button(
                    ElementId::Name(format!("listen-rm-{}", l.id).into()),
                    "Remove",
                )
                .ghost()
                .disabled(cli || n.listen_task.is_some())
                .tooltip(if cli {
                    "Started by a kaged flag"
                } else {
                    "Stop it (and drop it from kage.toml)"
                })
                .on_click(cx.listener(move |app, _, w, cx| app.remove_listener(id.clone(), w, cx))),
            )
        });
        let kind = KINDS[n.kind];
        let form =
            v_flex()
                .gap_1()
                .p_2()
                .rounded(t.radius)
                .border_1()
                .border_color(t.border)
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Kind", cx))
                        .child(widgets::choice(
                            "listen-kind",
                            KINDS,
                            n.kind,
                            cx,
                            |app: &mut Self, i, _, cx| {
                                app.settings.net.kind = i;
                                cx.notify();
                            },
                        ))
                        .child(widgets::label("Listen", cx))
                        .child(
                            div()
                                .w(px(180.))
                                .child(self.input(&n.listen, "Listen address")),
                        ),
                )
                .when(reverse_kind(kind), |el| {
                    el.child(
                        h_flex()
                            .gap_2()
                            .child(widgets::label("Target", cx))
                            .child(div().flex_1().child(self.input(&n.target, "Target"))),
                    )
                })
                .when(kind == "dns", |el| {
                    el.child(
                        h_flex()
                            .gap_2()
                            .child(widgets::label("Upstream", cx))
                            .child(
                                div()
                                    .flex_1()
                                    .child(self.input(&n.upstream, "DNS upstream")),
                            ),
                    )
                })
                .child(
                    h_flex()
                        .gap_3()
                        .when(kind == "socks5", |el| {
                            el.child(
                                Checkbox::new("listen-udp")
                                    .label("UDP")
                                    .checked(n.udp)
                                    .on_click(cx.listener(|app, on: &bool, _, cx| {
                                        app.settings.net.udp = *on;
                                        cx.notify();
                                    })),
                            )
                        })
                        .child(
                            Checkbox::new("listen-public")
                                .label("Public")
                                .checked(n.public)
                                .on_click(cx.listener(|app, on: &bool, _, cx| {
                                    app.settings.net.public = *on;
                                    cx.notify();
                                })),
                        )
                        .child(
                            Checkbox::new("listen-persist")
                                .label("Keep after restart")
                                .checked(n.persist)
                                .on_click(cx.listener(|app, on: &bool, _, cx| {
                                    app.settings.net.persist = *on;
                                    cx.notify();
                                })),
                        )
                        .child(div().flex_1())
                        .child(self.button("listen-cancel", "Cancel").ghost().on_click(
                            cx.listener(|app, _, _, cx| {
                                app.settings.net.adding = false;
                                cx.notify();
                            }),
                        ))
                        .child(
                            self.button("listen-start", "Start")
                                .loading(n.listen_task.is_some())
                                .on_click(cx.listener(|app, _, w, cx| app.add_listener(w, cx))),
                        ),
                )
                .when(n.public, |el| {
                    el.child(
                        div()
                            .typeset(CAPTION)
                            .text_color(t.warning)
                            .child("binds a non-loopback address; asks for approval"),
                    )
                });
        v_flex()
            .flex_none()
            .gap_1()
            .mb_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().w(px(170.)).flex_none().child("Listeners"))
                    .child(
                        self.button("listen-add", "Add listener…")
                            .disabled(!ready || n.adding)
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.settings.net.adding = true;
                                app.settings.net.listen_error = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(header)
            .children(rows)
            .when(n.listeners.is_empty(), |el| {
                el.child(widgets::label("None besides the proxy.", cx))
            })
            .when(n.adding, |el| el.child(form))
            .when_some(n.listen_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger).mx_0())
            })
            .when_some(n.hint.clone(), |el, hint| {
                el.child(widgets::label("Still to do (copy):", cx)).child(
                    div()
                        .h(px(120.))
                        .rounded(t.radius)
                        .border_1()
                        .border_color(t.border)
                        .overflow_hidden()
                        .child(
                            Editor::new(&hint)
                                .bordered(false)
                                .aria_label("Listener hint")
                                .h(relative(1.)),
                        ),
                )
            })
    }

    /// Settings › Connections: client certificates and the add form.
    pub(super) fn certs_section(&self, cx: &Context<Self>) -> Div {
        let t = cx.theme();
        let n = &self.settings.net;
        let certs = n
            .net
            .as_ref()
            .map(|s| s.client_certs.clone())
            .unwrap_or_default();
        let modules = n
            .net
            .as_ref()
            .map(|s| s.pkcs11_modules.clone())
            .unwrap_or_default();
        let rows = certs.into_iter().map(|c| {
            let host = c.host.clone();
            let what = match &c.pkcs11 {
                Some(p) if !p.is_null() => format!(
                    "PKCS#11 {} key={}",
                    p.get("module").and_then(Value::as_str).unwrap_or_default(),
                    p.get("key").and_then(Value::as_str).unwrap_or_default()
                ),
                _ if c.key.is_empty() => c.cert.clone(),
                _ => format!("{} + {}", c.cert, c.key),
            };
            Self::net_row(vec![(200., c.host.clone().into()), (360., what.into())], cx).child(
                self.button(
                    ElementId::Name(format!("cert-rm-{}", c.host).into()),
                    "Remove",
                )
                .ghost()
                .disabled(n.cert_task.is_some())
                .on_click(cx.listener(move |app, _, w, cx| app.remove_cert(host.clone(), w, cx))),
            )
        });
        let file_button = |id: &'static str,
                           label: &'static str,
                           value: &Option<String>,
                           which: CertFile| {
            h_flex().gap_2().child(widgets::label(label, cx)).child(
                self.button(id, value.clone().unwrap_or_else(|| "Choose…".into()))
                    .on_click(cx.listener(move |app, _, w, cx| app.pick_cert_file(which, w, cx))),
            )
        };
        let kind = CERT_KINDS[n.cert_kind];
        let p11_off = kind == "PKCS#11" && modules.is_empty();
        let form = v_flex()
            .gap_1()
            .p_2()
            .rounded(t.radius)
            .border_1()
            .border_color(t.border)
            .child(
                h_flex()
                    .gap_2()
                    .child(widgets::label("Host", cx))
                    .child(div().flex_1().child(self.input(&n.host, "Host rule")))
                    .child(widgets::choice(
                        "cert-kind",
                        CERT_KINDS,
                        n.cert_kind,
                        cx,
                        |app: &mut Self, i, _, cx| {
                            let n = &mut app.settings.net;
                            if n.cert_kind != i {
                                n.cert_kind = i;
                                n.cert = None;
                                n.key = None;
                                n.cert_error = None;
                                cx.notify();
                            }
                        },
                    ))
                    .when(p11_off, |el| {
                        el.child(widgets::help_text(
                            "pkcs11-help",
                            "PKCS#11 token",
                            "Start kaged with --pkcs11-module PATH to use a token (DR-6).",
                        ))
                    }),
            )
            .when(kind == "PEM", |el| {
                el.child(file_button(
                    "cert-file",
                    "Certificate",
                    &n.cert,
                    CertFile::Cert,
                ))
                .child(file_button(
                    "key-file",
                    "Key (if separate)",
                    &n.key,
                    CertFile::Key,
                ))
            })
            .when(kind == "PKCS#12", |el| {
                el.child(file_button(
                    "p12-file",
                    ".p12 / .pfx",
                    &n.cert,
                    CertFile::Cert,
                ))
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Password", cx))
                        .child(
                            div()
                                .flex_1()
                                .child(self.input(&n.password, "Password").mask_toggle()),
                        ),
                )
            })
            .when(kind == "PKCS#11" && !modules.is_empty(), |el| {
                el.child(
                    h_flex().gap_2().child(widgets::label("Module", cx)).child(
                        widgets::choice_list(
                            "p11-module",
                            modules
                                .iter()
                                .map(|m| SharedString::from(m.clone()))
                                .collect(),
                            n.module.min(modules.len().saturating_sub(1)),
                            cx,
                            |app: &mut Self, i, _, cx| {
                                app.settings.net.module = i;
                                cx.notify();
                            },
                        ),
                    ),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Token", cx))
                        .child(div().flex_1().child(self.input(&n.token, "Token"))),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("Key label", cx))
                        .child(div().flex_1().child(self.input(&n.key_label, "Key label"))),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child(widgets::label("PIN", cx))
                        .child(div().flex_1().child(self.input(&n.pin, "PIN"))),
                )
                .child(file_button(
                    "p11-chain",
                    "Chain (optional)",
                    &n.cert,
                    CertFile::Cert,
                ))
            })
            .child(
                h_flex()
                    .gap_2()
                    .child(div().flex_1())
                    .child(
                        self.button("cert-cancel", "Cancel")
                            .ghost()
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.settings.net.cert_adding = false;
                                cx.notify();
                            })),
                    )
                    .child(
                        self.button("cert-save", "Add certificate")
                            .disabled(p11_off)
                            .loading(n.cert_task.is_some())
                            .on_click(cx.listener(|app, _, w, cx| app.add_cert(w, cx))),
                    ),
            );
        v_flex()
            .flex_none()
            .gap_1()
            .mb_2()
            .child(
                h_flex()
                    .gap_2()
                    .child(div().w(px(170.)).flex_none().child("Client certificates"))
                    .child(
                        self.button("cert-add", "Add certificate…")
                            .disabled(n.net.is_none() || n.cert_adding)
                            .on_click(cx.listener(|app, _, _, cx| {
                                app.settings.net.cert_adding = true;
                                app.settings.net.cert_error = None;
                                cx.notify();
                            })),
                    ),
            )
            .children(rows)
            .when(
                n.net.as_ref().is_some_and(|s| s.client_certs.is_empty()),
                |el| el.child(widgets::label("None.", cx)),
            )
            .when(n.cert_adding, |el| el.child(form))
            .when_some(n.cert_error.clone(), |el, e| {
                el.child(widgets::banner(e, t.danger).mx_0())
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    #[test]
    fn project_files_are_relative_to_the_project_folder() {
        let dir = std::env::temp_dir().join(format!("kage-net-rel-{}", std::process::id()));
        let data = dir.join("kage-data");
        std::fs::create_dir_all(data.join("certs")).unwrap();
        std::fs::write(dir.join("client.pem"), b"x").unwrap();
        let root = project_root(&data);
        assert_eq!(root, dir);
        assert_eq!(
            project_relative(&root, &dir.join("client.pem")).unwrap(),
            "client.pem"
        );
        let outside = std::env::temp_dir().join(format!("kage-net-out-{}.pem", std::process::id()));
        std::fs::write(&outside, b"x").unwrap();
        let err = project_relative(&root, &outside).unwrap_err();
        assert!(
            err.starts_with("Pick a file inside the project folder ("),
            "{err}"
        );
        let _ = std::fs::remove_file(outside);
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(project_root(Path::new("/p/data")), Path::new("/p/data"));
    }
}

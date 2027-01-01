//! `net.wg_*`: WireGuard tunnels the capture proxy can use as upstreams. Each is a wg-quick
//! config in `<settings dir>/wireguard/NAME.conf`, shared by every project; `net.upstream`,
//! `net.routes` and kaged's `--upstream` name them as `wireguard://NAME[,NAME…]`.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kage_proxy::{
    Traffic, WireGuardClientConfig, WireGuardError, valid_wireguard_upstream_name,
    validate_upstream_url,
};
use kage_script::{Args, CallError, Effect, FnDesc, Registry};
use serde_json::{Value, json};

use crate::config::{ConfigFile, NetConfig};
use crate::daemon::{Cx, Daemon};

/// Largest config read, as the parser accepts.
const MAX_CONF: u64 = 16 << 10;

/// Where the configs are kept; `None` without a per-user settings directory.
pub(super) fn dir(config: &ConfigFile) -> Option<PathBuf> {
    Some(config.paths().0?.parent()?.join("wireguard"))
}

/// Installs the tunnels stored in `dir` on the proxy. A file that cannot be used is left out,
/// so traffic naming it fails; returns one warning for each. Runs inside a Tokio runtime.
pub(super) fn load(traffic: &Arc<Traffic>, dir: Option<&Path>) -> Vec<String> {
    let mut warnings = Vec::new();
    let files = dir.map_or_else(Vec::new, |d| {
        conf_files(d).unwrap_or_else(|e| {
            warnings.push(format!("WireGuard configs {}: {e}", d.display()));
            Vec::new()
        })
    });
    let mut tunnels = Vec::with_capacity(files.len());
    for path in files {
        match read_conf(&path) {
            Ok(t) => tunnels.push(t),
            Err(e) => warnings.push(e),
        }
    }
    if let Err(e) = traffic.set_wireguard_upstreams(tunnels) {
        warnings.push(e.to_string());
    }
    warnings
}

/// The `*.conf` files of `dir`, by name; none when it does not exist.
fn conf_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_some_and(|x| x == "conf") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// The tunnel `path` holds, named after the file. Errors name the file, never a key's value.
fn read_conf(path: &Path) -> Result<(String, WireGuardClientConfig), String> {
    let bad = |e: String| format!("WireGuard config {}: {e}", path.display());
    let name = path.file_stem().unwrap_or_default().to_string_lossy();
    if !valid_wireguard_upstream_name(&name) {
        let name = name.into_owned();
        return Err(bad(WireGuardError::InvalidUpstreamName { name }.to_string()));
    }
    let bytes =
        crate::confine::read_owned(path, MAX_CONF, "WireGuard config").map_err(|e| e.message)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| bad("not UTF-8 text".to_owned()))?;
    let conf = WireGuardClientConfig::parse(text).map_err(|e| {
        bad(match e {
            WireGuardError::ClientConfig { reason } => reason,
            e => e.to_string(),
        })
    })?;
    Ok((name.into_owned(), conf))
}

/// The configured tunnels as `{items, meta}`; holds no part of a config but its endpoint.
fn status(d: &Daemon, warnings: &[String]) -> Value {
    let items = d.traffic.wireguard_upstreams();
    json!({"items": items, "meta": {"total": items.len(), "warnings": warnings}})
}

/// The setting that sends traffic of this project through tunnel `name`.
fn used_by(d: &Daemon, n: &NetConfig, name: &str) -> Option<String> {
    let names = |raw: &str| {
        validate_upstream_url(raw).is_ok_and(|u| {
            u.scheme() == "wireguard"
                && u.host_str()
                    .is_some_and(|h| h.split(',').any(|t| t == name))
        })
    };
    let (setting, upstream) = super::net::upstream(d, n);
    if names(upstream) {
        return Some(setting.to_owned());
    }
    let route = n.routes.iter().find(|r| names(&r.proxy))?;
    Some(format!("the net.routes entry of {}", route.host))
}

/// The config file of tunnel `name`, a valid name.
fn conf_path(d: &Daemon, name: &str) -> Result<PathBuf, CallError> {
    if !valid_wireguard_upstream_name(name) {
        let name = name.to_owned();
        return Err(
            CallError::usage(WireGuardError::InvalidUpstreamName { name }.to_string())
                .with_hint("use 1-64 chars of [a-z0-9._-], starting with a letter or digit"),
        );
    }
    let dir = dir(&d.config).ok_or_else(|| {
        CallError::runtime("no per-user config directory (set HOME or KAGE_CONFIG_DIR)")
            .with_hint("set HOME or KAGE_CONFIG_DIR")
    })?;
    Ok(dir.join(format!("{name}.conf")))
}

fn add(cx: &Cx, name: &str, conf: &str) -> Result<Value, CallError> {
    let path = conf_path(&cx.d, name)?;
    WireGuardClientConfig::parse(conf).map_err(|e| {
        CallError::usage(e.to_string())
            .with_hint("conf is the text of a wg-quick file: kage net wg add NAME @wg0.conf")
    })?;
    let _g = cx.d.net_lock.lock().unwrap_or_else(|e| e.into_inner());
    // The settings directory first: both are private.
    let dir = path.parent().unwrap_or(&path);
    for dir in dir.parent().into_iter().chain([dir]) {
        kage_rpc::paths::create_dir_0700(dir)
            .map_err(|e| CallError::runtime(format!("create {}: {e}", dir.display())))?;
    }
    kage_rpc::paths::write_atomic_0600(&path, conf.as_bytes())
        .map_err(|e| CallError::runtime(format!("write {}: {e}", path.display())))?;
    let warnings = load(&cx.d.traffic, Some(dir));
    Ok(status(&cx.d, &warnings))
}

fn rm(cx: &Cx, name: &str) -> Result<Value, CallError> {
    let path = conf_path(&cx.d, name)?;
    let _g = cx.d.net_lock.lock().unwrap_or_else(|e| e.into_inner());
    // The missing settings may use the tunnel.
    cx.d.config.check_complete()?;
    if !path.exists() {
        return Err(
            CallError::not_found(format!("no WireGuard tunnel {name:?}"))
                .with_hint("kage net wg ls"),
        );
    }
    if let Some(setting) = used_by(&cx.d, &cx.d.config.raw().net, name) {
        return Err(
            CallError::usage(format!("WireGuard tunnel {name:?} is in use by {setting}"))
                .with_hint("change that setting first: its traffic would fail without the tunnel"),
        );
    }
    std::fs::remove_file(&path)
        .map_err(|e| CallError::runtime(format!("remove {}: {e}", path.display())))?;
    let warnings = load(&cx.d.traffic, path.parent());
    Ok(status(&cx.d, &warnings))
}

pub(super) fn register(r: &mut Registry<Cx>) {
    r.register(
        FnDesc::new("net.wg_add", Effect::Mutates)
            .idempotent()
            .doc("Stores a single-peer wg-quick config for use as wireguard://NAME in net.upstream, net.route_add, or kaged --upstream. Kept in ~/.kage/wireguard (0600, shared across projects); replaces any tunnel of the same name. PostUp and other config commands never run; two clients sharing one config disconnect each other. Returns net.wg_ls().")
            .example(r#"net.wg_add("corp", "[Interface]\nPrivateKey = <key>\nAddress = 10.7.0.2/32\n\n[Peer]\nPublicKey = <pub>\nEndpoint = vpn.t.com:51820\nAllowedIPs = 0.0.0.0/0\n")"#)
            .arg("name", "string", "1-64 chars of a-z, 0-9, . _ -, starting with a-z or 0-9")
            .arg("conf", "string", "wg-quick config text (≤ 16 KiB; CLI: @wg0.conf)")
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("net.wg_add", &v);
                add(&cx, &a.req_str("name")?, &a.req_str("conf")?)
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.wg_rm", Effect::Mutates)
            .destructive()
            .idempotent()
            .doc("Deletes a WireGuard tunnel for every project. Refused while net.upstream or net.routes in this project uses it. Returns net.wg_ls().")
            .example(r#"net.wg_rm("corp")"#)
            .arg("name", "string", "tunnel name")
            .returns("map"),
        |cx: Cx, v| async move {
            super::blocking(cx, move |cx| {
                let a = Args::new("net.wg_rm", &v);
                rm(&cx, &a.req_str("name")?)
            })
            .await
        },
    );
    r.register(
        FnDesc::new("net.wg_ls", Effect::Reads)
            .doc("Lists stored WireGuard tunnels without exposing configs. Returns {items: [{name, endpoint, state (idle|connecting|up|down), last_handshake_secs, rx_bytes, tx_bytes, connections, error}], meta: {total, warnings}}.")
            .example(r#"net.wg_ls().items"#)
            .returns("map"),
        |cx: Cx, _v| async move {
            super::blocking(cx, |cx| {
                let _g = cx.d.net_lock.lock().unwrap_or_else(|e| e.into_inner());
                let warnings = load(&cx.d.traffic, dir(&cx.d.config).as_deref());
                Ok(status(&cx.d, &warnings))
            })
            .await
        },
    );
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::super::http::test_support::TestDaemon;
    use super::*;

    const PRIVATE: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const PUBLIC: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

    fn conf(endpoint: &str) -> String {
        format!(
            "[Interface]\nPrivateKey = {PRIVATE}\nAddress = 10.7.0.2/32\nDNS = 10.7.0.1\n\n[Peer]\nPublicKey = {PUBLIC}\nEndpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0\n"
        )
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777
    }

    fn names(v: &Value) -> Vec<&str> {
        v["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|t| t["name"].as_str().expect("name"))
            .collect()
    }

    #[tokio::test]
    async fn tunnels_are_stored_private_and_never_shown() {
        let td = TestDaemon::with_settings("wg-store");
        let dir = td.settings().join("wireguard");
        let added = td
            .call(
                "net.wg_add",
                json!({"name": "us", "conf": conf("192.0.2.1:51820")}),
            )
            .await
            .expect("add us");
        assert_eq!(names(&added), ["us"]);
        assert_eq!(added["items"][0]["endpoint"], "192.0.2.1:51820");
        assert_eq!(added["items"][0]["state"], "idle");
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("us.conf")), 0o600);

        td.call(
            "net.wg_add",
            json!({"name": "jp", "conf": conf("192.0.2.2:51820")}),
        )
        .await
        .expect("add jp");
        td.call(
            "net.wg_add",
            json!({"name": "us", "conf": conf("192.0.2.3:51820")}),
        )
        .await
        .expect("replace us");
        let listed = td.call("net.wg_ls", json!({})).await.expect("ls");
        assert_eq!(names(&listed), ["jp", "us"]);
        assert_eq!(listed["items"][1]["endpoint"], "192.0.2.3:51820");

        td.call(
            "net.route_add",
            json!({"host": "*.corp", "proxy": "wireguard://us"}),
        )
        .await
        .expect("route");
        let shown = td.call("net.show", json!({})).await.expect("show");
        for v in [&added, &listed, &shown] {
            assert!(!v.to_string().contains(PRIVATE), "{v}");
        }
    }

    #[tokio::test]
    async fn a_refused_config_is_not_stored_and_its_key_not_quoted() {
        let td = TestDaemon::with_settings("wg-refused");
        let dir = td.settings().join("wireguard");
        let bad = conf("192.0.2.1:51820").replace("[Peer]", "Jc = 4\n[Peer]");
        let e = td
            .call("net.wg_add", json!({"name": "us", "conf": bad}))
            .await
            .expect_err("unknown key");
        assert_eq!(e.code, "usage");
        assert!(e.message.contains("Jc"), "{}", e.message);
        assert!(!e.message.contains(PRIVATE), "{}", e.message);
        for name in ["US", "../us", ""] {
            let e = td
                .call(
                    "net.wg_add",
                    json!({"name": name, "conf": conf("192.0.2.1:51820")}),
                )
                .await
                .expect_err(name);
            assert_eq!(e.code, "usage", "{name}");
        }
        assert!(!dir.exists(), "a refused config must leave nothing behind");
    }

    #[tokio::test]
    async fn upstream_edits_need_a_stored_tunnel_and_keep_it_from_removal() {
        let td = TestDaemon::with_settings("wg-in-use");
        for (func, args) in [
            (
                "net.route_add",
                json!({"host": "a.test", "proxy": "wireguard://us"}),
            ),
            (
                "config.set",
                json!({"key": "net.upstream", "value": "wireguard://us"}),
            ),
        ] {
            let e = td.call(func, args).await.expect_err(func);
            assert_eq!(e.code, "usage", "{func}");
            assert!(e.message.contains("\"us\""), "{}", e.message);
            assert!(e.hint.contains("kage net wg add"), "{}", e.hint);
        }
        assert!(td.cx.d.traffic.upstream_for("a.test:443").is_none());

        // Another project's daemon stores it: seen by the next edit here.
        let dir = td.settings().join("wireguard");
        std::fs::create_dir_all(&dir).expect("mkdir");
        for name in ["us", "jp"] {
            std::fs::write(dir.join(format!("{name}.conf")), conf("192.0.2.1:51820"))
                .expect("write");
        }
        td.call(
            "net.route_add",
            json!({"host": "a.test", "proxy": "wireguard://jp,us?mode=rotate"}),
        )
        .await
        .expect("route");

        let e = td
            .call("net.wg_rm", json!({"name": "us"}))
            .await
            .expect_err("used by a route");
        assert_eq!(e.code, "usage");
        assert!(e.message.contains("net.routes"), "{}", e.message);
        td.call("net.route_rm", json!({"host": "a.test"}))
            .await
            .expect("route_rm");
        td.call(
            "config.set",
            json!({"key": "net.upstream", "value": "wireguard://us"}),
        )
        .await
        .expect("upstream");
        let e = td
            .call("net.wg_rm", json!({"name": "us"}))
            .await
            .expect_err("used by the upstream");
        assert!(e.message.contains("net.upstream"), "{}", e.message);

        let left = td
            .call("net.wg_rm", json!({"name": "jp"}))
            .await
            .expect("rm jp");
        assert_eq!(names(&left), ["us"]);
        assert!(!dir.join("jp.conf").exists());
        let e = td
            .call("net.wg_rm", json!({"name": "jp"}))
            .await
            .expect_err("gone");
        assert_eq!(e.code, "not_found");
    }

    #[tokio::test]
    async fn a_broken_file_is_named_and_left_out() {
        let td = TestDaemon::with_settings("wg-broken");
        let dir = td.settings().join("wireguard");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("us.conf"), conf("192.0.2.1:51820")).expect("us");
        std::fs::write(
            dir.join("half.conf"),
            format!("[Interface]\nPrivateKey = {PRIVATE}\n"),
        )
        .expect("half");
        std::fs::write(dir.join("Upper.conf"), conf("192.0.2.1:51820")).expect("upper");
        std::fs::write(dir.join("notes.txt"), "not a tunnel").expect("notes");
        let warnings = load(&td.cx.d.traffic, Some(&dir));
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("Upper.conf"), "{warnings:?}");
        assert!(warnings[1].contains("half.conf"), "{warnings:?}");
        assert!(!warnings.concat().contains(PRIVATE), "{warnings:?}");
        let listed = td.call("net.wg_ls", json!({})).await.expect("ls");
        assert_eq!(names(&listed), ["us"]);
    }

    /// The proxy's upstream for a target, which must be the bridge.
    fn bridged(td: &TestDaemon) -> bool {
        td.cx
            .d
            .traffic
            .upstream_for("a.test:443")
            .is_some_and(|u| u.scheme() == "socks5h" && u.fragment() == Some("udp"))
    }

    #[tokio::test]
    async fn an_upstream_whose_tunnel_is_gone_stays_in_force() {
        let td = TestDaemon::with_settings("wg-gone");
        td.cx
            .d
            .config
            .update(|c| {
                c.net.upstream = "wireguard://gone".to_owned();
                Ok(())
            })
            .expect("seed");
        super::super::net::apply(&td.cx.d).expect("start does not fail");
        assert!(bridged(&td), "traffic must not go out directly");
        // An edit of something else is not refused for it, and does not drop it.
        td.call("net.verify", json!({"on": true}))
            .await
            .expect("unrelated edit");
        assert!(bridged(&td), "traffic must not go out directly");
    }

    /// Whether every connection of the proxy is made to fail: it leads to a tunnel that does not
    /// exist, or without a bridge (no user name) nowhere.
    fn blocked(td: &TestDaemon) -> bool {
        let up = td.cx.d.traffic.upstream_for("a.test:443");
        bridged(td)
            && up.is_some_and(|u| {
                u.username().is_empty() || u.username().ends_with("settings-not-applied")
            })
    }

    #[tokio::test]
    async fn settings_that_cannot_be_applied_block_traffic_until_they_are_fixed() {
        let bad_rule = "passthrough = [\"a.*.bad.test\"]\n";
        let td = TestDaemon::with_kage_toml(
            "wg-unapplied",
            &format!("[net]\nupstream = \"wireguard://us\"\n{bad_rule}"),
        );
        super::super::net::apply_at_start(&td.cx.d);
        assert!(blocked(&td), "traffic must not go out directly");
        td.call("vault.unseal", json!({})).await.expect("unseal");
        assert!(blocked(&td), "the settings are still wrong");
        td.call("config.unset", json!({"key": "net.passthrough"}))
            .await
            .expect("fix");
        assert!(bridged(&td) && !blocked(&td), "the upstream is in force");

        let plain = TestDaemon::with_kage_toml("wg-unapplied-plain", &format!("[net]\n{bad_rule}"));
        super::super::net::apply_at_start(&plain.cx.d);
        assert!(plain.cx.d.traffic.upstream_for("a.test:443").is_none());
    }

    #[tokio::test]
    async fn a_broken_kage_toml_blocks_traffic_until_kaged_restarts() {
        let broken = "[net]\nupstream = \"wireguard://us\"\npassthrough = [\n";
        let td = TestDaemon::with_kage_toml("wg-broken-toml", broken);
        let dir = td.settings().join("wireguard");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("us.conf"), conf("192.0.2.1:51820")).expect("us");
        super::super::net::apply_at_start(&td.cx.d);
        assert!(blocked(&td), "traffic must not go out directly");

        td.call("vault.unseal", json!({})).await.expect("unseal");
        assert!(blocked(&td), "unsealing the vault lifted the block");
        for (func, args) in [
            ("net.verify", json!({"on": true})),
            (
                "net.route_add",
                json!({"host": "a.test", "proxy": "direct"}),
            ),
            ("config.set", json!({"key": "net.upstream", "value": ""})),
            ("config.unset", json!({"key": "net.upstream"})),
            ("config.set", json!({"key": "pacer.rps", "value": "5"})),
            ("pool.set", json!({"name": "slow", "delay_ms": 5})),
            ("net.wg_rm", json!({"name": "us"})),
        ] {
            let e = td.call(func, args).await.expect_err(func);
            assert!(e.message.contains("kage.toml"), "{func}: {}", e.message);
            assert!(e.hint.contains("restart kaged"), "{func}: {}", e.hint);
            assert!(blocked(&td), "{func} lifted the block");
        }
        let file = td.data.join("kage.toml");
        assert_eq!(std::fs::read_to_string(&file).expect("read"), broken);
        assert!(dir.join("us.conf").exists(), "the broken file may use it");
    }
}

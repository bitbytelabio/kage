//! Opt-in Rhai tampering hooks, compiled via `kage-hook`, with fail-open atomic
//! commit and tainted HMAC masking.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use kage_engine::uri_hostname;
use kage_hook::{
    Headers as VmHeaders, Program, Request as VmRequest, Response as VmResponse,
    WsMessage as VmWsMessage,
};
use kage_http::{BODY_DEPENDENT_HEADERS, canonical_key};
use kage_rewrite::{
    ApplyResult, CompiledMatchers, ERR_CLASS_INVALID_URL, Header, Input, IsBinary, LastError,
    MAX_BODY_SIZE, Matchers, OUTCOME_APPLIED, OUTCOME_ERROR, OUTCOME_SKIPPED, PHASE_REQUEST,
    PHASE_RESPONSE, PHASE_WS_MESSAGE, REASON_BINARY, REASON_BODY_TOO_LARGE,
    REASON_CONTENT_ENCODING, REASON_NO_BODY_ALLOWED, REASON_STREAM, Request, Response,
    SOURCE_KIND_HOOK, TraceLine, body_allowed, compile_matchers, fingerprint,
    has_connection_header, header_get, header_target, header_value, header_values, is_valid_token,
    parse_path_query, request_uri, sha256_hex, snapshot_name, with_path_and_query,
};
use serde::Serialize;

use crate::error::HookError;
use crate::repeater::REPLAY_NONCE_HEADER;

pub const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_millis(25);
pub const DEFAULT_PHASE_HOOK_TIMEOUT: Duration = Duration::from_millis(100);

/// Per-hook and per-phase budgets: the defaults, each grown by the `local_rpc` timeout when
/// the process enabled it, so one helper call fits.
fn hook_budgets() -> (Duration, Duration) {
    let rpc = kage_hook::local_rpc_timeout().unwrap_or_default();
    (DEFAULT_HOOK_TIMEOUT + rpc, DEFAULT_PHASE_HOOK_TIMEOUT + rpc)
}

/// Input definition compiled into a [`HookSet`].
#[derive(Debug, Clone, Default)]
pub struct HookDef {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub phase: String,
    pub priority: i32,
    pub matchers: Matchers,
    pub source: String,
    pub source_sha256: String,
    pub version: i32,
    pub note: String,
    /// Only traffic whose source tag starts with this prefix may be rewritten; empty = every flow.
    pub tag_prefix: String,
    /// Source tags (or prefixes) this hook never rewrites, e.g. operator, review, validation, health.
    pub skip_tags: Vec<String>,
}

struct CompiledHook {
    id: i64,
    phase: String,
    version: i32,
    snapshot: String,
    matchers: CompiledMatchers,
    prog: Program,
    tag_prefix: String,
    skip_tags: Vec<String>,
}

impl CompiledHook {
    /// Whether a flow whose source tag is `tag` may be rewritten by this hook. `tag` is
    /// `None` for direct runs (dry-run), which skip the tag filter.
    fn allows_tag(&self, tag: Option<&str>) -> bool {
        let Some(tag) = tag else {
            return true;
        };
        if self
            .skip_tags
            .iter()
            .any(|s| !s.is_empty() && tag.starts_with(s))
        {
            return false;
        }
        self.tag_prefix.is_empty() || tag.starts_with(&self.tag_prefix)
    }
}

#[derive(Default)]
struct HookErrorTable {
    errs: Mutex<BTreeMap<i64, LastError>>,
}

impl HookErrorTable {
    fn record(&self, id: i64, class: &str) {
        if id == 0 {
            return;
        }
        let mut g = self.errs.lock().unwrap_or_else(|e| e.into_inner());
        let count = g.get(&id).map_or(0, |e| e.count) + 1;
        g.insert(
            id,
            LastError {
                class: class.to_owned(),
                at: Timestamp::now(),
                count,
            },
        );
    }

    fn get(&self, id: i64) -> Option<LastError> {
        let g = self.errs.lock().unwrap_or_else(|e| e.into_inner());
        g.get(&id).cloned()
    }
}

/// Immutable compiled snapshot of enabled tampering hooks.
pub struct HookSet {
    req: Vec<CompiledHook>,
    resp: Vec<CompiledHook>,
    ws: Vec<CompiledHook>,
    trace_key: Vec<u8>,
    errors: HookErrorTable,
    pub hook_timeout: Duration,
    pub phase_timeout: Duration,
}

/// Validates metadata, matchers, and the Rhai source of one hook.
pub fn validate_hook_def(def: &HookDef) -> Result<(), HookError> {
    compile_hook_def(def).map(|_| ())
}

fn compile_hook_def(def: &HookDef) -> Result<CompiledHook, HookError> {
    if def.name.trim().is_empty() {
        return Err(HookError::EmptyName);
    }
    if def.phase != PHASE_REQUEST && def.phase != PHASE_RESPONSE && def.phase != PHASE_WS_MESSAGE {
        return Err(HookError::InvalidPhase);
    }
    let m = &def.matchers;
    if !m.scope.is_empty() || !m.direction.is_empty() {
        return Err(HookError::RuleOnlyMatchers);
    }
    if def.phase == PHASE_WS_MESSAGE
        && (!m.body_regex.is_empty()
            || !m.status.is_empty()
            || !m.resp_headers.is_empty()
            || !m.resp_body_regex.is_empty())
    {
        return Err(HookError::WsMatchers);
    }
    let cm = compile_matchers(&def.phase, &def.matchers).map_err(HookError::Matchers)?;
    let prog = Program::compile(&def.phase, def.source.as_bytes())?;
    let sha = if def.source_sha256.is_empty() {
        sha256_hex(def.source.as_bytes())
    } else {
        def.source_sha256.clone()
    };
    let ver = if def.version <= 0 { 1 } else { def.version };

    #[derive(Serialize)]
    struct Snap<'a> {
        id: i64,
        kind: &'a str,
        name: &'a str,
        sha256: &'a str,
        version: i32,
    }
    let snapshot = serde_json::to_vec(&Snap {
        id: def.id,
        kind: SOURCE_KIND_HOOK,
        name: &def.name,
        sha256: &sha,
        version: ver,
    })
    .map(|b| String::from_utf8_lossy(&b).into_owned())
    .unwrap_or_default();

    Ok(CompiledHook {
        id: def.id,
        phase: def.phase.clone(),
        version: ver,
        snapshot,
        matchers: cm,
        prog,
        tag_prefix: def.tag_prefix.clone(),
        skip_tags: def.skip_tags.clone(),
    })
}

/// Compiles enabled hooks in `(priority ASC, id ASC)` order. Invalid enabled hooks
/// are omitted and reported in `load_errors`.
pub fn compile_hooks(defs: &[HookDef], trace_key: &[u8]) -> (HookSet, BTreeMap<i64, HookError>) {
    let mut sorted = defs.to_vec();
    sorted.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));

    let (hook_timeout, phase_timeout) = hook_budgets();
    let mut hs = HookSet {
        req: Vec::new(),
        resp: Vec::new(),
        ws: Vec::new(),
        trace_key: trace_key.to_vec(),
        errors: HookErrorTable::default(),
        hook_timeout,
        phase_timeout,
    };
    let mut load_errors = BTreeMap::new();
    for d in &sorted {
        if !d.enabled {
            continue;
        }
        match compile_hook_def(d) {
            Ok(ch) => hs.hooks_mut(&ch.phase.clone()).push(ch),
            Err(err) => {
                load_errors.insert(d.id, err);
            }
        }
    }
    (hs, load_errors)
}

/// Compiles and executes a single hook (regardless of `enabled`) on `input`.
pub fn dry_run_hook(
    def: &HookDef,
    input: Input<'_>,
    trace_key: &[u8],
) -> Result<ApplyResult, HookError> {
    let ch = compile_hook_def(def)?;
    let phase = ch.phase.clone();
    if phase == PHASE_WS_MESSAGE {
        return Err(HookError::InvalidPhase);
    }
    // A dry run disables `local_rpc`, so do not pad its deadline with `local_rpc_timeout()`.
    let mut hs = HookSet {
        req: Vec::new(),
        resp: Vec::new(),
        ws: Vec::new(),
        trace_key: trace_key.to_vec(),
        errors: HookErrorTable::default(),
        hook_timeout: DEFAULT_HOOK_TIMEOUT,
        phase_timeout: DEFAULT_PHASE_HOOK_TIMEOUT,
    };
    if phase == PHASE_REQUEST {
        hs.req.push(ch);
    } else {
        hs.resp.push(ch);
    }
    // A dry run sends nothing, so it never reaches the operator's `local_rpc` helper.
    Ok(kage_hook::without_local_rpc(|| {
        hs.apply_tagged(&phase, input, None, None)
    }))
}

/// Outcome of the `ws_message` hooks on one message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WsApply {
    /// The message after the hooks; the original when none changed it.
    pub body: Vec<u8>,
    /// A hook dropped the message: it is not forwarded.
    pub dropped: bool,
    /// A hook changed the body or dropped the message.
    pub changed: bool,
    /// Id and name of the hooks that did, in order.
    pub hooks: Vec<(i64, String)>,
}

/// Compiles and runs one `ws_message` hook (regardless of `enabled`) on a message of the
/// WebSocket whose handshake is `handshake`; a hook of another phase is
/// [`HookError::InvalidPhase`].
pub fn dry_run_ws_hook(
    def: &HookDef,
    handshake: &Request,
    from_client: bool,
    binary: bool,
    body: &[u8],
    trace_key: &[u8],
) -> Result<WsApply, HookError> {
    let ch = compile_hook_def(def)?;
    if ch.phase != PHASE_WS_MESSAGE {
        return Err(HookError::InvalidPhase);
    }
    // A dry run disables `local_rpc`, so do not pad its deadline with `local_rpc_timeout()`.
    let hs = HookSet {
        req: Vec::new(),
        resp: Vec::new(),
        ws: vec![ch],
        trace_key: trace_key.to_vec(),
        errors: HookErrorTable::default(),
        hook_timeout: DEFAULT_HOOK_TIMEOUT,
        phase_timeout: DEFAULT_PHASE_HOOK_TIMEOUT,
    };
    Ok(kage_hook::without_local_rpc(|| {
        hs.apply_ws_tagged(handshake, from_client, binary, body, None)
    }))
}

impl HookSet {
    fn hooks(&self, phase: &str) -> &[CompiledHook] {
        match phase {
            PHASE_RESPONSE => &self.resp,
            PHASE_WS_MESSAGE => &self.ws,
            _ => &self.req,
        }
    }

    fn hooks_mut(&mut self, phase: &str) -> &mut Vec<CompiledHook> {
        match phase {
            PHASE_RESPONSE => &mut self.resp,
            PHASE_WS_MESSAGE => &mut self.ws,
            _ => &mut self.req,
        }
    }

    pub fn len(&self, phase: &str) -> usize {
        self.hooks(phase).len()
    }

    pub fn is_empty(&self, phase: &str) -> bool {
        self.len(phase) == 0
    }

    pub fn last_error(&self, id: i64) -> Option<LastError> {
        self.errors.get(id)
    }

    /// Whether a hook of `phase` whose tag filter admits `tag` accepts the message as far as its
    /// matchers need no body, so `req` and `resp` may come without theirs. When none does,
    /// [`HookSet::apply_tagged`] changes and traces nothing.
    pub(crate) fn head_matches(
        &self,
        phase: &str,
        req: &Request,
        resp: &Response,
        tag: Option<&str>,
    ) -> bool {
        self.hooks(phase)
            .iter()
            .any(|h| h.allows_tag(tag) && h.matchers.match_head(req, resp))
    }

    /// Runs all compiled hooks for `phase` in order, failing open per hook and
    /// preserving tainted-field HMAC masking from earlier rewrite rules.
    pub fn apply(
        &self,
        phase: &str,
        input: Input<'_>,
        tainted: Option<&BTreeSet<String>>,
    ) -> ApplyResult {
        self.apply_tagged(phase, input, tainted, Some(""))
    }

    /// Like [`HookSet::apply`], applying only hooks whose tag filter admits `tag` (`None` skips
    /// the filter, for dry runs).
    pub fn apply_tagged(
        &self,
        phase: &str,
        input: Input<'_>,
        tainted: Option<&BTreeSet<String>>,
        tag: Option<&str>,
    ) -> ApplyResult {
        let hooks = if phase == PHASE_RESPONSE {
            &self.resp
        } else {
            &self.req
        };
        let Input {
            request: mut cur_req,
            response: mut cur_resp,
            stream,
            is_binary,
            ..
        } = input;
        let upgrade = !header_values(&cur_req.header, "Upgrade").is_empty();

        let phase_budget = if self.phase_timeout.is_zero() {
            DEFAULT_PHASE_HOOK_TIMEOUT
        } else {
            self.phase_timeout
        };
        let phase_deadline = Instant::now() + phase_budget;

        let mut lines = Vec::new();
        let mut changed = false;

        for h in hooks {
            if !h.allows_tag(tag) {
                continue;
            }
            if !h.matchers.match_head(&cur_req, &cur_resp) {
                continue;
            }
            if upgrade {
                lines.push(hook_trace_skip(h, phase, REASON_STREAM));
                continue;
            }
            if let Some(reason) =
                hook_body_ineligible(phase, stream, is_binary, &cur_req, &cur_resp)
            {
                lines.push(hook_trace_skip(h, phase, reason));
                continue;
            }
            if !h.matchers.match_body(&cur_req, &cur_resp) {
                continue;
            }

            let now = Instant::now();
            if now >= phase_deadline {
                self.errors.record(h.id, "timeout");
                lines.push(hook_trace_error(h, phase, "timeout"));
                continue;
            }
            let remaining = phase_deadline - now;
            let base_timeout = if self.hook_timeout.is_zero() {
                DEFAULT_HOOK_TIMEOUT
            } else {
                self.hook_timeout
            };
            let timeout = remaining.min(base_timeout);

            match self.run_one(h, phase, &cur_req, &cur_resp, tainted, timeout) {
                Ok((next_req, next_resp, h_lines)) => {
                    if !h_lines.is_empty() {
                        cur_req = next_req;
                        cur_resp = next_resp;
                        changed = true;
                        lines.extend(h_lines);
                    }
                }
                Err(err_class) => {
                    self.errors.record(h.id, err_class);
                    lines.push(hook_trace_error(h, phase, err_class));
                }
            }
        }

        ApplyResult {
            request: cur_req,
            response: cur_resp,
            changed,
            lines,
            ..ApplyResult::default()
        }
    }

    /// Runs the `ws_message` hooks matching the `handshake` request on one WebSocket message, in
    /// order, failing open per hook; stops after the first hook that drops the message.
    pub fn apply_ws(
        &self,
        handshake: &Request,
        from_client: bool,
        binary: bool,
        body: &[u8],
    ) -> WsApply {
        self.apply_ws_tagged(handshake, from_client, binary, body, Some(""))
    }

    /// Like [`HookSet::apply_ws`], applying only hooks whose tag filter admits `tag`.
    pub fn apply_ws_tagged(
        &self,
        handshake: &Request,
        from_client: bool,
        binary: bool,
        body: &[u8],
        tag: Option<&str>,
    ) -> WsApply {
        let mut msg = VmWsMessage {
            from_client,
            binary,
            body: body.to_vec(),
            dropped: false,
        };
        let mut hooks = Vec::new();
        if self.ws.is_empty() {
            return WsApply {
                body: msg.body,
                ..WsApply::default()
            };
        }
        let vm_req = vm_request(handshake);
        let no_resp = Response::default();
        let phase_budget = if self.phase_timeout.is_zero() {
            DEFAULT_PHASE_HOOK_TIMEOUT
        } else {
            self.phase_timeout
        };
        let phase_deadline = Instant::now() + phase_budget;
        let base_timeout = if self.hook_timeout.is_zero() {
            DEFAULT_HOOK_TIMEOUT
        } else {
            self.hook_timeout
        };
        for h in &self.ws {
            if !h.allows_tag(tag) {
                continue;
            }
            if !h.matchers.match_head(handshake, &no_resp) {
                continue;
            }
            let now = Instant::now();
            if now >= phase_deadline {
                self.errors.record(h.id, "timeout");
                continue;
            }
            let deadline = now + (phase_deadline - now).min(base_timeout);
            let mut next = msg.clone();
            match h.prog.run_ws_message(&vm_req, &mut next, Some(deadline)) {
                Ok(()) => {
                    if next != msg {
                        hooks.push((h.id, snapshot_name(&h.snapshot)));
                        msg = next;
                    }
                    if msg.dropped {
                        break;
                    }
                }
                Err(err) => self.errors.record(h.id, err.class()),
            }
        }
        WsApply {
            body: msg.body,
            dropped: msg.dropped,
            changed: !hooks.is_empty(),
            hooks,
        }
    }

    fn run_one(
        &self,
        h: &CompiledHook,
        phase: &str,
        req: &Request,
        resp: &Response,
        tainted: Option<&BTreeSet<String>>,
        timeout: Duration,
    ) -> Result<(Request, Response, Vec<TraceLine>), &'static str> {
        let mut vm_req = vm_request(req);
        let deadline = Some(Instant::now() + timeout);

        if phase == PHASE_REQUEST {
            // MAP.md:72: on Err, skip write-back completely and return err_class.
            if let Err(err) = h.prog.run_request(&mut vm_req, deadline) {
                return Err(err.class());
            }
            return self.commit_request(h, req, resp, &vm_req, tainted);
        }

        let mut vm_resp = VmResponse {
            status: resp.status,
            headers: clone_header_to_vm(&resp.header),
            body: resp.body.clone(),
        };
        // MAP.md:72: on Err, skip write-back completely and return err_class.
        if let Err(err) = h.prog.run_response(&vm_req, &mut vm_resp, deadline) {
            return Err(err.class());
        }
        self.commit_response(h, req, resp, &vm_resp, tainted)
    }

    fn commit_request(
        &self,
        h: &CompiledHook,
        orig_req: &Request,
        orig_resp: &Response,
        vm_req: &VmRequest,
        tainted: Option<&BTreeSet<String>>,
    ) -> Result<(Request, Response, Vec<TraceLine>), &'static str> {
        let mut next_req = orig_req.clone();
        let mut lines: Vec<TraceLine> = Vec::new();
        let is_tainted = |field: &str| tainted.is_some_and(|t| t.contains(field));

        // 1. Method
        let vm_method = vm_req.method.clone();
        if vm_method != orig_req.method {
            if !is_valid_token(&vm_method) || vm_method.eq_ignore_ascii_case("CONNECT") {
                return Err("forbidden_method");
            }
            let before = orig_req.method.as_bytes().to_vec();
            let after = vm_method.as_bytes().to_vec();
            next_req.method = vm_method;
            lines.push(self.make_applied_line(
                h,
                PHASE_REQUEST,
                "method",
                &before,
                &after,
                is_tainted("method"),
            ));
        }

        // 2. Path & RawQuery (never Scheme/Host/Port)
        let orig_path = orig_req.url.path();
        let orig_query = orig_req.url.query().unwrap_or_default();
        if vm_req.path.contains('?') {
            return Err(ERR_CLASS_INVALID_URL);
        }
        if vm_req.path != orig_path || vm_req.raw_query != orig_query {
            let orig_uri = request_uri(&orig_req.url);
            let mut want_uri = vm_req.path.clone();
            if !vm_req.raw_query.is_empty() {
                want_uri.push('?');
                want_uri.push_str(&vm_req.raw_query);
            }
            let pq = parse_path_query(&want_uri).ok_or(ERR_CLASS_INVALID_URL)?;
            next_req.url =
                with_path_and_query(&orig_req.url, pq).map_err(|_| ERR_CLASS_INVALID_URL)?;
            let new_uri = request_uri(&next_req.url);
            lines.push(self.make_applied_line(
                h,
                PHASE_REQUEST,
                "url",
                orig_uri.as_bytes(),
                new_uri.as_bytes(),
                is_tainted("url"),
            ));
        }

        // 3. Headers (diffed & validated atomically)
        let hdr_lines = self.diff_and_validate_headers(
            h,
            PHASE_REQUEST,
            &orig_req.header,
            &vm_req.headers,
            &mut next_req.header,
            tainted,
        )?;
        lines.extend(hdr_lines);

        // 4. Body
        if vm_req.body != orig_req.body {
            if vm_req.body.len() > MAX_BODY_SIZE {
                return Err("body_too_large");
            }
            next_req.body = vm_req.body.clone();
            for hdr in BODY_DEPENDENT_HEADERS {
                let ck = canonical_key(hdr);
                next_req.header.remove(&ck);
                let field = format!("header:{ck}");
                lines.retain(|l| l.field != field);
            }
            lines.push(self.make_applied_line(
                h,
                PHASE_REQUEST,
                "body",
                &orig_req.body,
                &next_req.body,
                is_tainted("body"),
            ));
        }

        if let Some(first) = lines.first_mut() {
            first.rule_snapshot.clone_from(&h.snapshot);
        }

        Ok((next_req, orig_resp.clone(), lines))
    }

    fn commit_response(
        &self,
        h: &CompiledHook,
        orig_req: &Request,
        orig_resp: &Response,
        vm_resp: &VmResponse,
        tainted: Option<&BTreeSet<String>>,
    ) -> Result<(Request, Response, Vec<TraceLine>), &'static str> {
        let mut next_resp = orig_resp.clone();
        let mut lines: Vec<TraceLine> = Vec::new();
        let is_tainted = |field: &str| tainted.is_some_and(|t| t.contains(field));

        // 1. Headers
        let hdr_lines = self.diff_and_validate_headers(
            h,
            PHASE_RESPONSE,
            &orig_resp.header,
            &vm_resp.headers,
            &mut next_resp.header,
            tainted,
        )?;
        lines.extend(hdr_lines);

        // 2. Body
        if vm_resp.body != orig_resp.body {
            if vm_resp.body.len() > MAX_BODY_SIZE {
                return Err("body_too_large");
            }
            next_resp.body = vm_resp.body.clone();
            for hdr in BODY_DEPENDENT_HEADERS {
                let ck = canonical_key(hdr);
                next_resp.header.remove(&ck);
                let field = format!("header:{ck}");
                lines.retain(|l| l.field != field);
            }
            lines.push(self.make_applied_line(
                h,
                PHASE_RESPONSE,
                "body",
                &orig_resp.body,
                &next_resp.body,
                is_tainted("body"),
            ));
        }

        // 3. Status
        if vm_resp.status != orig_resp.status {
            if vm_resp.status < 200 || vm_resp.status > 599 || !body_allowed(vm_resp.status) {
                return Err("invalid_status");
            }
            next_resp.status = vm_resp.status;
            let before = orig_resp.status.to_string();
            let after = vm_resp.status.to_string();
            lines.push(self.make_applied_line(
                h,
                PHASE_RESPONSE,
                "status",
                before.as_bytes(),
                after.as_bytes(),
                is_tainted("status"),
            ));
        }

        if let Some(first) = lines.first_mut() {
            first.rule_snapshot.clone_from(&h.snapshot);
        }

        Ok((orig_req.clone(), next_resp, lines))
    }

    #[allow(clippy::too_many_arguments)]
    fn diff_and_validate_headers(
        &self,
        h: &CompiledHook,
        phase: &str,
        orig: &Header,
        mutated: &VmHeaders,
        dst: &mut Header,
        tainted: Option<&BTreeSet<String>>,
    ) -> Result<Vec<TraceLine>, &'static str> {
        // Canonicalize mutated headers so case variants merge cleanly.
        let mut canon_mut: Header = BTreeMap::new();
        for (k, vs) in mutated {
            let ck = canonical_key(k);
            canon_mut
                .entry(ck)
                .or_default()
                .extend(vs.iter().map(|v| v.as_bytes().to_vec()));
        }

        let mut all_keys = BTreeSet::new();
        for k in orig.keys() {
            all_keys.insert(canonical_key(k));
        }
        for k in canon_mut.keys() {
            all_keys.insert(k.clone());
        }

        let mut lines = Vec::new();
        for k in all_keys {
            let old_vals = header_values(orig, &k);
            let new_vals = header_values(&canon_mut, &k);
            // Hooks see values as UTF-8 text; a value left as the hook got it keeps its bytes.
            let unchanged = old_vals.len() == new_vals.len()
                && old_vals
                    .iter()
                    .zip(new_vals)
                    .all(|(o, n)| String::from_utf8_lossy(o).as_bytes() == n.as_slice());
            if unchanged {
                continue;
            }
            let Ok(ck) = header_target(&k) else {
                return Err("forbidden_header");
            };
            if ck.eq_ignore_ascii_case(REPLAY_NONCE_HEADER) || has_connection_header(orig, &ck) {
                return Err("forbidden_header");
            }
            for v in new_vals {
                if header_value(v).is_err() {
                    return Err("invalid_header");
                }
            }
            if new_vals.is_empty() {
                dst.remove(&ck);
            } else {
                dst.insert(ck.clone(), new_vals.to_vec());
            }
            let field = format!("header:{ck}");
            let before = join_bytes(old_vals, b'\n');
            let after = join_bytes(new_vals, b'\n');
            let masked = tainted.is_some_and(|t| t.contains(&field));
            lines.push(self.make_applied_line(h, phase, &field, &before, &after, masked));
        }
        Ok(lines)
    }

    fn make_applied_line(
        &self,
        h: &CompiledHook,
        phase: &str,
        field: &str,
        before: &[u8],
        after: &[u8],
        masked: bool,
    ) -> TraceLine {
        let mut l = TraceLine {
            phase: phase.to_owned(),
            source_kind: SOURCE_KIND_HOOK.to_owned(),
            rule_id: 0,
            hook_id: h.id,
            hook_version: i64::from(h.version),
            rule_snapshot: String::new(),
            action: "hook".to_owned(),
            field: field.to_owned(),
            outcome: OUTCOME_APPLIED.to_owned(),
            reason: String::new(),
            before_hash: String::new(),
            after_hash: String::new(),
            after: Vec::new(),
        };
        if masked {
            l.before_hash = fingerprint(&self.trace_key, before);
            l.after_hash = fingerprint(&self.trace_key, after);
        } else {
            l.before_hash = sha256_hex(before);
            l.after_hash = sha256_hex(after);
            l.after = after.to_vec();
        }
        l
    }
}

fn hook_body_ineligible(
    phase: &str,
    stream: bool,
    is_binary: Option<IsBinary<'_>>,
    req: &Request,
    resp: &Response,
) -> Option<&'static str> {
    let check = |h: &Header, body: &[u8]| -> Option<&'static str> {
        if body.len() > MAX_BODY_SIZE {
            return Some(REASON_BODY_TOO_LARGE);
        }
        for raw in header_values(h, "Content-Encoding") {
            for tok in raw.split(|&b| b == b',') {
                let tok = tok.trim_ascii();
                if !tok.is_empty() && !tok.eq_ignore_ascii_case(b"identity") {
                    return Some(REASON_CONTENT_ENCODING);
                }
            }
        }
        let ct = header_get(h, "Content-Type");
        let is_bin = match is_binary {
            Some(f) => f(ct, body),
            None => kage_mime::is_binary(ct, body),
        };
        if is_bin {
            return Some(REASON_BINARY);
        }
        None
    };

    if phase == PHASE_REQUEST {
        return check(&req.header, &req.body);
    }
    if stream {
        return Some(REASON_STREAM);
    }
    if req.method == "HEAD" || !body_allowed(resp.status) {
        return Some(REASON_NO_BODY_ALLOWED);
    }
    check(&resp.header, &resp.body)
}

fn hook_trace_skip(h: &CompiledHook, phase: &str, reason: &str) -> TraceLine {
    TraceLine {
        phase: phase.to_owned(),
        source_kind: SOURCE_KIND_HOOK.to_owned(),
        rule_id: 0,
        hook_id: h.id,
        hook_version: i64::from(h.version),
        rule_snapshot: h.snapshot.clone(),
        action: "hook".to_owned(),
        field: String::new(),
        outcome: OUTCOME_SKIPPED.to_owned(),
        reason: reason.to_owned(),
        before_hash: String::new(),
        after_hash: String::new(),
        after: Vec::new(),
    }
}

fn hook_trace_error(h: &CompiledHook, phase: &str, class: &str) -> TraceLine {
    TraceLine {
        phase: phase.to_owned(),
        source_kind: SOURCE_KIND_HOOK.to_owned(),
        rule_id: 0,
        hook_id: h.id,
        hook_version: i64::from(h.version),
        rule_snapshot: h.snapshot.clone(),
        action: "hook".to_owned(),
        field: String::new(),
        outcome: OUTCOME_ERROR.to_owned(),
        reason: class.to_owned(),
        before_hash: String::new(),
        after_hash: String::new(),
        after: Vec::new(),
    }
}

/// The request as a hook sees it: path and query as received (escaped).
fn vm_request(req: &Request) -> VmRequest {
    let path = match req.url.path() {
        "" => "/",
        p => p,
    };
    VmRequest {
        scheme: req.url.scheme_str().unwrap_or("").to_owned(),
        host: uri_hostname(&req.url).to_owned(),
        port: req
            .url
            .port()
            .map(|p| p.as_str().to_owned())
            .unwrap_or_default(),
        method: req.method.clone(),
        path: path.to_owned(),
        raw_query: req.url.query().unwrap_or("").to_owned(),
        headers: clone_header_to_vm(&req.header),
        body: req.body.clone(),
    }
}

fn clone_header_to_vm(h: &Header) -> VmHeaders {
    let mut out = VmHeaders::new();
    for (k, vs) in h {
        let ck = canonical_key(k);
        let values = vs.iter().map(|v| String::from_utf8_lossy(v).into_owned());
        out.insert(ck, values.collect());
    }
    out
}

fn join_bytes(slices: &[Vec<u8>], sep: u8) -> Vec<u8> {
    if slices.is_empty() {
        return Vec::new();
    }
    let total: usize = slices.iter().map(Vec::len).sum::<usize>() + slices.len().saturating_sub(1);
    let mut out = Vec::with_capacity(total);
    for (i, s) in slices.iter().enumerate() {
        if i > 0 {
            out.push(sep);
        }
        out.extend_from_slice(s);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_trace_keeps_rule_snapshot_when_body_dependent_header_is_stripped() {
        let req_hook = HookDef {
            id: 1,
            name: "edit-etag-x-body".into(),
            phase: PHASE_REQUEST.into(),
            enabled: true,
            priority: 1,
            source: r#"fn on_request(req) {
                req.set_header("Etag", "\"v2\"");
                req.set_header("X-Custom", "yes");
                req.body = "new-body";
            }"#
            .into(),
            version: 1,
            ..HookDef::default()
        };
        let resp_hook = HookDef {
            id: 2,
            name: "resp-etag-x-body".into(),
            phase: PHASE_RESPONSE.into(),
            enabled: true,
            priority: 1,
            source: r#"fn on_response(req, resp) {
                resp.set_header("Content-Encoding", "gzip");
                resp.set_header("X-Custom", "yes");
                resp.body = "new-resp";
            }"#
            .into(),
            version: 1,
            ..HookDef::default()
        };
        let (set, errs) = compile_hooks(&[req_hook, resp_hook], &[0u8; 32]);
        assert!(errs.is_empty(), "hook compile errors: {errs:?}");

        let req = Request {
            method: "POST".into(),
            url: "https://a.test/x".parse().expect("uri"),
            header: BTreeMap::new(),
            body: b"old-body".to_vec(),
        };
        let resp = Response {
            status: 200,
            header: BTreeMap::new(),
            body: b"old-resp".to_vec(),
        };

        let r1 = set.apply(
            PHASE_REQUEST,
            Input {
                request: req.clone(),
                response: resp.clone(),
                stream: false,
                is_binary: None,
                in_scope: Some(true),
            },
            None,
        );
        assert!(r1.changed);
        assert!(!r1.lines.iter().any(|l| l.field == "header:Etag"));
        assert_eq!(r1.lines.len(), 2);
        assert!(
            !r1.lines[0].rule_snapshot.is_empty(),
            "first remaining line must carry rule_snapshot"
        );
        assert!(r1.lines[1].rule_snapshot.is_empty());

        let r2 = set.apply(
            PHASE_RESPONSE,
            Input {
                request: req,
                response: resp,
                stream: false,
                is_binary: None,
                in_scope: Some(true),
            },
            None,
        );
        assert!(r2.changed);
        assert!(
            !r2.lines
                .iter()
                .any(|l| l.field == "header:Content-Encoding")
        );
        assert_eq!(r2.lines.len(), 2);
        assert!(
            !r2.lines[0].rule_snapshot.is_empty(),
            "first remaining response line must carry rule_snapshot"
        );
        assert!(r2.lines[1].rule_snapshot.is_empty());
    }

    #[test]
    fn hook_body_change_drops_content_digest() {
        let hook = HookDef {
            id: 1,
            name: "resp-body".into(),
            phase: PHASE_RESPONSE.into(),
            enabled: true,
            priority: 1,
            source: r#"fn on_response(req, resp) { resp.body = "new-resp"; }"#.into(),
            version: 1,
            ..HookDef::default()
        };
        let (set, errs) = compile_hooks(&[hook], &[0u8; 32]);
        assert!(errs.is_empty(), "hook compile errors: {errs:?}");
        let resp = Response {
            status: 200,
            header: BTreeMap::from([("Content-Digest".to_owned(), vec![b"sha-256=:x:".to_vec()])]),
            body: b"old-resp".to_vec(),
        };
        let r = set.apply(
            PHASE_RESPONSE,
            Input {
                request: Request {
                    method: "GET".into(),
                    url: "https://a.test/x".parse().expect("uri"),
                    header: BTreeMap::new(),
                    body: Vec::new(),
                },
                response: resp,
                stream: false,
                is_binary: None,
                in_scope: Some(true),
            },
            None,
        );
        assert_eq!(r.response.body, b"new-resp");
        assert!(!r.response.header.contains_key("Content-Digest"));
    }

    #[test]
    fn hook_may_rewrite_host_header() {
        let hook = HookDef {
            id: 1,
            name: "rewrite-host".into(),
            phase: PHASE_REQUEST.into(),
            enabled: true,
            priority: 1,
            source: r#"fn on_request(req) { req.set_header("Host", "bar.example.org"); }"#.into(),
            version: 1,
            ..HookDef::default()
        };
        let (set, errs) = compile_hooks(&[hook], &[0u8; 32]);
        assert!(errs.is_empty(), "hook compile errors: {errs:?}");
        let r = set.apply(
            PHASE_REQUEST,
            Input {
                request: Request {
                    method: "GET".into(),
                    url: "https://foo.example.org/x".parse().expect("uri"),
                    header: BTreeMap::from([(
                        "Host".to_owned(),
                        vec![b"foo.example.org".to_vec()],
                    )]),
                    body: Vec::new(),
                },
                response: Response::default(),
                stream: false,
                is_binary: None,
                in_scope: Some(true),
            },
            None,
        );
        assert!(
            !r.lines.iter().any(|l| l.reason == "forbidden_header"),
            "{:?}",
            r.lines
        );
        assert!(r.changed);
        assert_eq!(r.request.header["Host"], vec![b"bar.example.org".to_vec()]);
        assert_eq!(
            r.request.url.to_string(),
            "https://foo.example.org/x",
            "the dial target stays the URL"
        );
        assert!(r.lines.iter().any(|l| l.field == "header:Host"));
    }

    #[test]
    fn task_hooks_only_rewrite_their_own_traffic() {
        let hook = HookDef {
            id: 1,
            name: "task-hook".into(),
            phase: PHASE_REQUEST.into(),
            enabled: true,
            priority: 1,
            source: r#"fn on_request(req) { req.set_header("X-Hook", "yes"); }"#.into(),
            version: 1,
            tag_prefix: "t1-".into(),
            skip_tags: vec![
                "t1-operator".into(),
                "t1-review".into(),
                "t1-validation".into(),
                "t1-health".into(),
            ],
            ..HookDef::default()
        };
        let (set, errs) = compile_hooks(&[hook], &[0u8; 32]);
        assert!(errs.is_empty(), "hook compile errors: {errs:?}");
        let input = |url: &str| Input {
            request: Request {
                method: "GET".into(),
                url: url.parse().expect("uri"),
                header: BTreeMap::new(),
                body: Vec::new(),
            },
            response: Response::default(),
            stream: false,
            is_binary: None,
            in_scope: Some(true),
        };
        for (tag, want) in [
            ("t1-i1", true),
            ("t10-i1", false),
            ("t1-operator", false),
            ("t1-review12", false),
            ("t1-validation", false),
            ("t1-health", false),
            ("", false),
            ("c-session-1", false),
        ] {
            let r = set.apply_tagged(
                PHASE_REQUEST,
                input("https://app.example.test/api"),
                None,
                Some(tag),
            );
            assert_eq!(r.changed, want, "tag {tag:?}: {:?}", r.lines);
            let head = input("https://app.example.test/api");
            let accepts = set.head_matches(PHASE_REQUEST, &head.request, &head.response, Some(tag));
            assert_eq!(accepts, want, "tag {tag:?}");
        }
        let direct = set.apply(PHASE_REQUEST, input("https://app.example.test/api"), None);
        assert!(
            !direct.changed,
            "kage callers without a tag get no tag-prefixed hooks"
        );
        let dry = super::dry_run_hook(
            &HookDef {
                id: 1,
                name: "dry".into(),
                phase: PHASE_REQUEST.into(),
                enabled: true,
                priority: 1,
                source: r#"fn on_request(req) { req.set_header("X-Hook", "yes"); }"#.into(),
                version: 1,
                tag_prefix: "t1-".into(),
                ..HookDef::default()
            },
            input("https://app.example.test/api"),
            &[0u8; 32],
        )
        .expect("dry run");
        assert!(dry.changed, "dry runs ignore the tag filter");
    }

    #[test]
    fn ws_hooks_respect_the_tag_filter() {
        let hook = HookDef {
            id: 2,
            name: "ws-hook".into(),
            phase: PHASE_WS_MESSAGE.into(),
            enabled: true,
            priority: 1,
            source: r#"fn on_ws_message(req, msg) { msg.body_text = "edited"; }"#.into(),
            version: 1,
            tag_prefix: "t1-".into(),
            skip_tags: vec!["t1-operator".into()],
            ..HookDef::default()
        };
        let (set, errs) = compile_hooks(&[hook], &[0u8; 32]);
        assert!(errs.is_empty(), "hook compile errors: {errs:?}");
        let handshake = Request {
            method: "GET".into(),
            url: "https://app.example.test/ws".parse().expect("uri"),
            header: BTreeMap::new(),
            body: Vec::new(),
        };
        let own = set.apply_ws_tagged(&handshake, true, false, b"orig", Some("t1-i2"));
        assert!(own.changed, "own traffic rewritten");
        assert_eq!(own.body, b"edited");
        for tag in ["t10-i1", "t1-operator", ""] {
            let other = set.apply_ws_tagged(&handshake, true, false, b"orig", Some(tag));
            assert!(!other.changed, "tag {tag:?} must not be rewritten");
            assert_eq!(other.body, b"orig");
        }
    }
}

//! `job start crawl`: a breadth-first spider over the scope. Static mode fetches each page as
//! the session (recorded with origin `spider`, so it feeds the site map and the passive
//! scanner) and follows links, form targets, script-referenced paths, robots.txt and
//! sitemap.xml; browser mode loads each page in a kage browser profile (its XHR/fetch traffic
//! is recorded through the proxy) and reads links and forms from the live DOM. With `spa` the
//! browser explores app states: it clicks buttons and submits forms (never ones whose text
//! matches `avoid`) and follows client-side routes. `submit_forms` also POSTs the forms it
//! finds with default values.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use kage_browser::spa::{DOM_LINKS, SpaFrontier, SpaLimits, Work};
use kage_proxy::ReplayMode;
use kage_scan::crawl::{
    DEFAULT_AVOID, MAX_PARSE, initial_queue, links, post_forms, skipped_ext, url_shape,
};
use kage_script::{Args, CallError};
use regex::Regex;
use serde_json::{Map, Value, json};
use url::Url;

use super::crawl_browser::{Allowed, CrawlPage};
use super::http::{Draft, SendOpts, send_draft};
use super::jobs::finish;
use crate::daemon::Cx;
use crate::jobs::{self, Row};

/// A crawl's frontier, saved as the job cursor.
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
struct CrawlCursor {
    /// `(url, depth)` still to visit, in order.
    queue: Vec<(String, usize)>,
    /// URL shapes already queued.
    seen: Vec<String>,
    pages: usize,
    errors: usize,
    out_of_scope: usize,
    /// `(url, urlencoded body, depth)` of forms still to POST (`submit_forms`).
    #[serde(default)]
    posts: Vec<(String, String, usize)>,
    /// The SPA crawl's frontier (`spa`).
    #[serde(default)]
    spa: Option<SpaFrontier>,
    /// `(row words, parent row words)` of queued pages: the page that linked each (static
    /// crawl); its row says so in `extra.from`.
    #[serde(default)]
    parents: Vec<(String, String)>,
}

struct Crawl {
    cx: Cx,
    job: i64,
    max_pages: usize,
    persona: Option<String>,
    profile: Option<String>,
    rps: Option<f64>,
    /// Hosts allowed when the scope has no includes.
    hosts: HashSet<String>,
    /// Browser mode explores app states.
    spa: bool,
    /// Depth, forms (static: POSTed; SPA: non-GET ones submitted), the texts of elements and
    /// forms never acted on, and (SPA) the actions queued per state.
    lim: SpaLimits,
    /// The first request-budget refusal message: the crawl stops.
    budget_error: std::sync::Mutex<Option<String>>,
}

/// Summary of a crawl run and whether it stopped due to request budget exhaustion.
struct CrawlOutcome {
    result: Value,
    interrupted: bool,
}

/// Whether `e` is the request budget running out (its exit code, not its text).
fn budget_spent(e: &CallError) -> bool {
    e.exit == kage_rpc::exit::BUDGET
}

/// Whether `u` is in the crawl's reach: the scope's includes, else the seeds' hosts.
fn in_reach(cx: &Cx, hosts: &HashSet<String>, u: &Url) -> bool {
    let rules = cx.d.scope.rules();
    if rules.has_includes() {
        return rules.url_in(u.as_str());
    }
    u.host_str()
        .is_some_and(|h| hosts.contains(&h.to_ascii_lowercase()))
}

/// The work of a non-SPA crawl: a page fetched or loaded, or a form POSTed.
enum Item {
    Get(Url, usize),
    Post(Url, String, usize),
}

impl Item {
    /// The words of the row the item's fetch adds.
    fn words(&self) -> String {
        match self {
            Item::Get(u, _) => u.to_string(),
            Item::Post(u, _, _) => format!("POST {u}"),
        }
    }
}

/// Records in `row.extra.from` the words of the row of the page that linked it.
fn with_from(row: &mut Row, from: &str) {
    let mut extra: Map<String, Value> = serde_json::from_str(&row.extra).unwrap_or_default();
    extra.insert("from".into(), json!(from));
    row.extra = Value::Object(extra).to_string();
}

impl Crawl {
    fn allowed(&self, u: &Url) -> bool {
        in_reach(&self.cx, &self.hosts, u)
    }

    /// Whether an item that failed now failed because the job was cancelled or paused.
    fn cut_short(&self, cancel: &kage_proxy::CancellationToken) -> bool {
        cancel.is_cancelled() || self.cx.job.as_ref().is_some_and(|j| j.is_paused())
    }

    fn allowed_fn(&self) -> Allowed {
        let (cx, hosts) = (self.cx.clone(), self.hosts.clone());
        Arc::new(move |u: &Url| in_reach(&cx, &hosts, u))
    }

    /// Sends `u` statically (a GET, or a POST of `form`); returns its row, the links in it
    /// and its POST forms.
    async fn fetch(
        &self,
        u: &Url,
        depth: usize,
        form: Option<&str>,
    ) -> (Row, Vec<Url>, Vec<(Url, String)>) {
        let draft = match form {
            Some(body) => Draft {
                method: "POST".to_owned(),
                url: u.to_string(),
                headers: vec![(
                    "Content-Type".to_owned(),
                    "application/x-www-form-urlencoded".to_owned(),
                )],
                body: body.as_bytes().to_vec(),
                // Found on the target's pages: its `{{…}}` is not ours to fill in.
                recorded: true,
                ..Draft::default()
            },
            None => Draft {
                method: "GET".to_owned(),
                url: u.to_string(),
                recorded: true,
                ..Draft::default()
            },
        };
        let opts = SendOpts {
            persona: self.persona.clone(),
            mode: ReplayMode::Proxy,
            http: None,
            hooks: false,
            origin: kage_proxy::origin::SPIDER.to_owned(),
            timeout: Duration::from_secs(30),
            rps: self.rps,
            after_persona: None,
            raw_verbatim: false,
            refresh: true,
            profile: None,
        };
        let mut row = Row {
            words: if form.is_some() {
                format!("POST {u}")
            } else {
                u.to_string()
            },
            label: depth.to_string(),
            ..Row::default()
        };
        match send_draft(&self.cx, draft, opts).await {
            Ok((r, _, _)) => {
                let ct = r
                    .headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("content-type"))
                    .map(|h| h.value.clone())
                    .unwrap_or_default();
                let mut found = Vec::new();
                if (300..400).contains(&r.status)
                    && let Some(loc) = r
                        .headers
                        .iter()
                        .find(|h| h.name.eq_ignore_ascii_case("location"))
                    && let Ok(mut next) = u.join(&loc.value)
                    && matches!(next.scheme(), "http" | "https")
                {
                    next.set_fragment(None);
                    found.push(next);
                }
                let body = String::from_utf8_lossy(&r.body[..r.body.len().min(MAX_PARSE)]);
                found.extend(links(u, &ct, &body));
                let posts = if self.lim.submit_forms {
                    post_forms(u, &ct, &body)
                } else {
                    Vec::new()
                };
                row.status = i64::from(r.status);
                row.length = i64::try_from(r.body.len()).unwrap_or(i64::MAX);
                row.wc = i64::try_from(body.split_whitespace().count()).unwrap_or(0);
                row.lc = i64::try_from(body.lines().count()).unwrap_or(0);
                row.ttfb_us = r.duration_ms.saturating_mul(1000);
                row.exchange = r.exchange_id.clone();
                row.extra = json!({"links": found.len(), "via": "static", "ct": ct}).to_string();
                (row, found, posts)
            }
            Err(e) => {
                if budget_spent(&e) {
                    self.budget_error
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get_or_insert_with(|| e.message.clone());
                }
                row.error = e.message;
                (row, Vec::new(), Vec::new())
            }
        }
    }

    /// The request-budget error if a static send or a browser page's request hit the budget.
    fn budget_err(&self, page: Option<&CrawlPage>) -> Option<String> {
        self.budget_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .or_else(|| page.and_then(CrawlPage::budget_error))
    }

    /// Loads `u` in the crawl page and reads the DOM's links (and POST forms).
    async fn browse(
        &self,
        page: &CrawlPage,
        u: &Url,
        depth: usize,
    ) -> (Row, Vec<Url>, Vec<(Url, String)>) {
        let mut row = Row {
            words: u.to_string(),
            label: depth.to_string(),
            ..Row::default()
        };
        // The browser dials through the capture proxy, which never blocks: check here.
        if let Err(e) = crate::egress::check(&self.cx, u.as_str()).await {
            row.error = e.message;
            return (row, Vec::new(), Vec::new());
        }
        let (final_url, status, title) = match page.load(u.as_str()).await {
            Ok(l) => l,
            Err(e) => {
                row.error = e;
                return (row, Vec::new(), Vec::new());
            }
        };
        let found: Vec<Url> = match page.eval(DOM_LINKS).await {
            Ok(v) => kage_browser::spa::http_links(&v),
            Err(e) => {
                row.error = e;
                Vec::new()
            }
        };
        let posts = match (self.lim.submit_forms, Url::parse(&final_url)) {
            (true, Ok(base)) => {
                let html = page
                    .eval("document.documentElement.outerHTML")
                    .await
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default();
                post_forms(&base, "text/html", &html)
            }
            _ => Vec::new(),
        };
        row.status = i64::from(status);
        row.extra =
            json!({"links": found.len(), "via": "browser", "final": final_url, "title": title})
                .to_string();
        (row, found, posts)
    }

    /// Saves the frontier so a paused or interrupted crawl resumes where it was.
    async fn save_cursor(&self, c: CrawlCursor) {
        let d = Arc::clone(&self.cx.d);
        let job = self.job;
        let v = serde_json::to_value(&c).unwrap_or_default();
        let _ = tokio::task::spawn_blocking(move || jobs::set_cursor(&d.state, job, &v)).await;
    }

    async fn add_row(&self, row: Row) {
        let d = Arc::clone(&self.cx.d);
        let job = self.job;
        let _ = tokio::task::spawn_blocking(move || jobs::add_row(&d.state, job, &row)).await;
    }

    async fn run(
        self,
        seeds: Vec<Url>,
        cancel: kage_proxy::CancellationToken,
        resumed: Option<CrawlCursor>,
    ) -> CrawlOutcome {
        let page = match &self.profile {
            Some(p) => {
                match CrawlPage::open(
                    &self.cx,
                    p,
                    self.allowed_fn(),
                    self.rps,
                    self.persona.clone(),
                )
                .await
                {
                    Ok(page) => Some(page),
                    Err(e) => {
                        return CrawlOutcome {
                            result: json!({"pages": 0, "errors": 1, "error": format!("browser profile {p}: {}", e.message)}),
                            interrupted: false,
                        };
                    }
                }
            }
            None => None,
        };
        let out = match &page {
            Some(page) if self.spa => self.run_spa(page, seeds, &cancel, resumed).await,
            _ => self.run_pages(page.as_ref(), seeds, &cancel, resumed).await,
        };
        if let Some(page) = page {
            page.close().await;
        }
        out
    }

    /// Breadth-first over pages (and POST forms with `submit_forms`).
    async fn run_pages(
        &self,
        page: Option<&CrawlPage>,
        seeds: Vec<Url>,
        cancel: &kage_proxy::CancellationToken,
        resumed: Option<CrawlCursor>,
    ) -> CrawlOutcome {
        let mut queue: VecDeque<(Url, usize)> = VecDeque::new();
        let mut posts: VecDeque<(Url, String, usize)> = VecDeque::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut parents: HashMap<String, String> = HashMap::new();
        let (mut pages, mut errors, mut out_of_scope) = (0usize, 0usize, 0usize);
        if let Some(c) = resumed {
            seen.extend(c.seen);
            parents.extend(c.parents);
            queue.extend(
                c.queue
                    .into_iter()
                    .filter_map(|(u, d)| Url::parse(&u).ok().map(|u| (u, d))),
            );
            posts.extend(
                c.posts
                    .into_iter()
                    .filter_map(|(u, b, d)| Url::parse(&u).ok().map(|u| (u, b, d))),
            );
            (pages, errors, out_of_scope) = (c.pages, c.errors, c.out_of_scope);
        }
        let enqueue = |seen: &mut HashSet<String>,
                       queue: &mut VecDeque<(Url, usize)>,
                       u: Url,
                       depth: usize| {
            let new = seen.insert(url_shape(&u));
            if new {
                queue.push_back((u, depth));
            }
            new
        };
        if pages == 0 && queue.is_empty() {
            queue = initial_queue(&seeds, self.profile.is_none(), &mut seen);
        }
        let snapshot = |queue: &VecDeque<(Url, usize)>,
                        posts: &VecDeque<(Url, String, usize)>,
                        seen: &HashSet<String>,
                        parents: &HashMap<String, String>,
                        pages: usize,
                        errors: usize,
                        out_of_scope: usize| CrawlCursor {
            queue: queue.iter().map(|(u, d)| (u.to_string(), *d)).collect(),
            seen: seen.iter().cloned().collect(),
            pages,
            errors,
            out_of_scope,
            posts: posts
                .iter()
                .map(|(u, b, d)| (u.to_string(), b.clone(), *d))
                .collect(),
            spa: None,
            parents: parents
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        };
        let mut saved_at = pages;
        let mut budget_stop: Option<String> = None;
        loop {
            // Between pages: the last page's links are queued, so the frontier is whole.
            if pages >= saved_at + 25 {
                self.save_cursor(snapshot(
                    &queue,
                    &posts,
                    &seen,
                    &parents,
                    pages,
                    errors,
                    out_of_scope,
                ))
                .await;
                saved_at = pages;
            }
            if let Some(j) = &self.cx.job
                && j.gate().await.is_err()
            {
                break;
            }
            let item = match posts.pop_front() {
                Some((u, b, d)) => Item::Post(u, b, d),
                None => match queue.pop_front() {
                    Some((u, d)) => Item::Get(u, d),
                    None => break,
                },
            };
            let put_back = |queue: &mut VecDeque<(Url, usize)>,
                            posts: &mut VecDeque<(Url, String, usize)>,
                            item: Item| match item {
                Item::Get(u, d) => queue.push_front((u, d)),
                Item::Post(u, b, d) => posts.push_front((u, b, d)),
            };
            if cancel.is_cancelled() || pages >= self.max_pages {
                put_back(&mut queue, &mut posts, item);
                break;
            }
            pages += 1;
            let item_words = item.words();
            let (mut row, found, forms, depth) = match &item {
                Item::Post(u, b, d) => {
                    let (r, f, p) = self.fetch(u, *d, Some(b)).await;
                    (r, f, p, *d)
                }
                Item::Get(u, d) => {
                    let (r, f, p) = match page {
                        Some(page) => self.browse(page, u, *d).await,
                        None => self.fetch(u, *d, None).await,
                    };
                    (r, f, p, *d)
                }
            };
            if self.cut_short(cancel) && !row.error.is_empty() {
                // Cut short by a cancel (a shutdown) or a pause: fetched again on resume.
                put_back(&mut queue, &mut posts, item);
                pages -= 1;
                if cancel.is_cancelled() {
                    break;
                }
                continue;
            }
            if let Some(err) = self.budget_err(page) {
                budget_stop = Some(err);
                if !row.error.is_empty() {
                    // Refused for the budget: put back so job.resume fetches it after raising the cap.
                    put_back(&mut queue, &mut posts, item);
                    pages -= 1;
                } else {
                    if let Some(from) = parents.remove(&row.words) {
                        with_from(&mut row, &from);
                    }
                    self.add_row(row).await;
                }
                break;
            }
            errors += usize::from(!row.error.is_empty());
            if let Some(from) = parents.remove(&row.words) {
                with_from(&mut row, &from);
            }
            self.add_row(row).await;
            if depth >= self.lim.max_depth {
                continue;
            }
            for f in found {
                if skipped_ext(&f) {
                    continue;
                }
                if !self.allowed(&f) {
                    out_of_scope += 1;
                    continue;
                }
                let words = f.to_string();
                if enqueue(&mut seen, &mut queue, f, depth + 1) {
                    parents.insert(words, item_words.clone());
                }
            }
            for (u, body) in forms {
                if !self.allowed(&u) {
                    out_of_scope += 1;
                    continue;
                }
                if self.lim.avoid.is_match(u.path())
                    || !seen.insert(format!("POST {}", url_shape(&u)))
                {
                    continue;
                }
                parents.insert(format!("POST {u}"), item_words.clone());
                posts.push_back((u, body, depth + 1));
            }
        }
        self.save_cursor(snapshot(
            &queue,
            &posts,
            &seen,
            &parents,
            pages,
            errors,
            out_of_scope,
        ))
        .await;
        let mut summary = json!({"pages": pages, "errors": errors, "queued": queue.len() + posts.len(), "shapes": seen.len(), "out_of_scope_links": out_of_scope});
        let interrupted = if let Some(err) = budget_stop {
            summary["error"] = json!(err);
            true
        } else {
            false
        };
        CrawlOutcome {
            result: summary,
            interrupted,
        }
    }

    /// Explores app states: pages load and expand; actions replay their path, act and expand
    /// what they lead to.
    async fn run_spa(
        &self,
        page: &CrawlPage,
        seeds: Vec<Url>,
        cancel: &kage_proxy::CancellationToken,
        resumed: Option<CrawlCursor>,
    ) -> CrawlOutcome {
        let allowed = |u: &Url| self.allowed(u);
        let mut seen: HashSet<String> = HashSet::new();
        let (mut pages, mut errors, mut out_of_scope) = (0usize, 0usize, 0usize);
        let mut f = SpaFrontier::default();
        if let Some(c) = resumed {
            seen.extend(c.seen);
            f = c.spa.unwrap_or_default();
            (pages, errors, out_of_scope) = (c.pages, c.errors, c.out_of_scope);
        }
        if pages == 0 && f.work.is_empty() {
            for s in seeds {
                if seen.insert(url_shape(&s)) {
                    f.work.push(Work::Page {
                        url: s.to_string(),
                        depth: 0,
                    });
                }
            }
        }
        // Work is taken from the front: a breadth-first exploration.
        let mut work: VecDeque<Work> = f.work.drain(..).collect();
        let mut states: HashSet<String> = f.states.drain(..).collect();
        let save = |work: &VecDeque<Work>,
                    states: &HashSet<String>,
                    queued: &[String],
                    seen: &HashSet<String>,
                    pages: usize,
                    errors: usize,
                    out_of_scope: usize| CrawlCursor {
            seen: seen.iter().cloned().collect(),
            pages,
            errors,
            out_of_scope,
            spa: Some(SpaFrontier {
                work: work.iter().cloned().collect(),
                states: states.iter().cloned().collect(),
                queued: queued.to_vec(),
            }),
            ..CrawlCursor::default()
        };
        let mut saved_at = pages;
        let mut budget_stop: Option<String> = None;
        loop {
            if pages >= saved_at + 25 {
                self.save_cursor(save(
                    &work,
                    &states,
                    &f.queued,
                    &seen,
                    pages,
                    errors,
                    out_of_scope,
                ))
                .await;
                saved_at = pages;
            }
            if let Some(j) = &self.cx.job
                && j.gate().await.is_err()
            {
                break;
            }
            let Some(item) = work.pop_front() else {
                break;
            };
            if cancel.is_cancelled() || pages >= self.max_pages {
                work.push_front(item);
                break;
            }
            pages += 1;
            let row = match &item {
                Work::Page { url, depth } => {
                    let Ok(u) = Url::parse(url) else { continue };
                    let (row, _, _) = self.browse(page, &u, *depth).await;
                    if row.error.is_empty()
                        && let Ok(state) = page.snapshot().await
                        && states.insert(state.key.clone())
                    {
                        out_of_scope += f.expand(
                            &state,
                            &state.url,
                            &[],
                            *depth,
                            true,
                            &[],
                            &self.lim,
                            &allowed,
                            &mut seen,
                            url_shape,
                            skipped_ext,
                        );
                    }
                    row
                }
                Work::Action {
                    state_url,
                    replay,
                    action,
                    depth,
                } => {
                    let mut row = Row {
                        words: format!(
                            "{state_url} → {} {}",
                            action.kind,
                            if action.text.is_empty() {
                                &action.sel
                            } else {
                                &action.text
                            }
                        ),
                        label: depth.to_string(),
                        ..Row::default()
                    };
                    let acted = async {
                        page.load(state_url).await?;
                        for a in replay {
                            page.act(a).await?;
                        }
                        let before = page.snapshot().await?;
                        page.take_requests();
                        page.act(action).await?;
                        let after = page.snapshot().await?;
                        Ok::<_, String>((before, after))
                    };
                    match acted.await {
                        Ok((before, after)) => {
                            let requests = page.take_requests();
                            // The main document the action navigated to (0: none).
                            row.status = i64::from(page.main_status());
                            let new_state = states.insert(after.key.clone());
                            row.extra = json!({
                                "via": "spa",
                                "state": before.key,
                                "new_state": after.key,
                                "url": after.url,
                                "requests": requests.len(),
                                "endpoints": requests,
                            })
                            .to_string();
                            if new_state {
                                if after.url == *state_url {
                                    let mut path = replay.clone();
                                    path.push(action.clone());
                                    out_of_scope += f.expand(
                                        &after,
                                        state_url,
                                        &path,
                                        *depth,
                                        true,
                                        &before.links,
                                        &self.lim,
                                        &allowed,
                                        &mut seen,
                                        url_shape,
                                        skipped_ext,
                                    );
                                } else {
                                    if let Ok(u) = Url::parse(&after.url) {
                                        seen.insert(url_shape(&u));
                                    }
                                    out_of_scope += f.expand(
                                        &after,
                                        &after.url,
                                        &[],
                                        *depth,
                                        true,
                                        &[],
                                        &self.lim,
                                        &allowed,
                                        &mut seen,
                                        url_shape,
                                        skipped_ext,
                                    );
                                }
                            }
                        }
                        Err(e) => row.error = e,
                    }
                    row
                }
            };
            work.extend(f.work.drain(..));
            if self.cut_short(cancel) && !row.error.is_empty() {
                // Cut short by a cancel (a shutdown) or a pause: taken again on resume.
                work.push_front(item);
                pages -= 1;
                if cancel.is_cancelled() {
                    break;
                }
                continue;
            }
            if let Some(err) = self.budget_err(Some(page)) {
                budget_stop = Some(err);
                if !row.error.is_empty() {
                    work.push_front(item);
                    pages -= 1;
                } else {
                    self.add_row(row).await;
                }
                break;
            }
            errors += usize::from(!row.error.is_empty());
            self.add_row(row).await;
        }
        self.save_cursor(save(
            &work,
            &states,
            &f.queued,
            &seen,
            pages,
            errors,
            out_of_scope,
        ))
        .await;
        let mut summary = json!({"pages": pages, "errors": errors, "queued": work.len(), "states": states.len(), "shapes": seen.len(), "out_of_scope_links": out_of_scope});
        let interrupted = if let Some(err) = budget_stop {
            summary["error"] = json!(err);
            true
        } else {
            false
        };
        CrawlOutcome {
            result: summary,
            interrupted,
        }
    }
}

pub(super) fn start_crawl(
    cx: &Cx,
    a: &Args<'_>,
    resume: Option<jobs::Resume>,
) -> Result<Value, CallError> {
    let mut seeds = Vec::new();
    for s in a.strings("url").iter().flat_map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>()
    }) {
        seeds.push(Url::parse(&s).map_err(|e| CallError::usage(format!("url {s:?}: {e}")))?);
    }
    let by_exchange = a.str("from").is_some() || a.get("ids").is_some() || a.str("host").is_some();
    for id in if by_exchange {
        super::jobs::targets(cx, a)?
    } else {
        Vec::new()
    } {
        let m = cx.d.traffic.meta(&id).map_err(crate::util::proxy_err)?;
        if let Ok(u) = Url::parse(&m.url) {
            seeds.push(u);
        }
    }
    if seeds.is_empty() {
        return Err(CallError::usage(
            "pass --url URL (or --from exchange ids / --host) to start crawling from",
        ));
    }
    if seeds
        .iter()
        .any(|u| !matches!(u.scheme(), "http" | "https"))
    {
        return Err(CallError::usage("crawl seeds must be http(s) URLs"));
    }
    let max_pages = usize::try_from(a.i64_or("max_pages", 200)?.clamp(1, 100_000)).unwrap_or(200);
    let profile = a.str("browser");
    let spa = a.bool("spa")?;
    if spa && profile.is_none() {
        return Err(CallError::usage(
            "spa explores app states in a browser: add --browser PROFILE",
        ));
    }
    let max_actions = a.i64_or("max_actions", 30)?;
    if !(1..=200).contains(&max_actions) {
        return Err(CallError::usage("max_actions is 1..=200"));
    }
    let avoid = a.str_or("avoid", DEFAULT_AVOID);
    let avoid = Regex::new(&avoid).map_err(|e| CallError::usage(format!("avoid: {e}")))?;
    let persona = a.str("persona");
    if let Some(p) = &persona
        && cx.d.traffic.sessions().snapshot(p).is_none()
    {
        return Err(CallError::not_found(format!("persona {p}")));
    }
    let max_depth = usize::try_from(a.i64_or("max_depth", 5)?.clamp(0, 100)).unwrap_or(5);
    let crawl = Crawl {
        cx: cx.clone(),
        job: 0,
        max_pages,
        persona,
        profile,
        rps: Some(super::jobs::rps(cx, a)?),
        hosts: seeds
            .iter()
            .filter_map(|u| u.host_str().map(str::to_ascii_lowercase))
            .collect(),
        spa,
        lim: SpaLimits {
            max_depth,
            max_actions: usize::try_from(max_actions).unwrap_or(30),
            submit_forms: a.bool("submit_forms")?,
            avoid,
        },
        budget_error: std::sync::Mutex::new(None),
    };
    let spec = json!({"seeds": seeds.iter().map(Url::as_str).collect::<Vec<_>>(), "max_pages": max_pages, "browser": crawl.profile, "spa": spa});
    let job = jobs::Resume::or_new(resume, || {
        cx.d.jobs.create(
            &cx.d.state,
            "crawl",
            &cx.s.id,
            &a.str_or("label", ""),
            i64::try_from(max_pages).unwrap_or(0),
            &spec,
            &super::jobs::pool_of(cx, a)?,
        )
    })?;
    let (id, live) = (job.id, job.live);
    let resumed: Option<CrawlCursor> = job.cursor.and_then(|c| serde_json::from_value(c).ok());
    let mut crawl = Crawl { job: id, ..crawl };
    crawl.cx.job = Some(Arc::clone(&live.ctl));
    let d = Arc::clone(&cx.d);
    let session = cx.s.id.clone();
    tokio::spawn(async move {
        let cancel = live.cancel.clone();
        let outcome = crawl.run(seeds, cancel.clone(), resumed).await;
        let error = outcome.result["error"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let state = if cancel.is_cancelled() {
            "cancelled"
        } else if outcome.interrupted {
            "interrupted"
        } else if error.is_empty() {
            "done"
        } else {
            "failed"
        };
        let _ = tokio::task::spawn_blocking(move || {
            finish(&d, id, &session, state, &error, outcome.result);
        })
        .await;
    });
    Ok(json!({"job": format!("kage://job/{id}"), "state": "running", "planned": max_pages}))
}

#[cfg(test)]
mod tests {
    use kage_browser::spa::ActionRef;

    use super::*;

    #[test]
    fn only_the_budget_code_stops_a_crawl() {
        assert!(!budget_spent(&CallError::runtime(
            "send: connect budget.example.com: refused"
        )));
        assert!(budget_spent(&CallError::budget(
            "request budget exhausted (1/1)"
        )));
    }

    #[test]
    fn crawl_cursor_round_trips() {
        let c = CrawlCursor {
            queue: vec![("https://t.test/a".into(), 1)],
            seen: vec!["https://t.test:443/a?".into()],
            pages: 3,
            errors: 1,
            out_of_scope: 2,
            posts: vec![("https://t.test/p".into(), "a=1".into(), 2)],
            spa: Some(SpaFrontier {
                work: vec![
                    Work::Page {
                        url: "https://t.test/".into(),
                        depth: 0,
                    },
                    Work::Action {
                        state_url: "https://t.test/items".into(),
                        replay: vec![ActionRef {
                            sel: "#load".into(),
                            text: "Load".into(),
                            kind: "click".into(),
                            method: String::new(),
                        }],
                        action: ActionRef {
                            sel: "form:nth-of-type(1)".into(),
                            text: "Save".into(),
                            kind: "form".into(),
                            method: "post".into(),
                        },
                        depth: 2,
                    },
                ],
                states: vec!["0123456789abcdef".into()],
                queued: vec!["0123456789abcdef #load".into()],
            }),
            parents: vec![("https://t.test/a".into(), "https://t.test/".into())],
        };
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(serde_json::from_value::<CrawlCursor>(v).unwrap(), c);
        // Cursors saved before posts and spa existed still load.
        let old = json!({"queue": [["https://t.test/a", 1]], "seen": [], "pages": 1, "errors": 0, "out_of_scope": 0});
        let old: CrawlCursor = serde_json::from_value(old).unwrap();
        assert!(old.posts.is_empty() && old.spa.is_none() && old.parents.is_empty());
    }

    #[test]
    fn crawled_rows_name_the_page_that_linked_them() {
        let seed = Url::parse("https://t.test/").unwrap();
        let child = Url::parse("https://t.test/b?x=1").unwrap();
        // The key a link is recorded under is the words of the row its fetch adds.
        let parent = Item::Get(seed, 0).words();
        assert_eq!(Item::Get(child.clone(), 1).words(), child.to_string());
        assert_eq!(
            Item::Post(child.clone(), "a=1".into(), 1).words(),
            format!("POST {child}")
        );
        let mut row = Row {
            words: child.to_string(),
            extra: json!({"links": 2, "via": "static"}).to_string(),
            ..Row::default()
        };
        with_from(&mut row, &parent);
        let extra: Value = serde_json::from_str(&row.extra).unwrap();
        assert_eq!(extra["from"], json!("https://t.test/"));
        assert_eq!(extra["links"], json!(2), "other fields stay");
        // A row without extra gets one.
        let mut bare = Row::default();
        with_from(&mut bare, "POST https://t.test/p");
        assert_eq!(bare.extra, r#"{"from":"POST https://t.test/p"}"#);
    }

    #[tokio::test]
    async fn start_crawl_rejects_unknown_persona_upfront() {
        let td = super::super::jobs::tests::TestDaemon::new("crawl-persona");
        let v = json!({"url": "https://t.test/", "persona": "ghost"});
        let err =
            start_crawl(&td.cx, &Args::new("job.start", &v), None).expect_err("unknown persona");
        assert_eq!(err.code, "not_found");
        assert_eq!(err.message, "persona ghost");
        assert_eq!(jobs::list(&td.d.state, 10).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn static_crawl_budget_stop_finishes_interrupted_and_keeps_frontier() {
        let td = super::super::jobs::tests::TestDaemon::new("crawl-budget");
        td.set_budget("0");
        let v = json!({"url": "https://t.test/start"});
        let started = start_crawl(&td.cx, &Args::new("job.start", &v), None).expect("start_crawl");
        let id = super::super::jobs::job_id(started["job"].as_str().unwrap()).unwrap();
        let finished = td.wait_job(id).await;
        assert_eq!(finished["state"], json!("interrupted"), "{finished}");
        assert!(
            finished["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("request budget"),
            "{finished}"
        );
        assert_eq!(finished["result"]["pages"], json!(0), "{finished}");
        assert_eq!(finished["result"]["errors"], json!(0), "{finished}");
        assert!(
            finished["result"]["error"]
                .as_str()
                .unwrap_or_default()
                .starts_with("request budget"),
            "{finished}"
        );
        assert_eq!(jobs::ranked(&td.d.state, id).unwrap().len(), 0);
        let cur: CrawlCursor =
            serde_json::from_value(jobs::cursor(&td.d.state, id).expect("cursor")).expect("parse");
        assert_eq!(
            cur.queue.first().map(|(u, _)| u.as_str()),
            Some("https://t.test/start"),
            "refused seed must be put back at the front of the queue"
        );
    }

    #[tokio::test]
    async fn expand_state_same_url_queues_new_links_and_skips_before_and_non_http() {
        let td = super::super::jobs::tests::TestDaemon::new("crawl-expand-state");
        let crawl = Crawl {
            cx: td.cx.clone(),
            job: 1,
            max_pages: 50,
            persona: None,
            profile: None,
            rps: None,
            hosts: HashSet::from(["t.test".to_owned()]),
            spa: true,
            lim: SpaLimits {
                max_depth: 3,
                max_actions: 10,
                submit_forms: false,
                avoid: Regex::new(DEFAULT_AVOID).unwrap(),
            },
            budget_error: std::sync::Mutex::new(None),
        };
        let before_links = vec![
            Url::parse("https://t.test/old").unwrap(),
            Url::parse("https://other.test/old-oos").unwrap(),
        ];
        let after = kage_browser::spa::PageState {
            url: "https://t.test/app".to_owned(),
            key: "afterkey".to_owned(),
            links: vec![
                Url::parse("https://t.test/old").unwrap(),
                Url::parse("https://other.test/old-oos").unwrap(),
                Url::parse("https://t.test/revealed").unwrap(),
                Url::parse("https://other.test/new-oos").unwrap(),
                Url::parse("ftp://t.test/file").unwrap(),
                Url::parse("mailto:a@b.test").unwrap(),
            ],
            actions: Vec::new(),
        };
        let mut f = SpaFrontier::default();
        let mut seen = HashSet::new();
        let allowed = |u: &Url| crawl.allowed(u);
        let oos = f.expand(
            &after,
            "https://t.test/app",
            &[],
            0,
            true,
            &before_links,
            &crawl.lim,
            &allowed,
            &mut seen,
            url_shape,
            skipped_ext,
        );
        assert_eq!(
            f.work,
            vec![Work::Page {
                url: "https://t.test/revealed".to_owned(),
                depth: 1
            }]
        );
        assert_eq!(oos, 1, "only new-oos counted; old-oos and non-http skipped");
    }
}

//! The site map of recorded traffic: hosts, path directories and endpoints (URL templates), whole
//! or one level at a time. Every count is read from `idx_ex_map`, which holds all a node shows but
//! the parameter names, so no reading of a map visits the exchanges themselves.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use kage_query::url::{contains_ci, path_query};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, Row, ToSql, params_from_iter};
use url::form_urlencoded;

use super::Traffic;
use super::agent::IN_SCOPE_SQL;
use super::query::{
    HOST_IN_SQL, NOT_PROBE_SQL, TAG_OR_HOST_SQL, TAG_PREFIX_SQL, UNTAGGED_SQL, escape_like,
    tag_prefix_args,
};
use super::sqlite_pool::{DbError, row_string};
use super::views::{ScopeFilter, SiteMap, SiteMapNode, SiteMapQuery};
use crate::error::{Error, Result};

/// Exchange rows a whole site map reads at most.
const MAX_ROWS: usize = 100_000;
/// Hosts a map lists as hidden by the scope view.
const HIDDEN_HOSTS: i64 = 50;
/// Query parameter names kept per endpoint.
const MAX_PARAMS: usize = 50;
/// The newest exchanges of an endpoint whose parameter names one level of the map shows.
const PARAM_ROWS: i64 = 1000;
/// Nodes one level of the map returns at most.
const MAX_CHILDREN: usize = 10_000;

/// The exchanges a map counts, as a condition on `exchanges` and its arguments.
struct Shown {
    /// Without the scope view.
    base: String,
    /// The scope view's condition; `None` when it hides nothing.
    scope: Option<String>,
    args: Vec<Box<dyn ToSql>>,
}

impl Shown {
    fn sql(&self) -> String {
        match &self.scope {
            Some(scope) => format!("{} AND {scope}", self.base),
            None => self.base.clone(),
        }
    }

    /// The arguments of [`Self::sql`], then `more`.
    fn args<'a>(&'a self, more: &[&'a dyn ToSql]) -> Vec<&'a dyn ToSql> {
        let own = self.args.iter().map(Box::as_ref);
        own.chain(more.iter().copied()).collect()
    }
}

/// What a map shows of a group of exchanges.
#[derive(Debug, Default, Clone)]
struct Tally {
    count: i64,
    last_ts: i64,
    /// The source tag of the newest exchange.
    last_tag: String,
    methods: BTreeSet<String>,
    statuses: BTreeSet<i32>,
}

/// An endpoint with its tally.
struct Endpoint {
    host: String,
    template: String,
    tally: Tally,
}

/// Where a template sits below its host: the directories above it, then its endpoint.
struct Place<'t> {
    template: &'t str,
    segments: Vec<&'t str>,
}

impl<'t> Place<'t> {
    fn new(template: &'t str) -> Self {
        let template = if template.is_empty() { "/" } else { template };
        Self {
            template,
            segments: segments(template),
        }
    }

    /// The level of the endpoint, which is the number of directories above it.
    fn endpoint(&self) -> usize {
        self.segments.len().saturating_sub(1)
    }

    /// The path of the directory at `level`: `/a/b/` at 1.
    fn dir(&self, level: usize) -> String {
        let mut path = String::from("/");
        for segment in &self.segments[..=level] {
            path.push_str(segment);
            path.push('/');
        }
        path
    }

    /// The path a node at `level` shows.
    fn path(&self, level: usize) -> String {
        if level < self.endpoint() {
            self.dir(level)
        } else {
            self.template.to_owned()
        }
    }

    /// The node at `level` of `host`, without its counts.
    fn node(&self, host: &str, level: usize) -> SiteMapNode {
        let path = self.path(level);
        let parent = match level.checked_sub(1) {
            Some(above) => format!("{host}{}", self.dir(above)),
            None => host.to_owned(),
        };
        let slashed = self.template.ends_with('/');
        let is_dir = level < self.endpoint();
        let label = match self.segments.get(level) {
            Some(segment) if is_dir || slashed => format!("{segment}/"),
            Some(segment) => (*segment).to_owned(),
            None => "/".to_owned(),
        };
        // An endpoint ending in '/' would share its key with the directory of that path.
        let mark = if !is_dir && slashed && self.template.len() > 1 {
            "#"
        } else {
            ""
        };
        SiteMapNode {
            key: format!("{host}{path}{mark}"),
            parent,
            label,
            kind: if is_dir { "dir" } else { "endpoint" },
            host: host.to_owned(),
            path,
            ..SiteMapNode::default()
        }
    }
}

fn segments(path: &str) -> Vec<&str> {
    path.split('/').filter(|s| !s.is_empty()).collect()
}

fn host_node(host: &str) -> SiteMapNode {
    SiteMapNode {
        key: host.to_owned(),
        label: host.to_owned(),
        kind: "host",
        host: host.to_owned(),
        ..SiteMapNode::default()
    }
}

/// Counts `t` under `node`; an endpoint also shows its methods, statuses and newest tag.
fn count(node: &mut SiteMapNode, t: &Tally) {
    node.count += t.count;
    let newest = t.last_ts >= node.last_ts;
    node.last_ts = node.last_ts.max(t.last_ts);
    if node.kind == "endpoint" {
        if newest {
            node.last_tag.clone_from(&t.last_tag);
        }
        node.methods = t.methods.iter().cloned().collect();
        node.statuses = t.statuses.iter().copied().collect();
    }
}

/// Adds the parameter names of `url` to `names`, up to [`MAX_PARAMS`].
fn add_params(names: &mut BTreeSet<String>, url: &str) {
    for (name, _) in form_urlencoded::parse(path_query(url).1.as_bytes()) {
        if names.len() >= MAX_PARAMS {
            return;
        }
        if !names.contains(&*name) {
            names.insert(name.into_owned());
        }
    }
}

/// The nodes of a map, grouped by host and ordered by key.
#[derive(Default)]
struct Nodes(BTreeMap<(String, String), SiteMapNode>);

impl Nodes {
    fn count(&mut self, node: SiteMapNode, t: &Tally) {
        let node = match self.0.entry((node.host.clone(), node.key.clone())) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => e.insert(node),
        };
        count(node, t);
    }

    fn into_vec(self) -> Vec<SiteMapNode> {
        self.0.into_values().collect()
    }
}

/// The endpoints of the rows `(host, url_template, ts, method, status, tag)` of `sql`, which orders
/// them by the first two, one by one; returns the number of rows read.
fn each_endpoint(
    c: &Connection,
    sql: &str,
    args: &[&dyn ToSql],
    mut each: impl FnMut(Endpoint) -> Result<(), DbError>,
) -> Result<usize, DbError> {
    let text = |r: &Row<'_>, i: usize, s: &str| -> rusqlite::Result<bool> {
        Ok(match r.get_ref(i)? {
            ValueRef::Text(b) => b == s.as_bytes(),
            _ => s.is_empty(),
        })
    };
    let mut stmt = c.prepare_cached(sql)?;
    let mut rows = stmt.query(args)?;
    let mut cur: Option<Endpoint> = None;
    let mut read = 0;
    while let Some(r) = rows.next()? {
        read += 1;
        let same = match &cur {
            Some(e) => text(r, 1, &e.template)? && text(r, 0, &e.host)?,
            None => false,
        };
        if !same {
            let next = Endpoint {
                host: row_string(r, 0)?,
                template: row_string(r, 1)?,
                tally: Tally::default(),
            };
            if let Some(done) = cur.replace(next) {
                each(done)?;
            }
        }
        let Some(Endpoint { tally, .. }) = &mut cur else {
            continue;
        };
        tally.count += 1;
        let ts = r.get::<_, Option<i64>>(2)?.unwrap_or(0);
        if ts >= tally.last_ts {
            tally.last_ts = ts;
            let tag = match r.get_ref(5)? {
                ValueRef::Text(b) => std::str::from_utf8(b).unwrap_or_default(),
                _ => "",
            };
            if tally.last_tag != tag {
                tag.clone_into(&mut tally.last_tag);
            }
        }
        let method = match r.get_ref(3)? {
            ValueRef::Text(b) => std::str::from_utf8(b).unwrap_or_default(),
            _ => "",
        };
        if !tally.methods.contains(method) {
            tally.methods.insert(method.to_uppercase());
        }
        let status = r.get::<_, Option<i32>>(4)?.unwrap_or(0);
        tally.statuses.insert(status);
    }
    if let Some(done) = cur {
        each(done)?;
    }
    Ok(read)
}

/// The template prefixes of the directory `dir` (its segments) of `host`: `/a/b/`, and one more
/// for every place where a recorded path repeats a slash (`/a//b/`) or has none in front.
fn dir_prefixes(c: &Connection, host: &str, dir: &[&str]) -> Result<Vec<String>, DbError> {
    let mut used = c.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM exchanges WHERE host=? AND url_template>=? AND url_template<?)",
    )?;
    let mut starts = with_more_slashes(&mut used, host, "/".to_owned())?;
    starts.push(String::new());
    for (i, segment) in dir.iter().enumerate() {
        let mut next = Vec::new();
        for start in &starts {
            let prefix = format!("{start}{segment}/");
            if i + 1 == dir.len() {
                next.push(prefix);
            } else {
                next.extend(with_more_slashes(&mut used, host, prefix)?);
            }
        }
        starts = next;
    }
    Ok(starts)
}

/// `prefix`, which ends in a slash, and those with further slashes that templates start with.
fn with_more_slashes(
    used: &mut rusqlite::CachedStatement<'_>,
    host: &str,
    prefix: String,
) -> Result<Vec<String>, DbError> {
    let mut all = vec![prefix];
    while let Some(last) = all.last() {
        let more = format!("{last}/");
        if !used.query_row((host, &more, after_dir(&more)), |r| r.get(0))? {
            break;
        }
        all.push(more);
    }
    Ok(all)
}

/// The end of the range of the strings that start with `prefix`, which ends in a slash: `0`
/// comes after `/`.
fn after_dir(prefix: &str) -> String {
    format!("{}0", prefix.strip_suffix('/').unwrap_or(prefix))
}

const ENDPOINT_COLS: &str = "host,url_template,ts,method,status,tag";

impl Traffic {
    /// The exchanges `q` selects for a map. `of_one_host`: the statements name the host, so its
    /// rows are looked at one by one.
    fn shown(&self, q: &SiteMapQuery, of_one_host: bool) -> Result<Shown> {
        self.flush();
        // The per-exchange scope index (recorded scheme and port included) decides the view.
        self.scope_sync()?;
        let mut base = String::from(NOT_PROBE_SQL);
        let mut args: Vec<Box<dyn ToSql>> = Vec::new();
        let h = q.host.trim();
        if !h.is_empty() {
            base.push_str(" AND host LIKE ? ESCAPE '\\'");
            args.push(Box::new(format!("%{}%", escape_like(h))));
        }
        if !q.hosts.is_empty() {
            let named: HashSet<String> = q
                .hosts
                .iter()
                .map(|x| x.trim().to_ascii_lowercase())
                .collect();
            let stored = self.stored_hosts(|h| named.contains(&h.to_ascii_lowercase()))?;
            base.push_str(" AND ");
            base.push_str(HOST_IN_SQL);
            args.push(Box::new(serde_json::Value::from(stored).to_string()));
        }
        if !q.tag_prefix.is_empty() {
            base.push_str(" AND ");
            base.push_str(TAG_PREFIX_SQL);
            args.extend(tag_prefix_args(&q.tag_prefix));
        }
        if q.untagged {
            base.push_str(" AND ");
            base.push_str(UNTAGGED_SQL);
        }
        if let Some(any) = &q.any_of {
            base.push_str(" AND ");
            if !of_one_host && self.few_rows(any)? {
                let (senders, picked) = self.senders_where("", false, Some(any))?;
                base.push_str(&senders);
                args.extend(picked);
            } else {
                base.push_str(TAG_OR_HOST_SQL);
                args.extend(self.tag_or_host_args(any)?);
            }
        }
        let scope = match q.scope {
            ScopeFilter::In if self.scope_active() => Some(IN_SCOPE_SQL.to_owned()),
            ScopeFilter::Out if self.scope_active() => Some(format!("NOT {IN_SCOPE_SQL}")),
            _ => None,
        };
        Ok(Shown { base, scope, args })
    }

    /// The hosts with exchanges `shown` selects but for the scope view, none of which that shows.
    fn hidden_hosts(&self, shown: &Shown) -> Result<Vec<String>> {
        let Some(scope) = &shown.scope else {
            return Ok(Vec::new());
        };
        let sql = format!(
            "SELECT host FROM exchanges WHERE {} GROUP BY host HAVING SUM(CASE WHEN {scope} THEN 1 ELSE 0 END)=0 ORDER BY host LIMIT {HIDDEN_HOSTS}",
            shown.base
        );
        Ok(self.db.with_conn(|c| {
            let mut stmt = c.prepare(&sql)?;
            stmt.query_map(shown.args(&[]).as_slice(), |r| row_string(r, 0))?
                .collect::<rusqlite::Result<_>>()
                .map_err(DbError::from)
        })?)
    }

    /// The hosts the site map of the exchanges whose source tag starts with `tag_prefix` holds,
    /// sorted.
    pub fn sitemap_hosts(&self, tag_prefix: &str) -> Result<Vec<String>> {
        self.flush();
        let args = tag_prefix_args(tag_prefix);
        let refs: Vec<&dyn ToSql> = args.iter().map(Box::as_ref).collect();
        self.db
            .with_conn(|c| {
                let mut stmt = c.prepare_cached(&format!(
                    "SELECT DISTINCT host FROM exchanges WHERE {TAG_PREFIX_SQL} AND {NOT_PROBE_SQL} ORDER BY host"
                ))?;
                stmt.query_map(refs.as_slice(), |r| row_string(r, 0))?
                    .collect::<rusqlite::Result<_>>()
                    .map_err(DbError::from)
            })
            .map_err(Error::from)
    }

    /// Builds the site map of recorded traffic: hosts, path directories and endpoints (URL
    /// templates) with their methods, statuses, query parameter names and counts. Intruder and
    /// authorization-matrix probes are left out. [`Traffic::sitemap_children`] reads a level of
    /// it at a time.
    pub fn sitemap(&self, q: &SiteMapQuery) -> Result<SiteMap> {
        if q.match_none {
            return Ok(SiteMap::default());
        }
        let shown = self.shown(q, false)?;
        let mut nodes = Nodes::default();
        // The key of the endpoint of each template, by host.
        let mut endpoints: HashMap<String, HashMap<String, String>> = HashMap::new();
        let rows = self.db.with_conn(|c| {
            let sql = shown.sql();
            let args = shown.args(&[]);
            let rows = each_endpoint(
                c,
                &format!(
                    "SELECT {ENDPOINT_COLS} FROM exchanges WHERE {sql} ORDER BY host,url_template LIMIT {MAX_ROWS}"
                ),
                &args,
                |e| {
                    let place = Place::new(&e.template);
                    nodes.count(host_node(&e.host), &e.tally);
                    for level in 0..place.endpoint() {
                        nodes.count(place.node(&e.host, level), &e.tally);
                    }
                    let node = place.node(&e.host, place.endpoint());
                    let key = node.key.clone();
                    nodes.count(node, &e.tally);
                    endpoints.entry(e.host).or_default().insert(e.template, key);
                    Ok(())
                },
            )?;
            let mut names: HashMap<&str, BTreeSet<String>> = HashMap::new();
            let mut stmt = c.prepare(&format!(
                "SELECT host,url_template,url FROM exchanges WHERE {sql} AND url LIKE '%?%'"
            ))?;
            let mut found = stmt.query(args.as_slice())?;
            while let Some(r) = found.next()? {
                let key = endpoints
                    .get(&row_string(r, 0)?)
                    .and_then(|of_host| Some((of_host, row_string(r, 1).ok()?)))
                    .and_then(|(of_host, template)| of_host.get(&template));
                if let Some(key) = key {
                    add_params(names.entry(key).or_default(), &row_string(r, 2)?);
                }
            }
            for node in nodes.0.values_mut() {
                if node.kind == "endpoint"
                    && let Some(found) = names.remove(node.key.as_str())
                {
                    node.params = found.into_iter().collect();
                }
            }
            Ok(rows)
        })?;
        Ok(SiteMap {
            nodes: nodes.into_vec(),
            truncated: rows >= MAX_ROWS,
            hidden_hosts: self.hidden_hosts(&shown)?,
        })
    }

    /// One level of [`Traffic::sitemap`]: the nodes directly below the node with the key
    /// `parent`, or the hosts for `""`. The counts are those of the whole map, without its row
    /// cap; the parameter names are those of the newest `PARAM_ROWS` exchanges of an endpoint.
    /// At most `MAX_CHILDREN` nodes; only the hosts come with `hidden_hosts`.
    pub fn sitemap_children(&self, q: &SiteMapQuery, parent: &str) -> Result<SiteMap> {
        if q.match_none {
            return Ok(SiteMap::default());
        }
        let (host, path) = parent
            .find('/')
            .map_or((parent, ""), |i| parent.split_at(i));
        let dir = segments(path);
        // An endpoint has nothing below it; the one of `/` has the key `host/`.
        if !path.is_empty() && (dir.is_empty() || !path.ends_with('/')) {
            return Ok(SiteMap::default());
        }
        let shown = self.shown(q, !host.is_empty())?;
        let sql = shown.sql();
        if host.is_empty() {
            let nodes = self.db.with_conn(|c| {
                let mut stmt = c.prepare_cached(&format!(
                    "SELECT host,COUNT(*),COALESCE(MAX(ts),0) FROM exchanges WHERE {sql} GROUP BY host ORDER BY host LIMIT {}",
                    MAX_CHILDREN + 1
                ))?;
                stmt.query_map(shown.args(&[]).as_slice(), |r| {
                    Ok(SiteMapNode {
                        count: r.get(1)?,
                        last_ts: r.get(2)?,
                        ..host_node(&row_string(r, 0)?)
                    })
                })?
                .collect::<rusqlite::Result<_>>()
                .map_err(DbError::from)
            })?;
            return Ok(SiteMap {
                hidden_hosts: self.hidden_hosts(&shown)?,
                ..level(nodes)
            });
        }
        let nodes = self.db.with_conn(|c| {
            let mut nodes = Nodes::default();
            let mut take = |e: Endpoint| {
                let place = Place::new(&e.template);
                if place.segments.starts_with(&dir) && place.endpoint() >= dir.len() {
                    nodes.count(place.node(host, dir.len()), &e.tally);
                }
                Ok(())
            };
            if dir.is_empty() {
                let sql = format!(
                    "SELECT {ENDPOINT_COLS} FROM exchanges WHERE {sql} AND host=? ORDER BY host,url_template"
                );
                each_endpoint(c, &sql, &shown.args(&[&host]), &mut take)?;
            } else {
                let sql = format!(
                    "SELECT {ENDPOINT_COLS} FROM exchanges WHERE {sql} AND host=? AND url_template>=? AND url_template<? ORDER BY host,url_template"
                );
                for prefix in dir_prefixes(c, host, &dir)? {
                    let end = after_dir(&prefix);
                    each_endpoint(c, &sql, &shown.args(&[&host, &prefix, &end]), &mut take)?;
                }
            }
            let mut nodes = nodes.into_vec();
            read_params(c, &shown, nodes.iter_mut().take(MAX_CHILDREN))?;
            Ok(nodes)
        })?;
        Ok(level(nodes))
    }

    /// The nodes of [`Traffic::sitemap`] whose host and path, or one of whose parameter names,
    /// contain `word` (ignoring ASCII case), with the nodes above them. Of a branch only the
    /// topmost matching node is given: [`Traffic::sitemap_children`] reads what is below it. The
    /// second value holds the keys of the matching nodes, at most `limit`; with more the map is
    /// `truncated`.
    pub fn sitemap_search(
        &self,
        q: &SiteMapQuery,
        word: &str,
        limit: usize,
    ) -> Result<(SiteMap, HashSet<String>)> {
        let word = word.trim();
        if q.match_none || word.is_empty() {
            return Ok((SiteMap::default(), HashSet::new()));
        }
        let shown = self.shown(q, false)?;
        let of_one_host = self.shown(q, true)?;
        let sql = shown.sql();
        let mut out = Nodes::default();
        let mut hits: HashSet<String> = HashSet::new();
        let mut truncated = false;
        self.db.with_conn(|c| {
            let by_param = endpoints_with_param(c, &shown, word)?;
            // The endpoints of the host being read.
            let mut of_host: Vec<Endpoint> = Vec::new();
            let mut finish = |of_host: &mut Vec<Endpoint>| {
                let host = of_host.first().map(|e| e.host.clone()).unwrap_or_default();
                let room = limit.saturating_sub(hits.len());
                let (nodes, found, cut) = search_host(&host, of_host, word, &by_param, room);
                out.0.extend(nodes.0);
                hits.extend(found);
                truncated |= cut;
                of_host.clear();
            };
            each_endpoint(
                c,
                &format!(
                    "SELECT {ENDPOINT_COLS} FROM exchanges WHERE {sql} ORDER BY host,url_template"
                ),
                &shown.args(&[]),
                |e| {
                    if of_host.first().is_some_and(|first| first.host != e.host) {
                        finish(&mut of_host);
                    }
                    of_host.push(e);
                    Ok(())
                },
            )?;
            finish(&mut of_host);
            read_params(c, &of_one_host, out.0.values_mut())
        })?;
        let map = SiteMap {
            nodes: out.into_vec(),
            truncated,
            hidden_hosts: Vec::new(),
        };
        Ok((map, hits))
    }

    /// The names of all recorded hosts, sorted. One index seek per host, however many exchanges
    /// each has.
    pub fn recorded_hosts(&self) -> Result<Vec<String>> {
        self.flush();
        Ok(self.stored_hosts(|_| true)?)
    }

    /// The recorded hosts `keep` accepts, sorted, as [`Traffic::recorded_hosts`] reads them.
    pub(crate) fn stored_hosts(&self, keep: impl Fn(&str) -> bool) -> Result<Vec<String>, DbError> {
        self.db.with_conn(|c| {
            let mut stmt = c.prepare_cached(
                "WITH RECURSIVE h(host) AS (SELECT MIN(host) FROM exchanges UNION ALL SELECT (SELECT MIN(e.host) FROM exchanges e WHERE e.host>h.host) FROM h WHERE h.host IS NOT NULL) SELECT host FROM h WHERE host IS NOT NULL",
            )?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                let host = row_string(r, 0)?;
                if keep(&host) {
                    out.push(host);
                }
            }
            Ok(out)
        })
    }
}

/// `nodes`, of which one more than [`MAX_CHILDREN`] may have been read, as a level of the map.
fn level(mut nodes: Vec<SiteMapNode>) -> SiteMap {
    let truncated = nodes.len() > MAX_CHILDREN;
    nodes.truncate(MAX_CHILDREN);
    SiteMap {
        nodes,
        truncated,
        hidden_hosts: Vec::new(),
    }
}

/// Fills in the parameter names of the endpoints among `nodes`; `shown` is that of one host.
fn read_params<'n>(
    c: &Connection,
    shown: &Shown,
    nodes: impl Iterator<Item = &'n mut SiteMapNode>,
) -> Result<(), DbError> {
    let mut stmt = c.prepare_cached(&format!(
        "SELECT url FROM exchanges WHERE {} AND host=? AND url_template=? ORDER BY ts DESC LIMIT {PARAM_ROWS}",
        shown.sql()
    ))?;
    for node in nodes.filter(|n| n.kind == "endpoint") {
        let mut names = BTreeSet::new();
        // A request without a target has an empty template and stands under `/`. One template at
        // a time: for two SQLite sorts all rows of the host.
        let templates = [Some(node.path.as_str()), (node.path == "/").then_some("")];
        for template in templates.into_iter().flatten() {
            let args = shown.args(&[&node.host, &template]);
            let mut rows = stmt.query(params_from_iter(args))?;
            while let Some(r) = rows.next()? {
                add_params(&mut names, &row_string(r, 0)?);
            }
        }
        node.params = names.into_iter().collect();
    }
    Ok(())
}

/// The `(host, template)` of the endpoints with a parameter whose name contains `word`.
fn endpoints_with_param(
    c: &Connection,
    shown: &Shown,
    word: &str,
) -> Result<HashMap<String, HashSet<String>>, DbError> {
    // A word without characters that a URL encodes stands in the URL as it is.
    let plain = word
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    let like = if plain {
        format!("%?%{}%", escape_like(word))
    } else {
        "%?%".to_owned()
    };
    let mut stmt = c.prepare_cached(&format!(
        "SELECT host,url_template,url FROM exchanges WHERE {} AND url LIKE ? ESCAPE '\\'",
        shown.sql()
    ))?;
    let mut rows = stmt.query(shown.args(&[&like]).as_slice())?;
    let mut out: HashMap<String, HashSet<String>> = HashMap::new();
    while let Some(r) = rows.next()? {
        let url = row_string(r, 2)?;
        let mut names = form_urlencoded::parse(path_query(&url).1.as_bytes());
        if names.any(|(name, _)| contains_ci(&name, word)) {
            out.entry(row_string(r, 0)?)
                .or_default()
                .insert(row_string(r, 1)?);
        }
    }
    Ok(out)
}

/// What [`Traffic::sitemap_search`] gives of one host, whose endpoints are `endpoints`: the
/// nodes, the keys of the matching ones (at most `room`), and whether there are more.
fn search_host(
    host: &str,
    endpoints: &[Endpoint],
    word: &str,
    by_param: &HashMap<String, HashSet<String>>,
    room: usize,
) -> (Nodes, HashSet<String>, bool) {
    let mut nodes = Nodes::default();
    let mut hits: HashSet<String> = HashSet::new();
    if endpoints.is_empty() {
        return (nodes, hits, false);
    }
    if contains_ci(host, word) {
        if room == 0 {
            return (nodes, hits, true);
        }
        for e in endpoints {
            nodes.count(host_node(host), &e.tally);
        }
        hits.insert(host.to_owned());
        return (nodes, hits, false);
    }
    let by_param = by_param.get(host);
    let mut above: HashSet<String> = HashSet::new();
    let mut cut = false;
    let mut whole = host.to_owned();
    for e in endpoints {
        let by_param = by_param.is_some_and(|templates| templates.contains(&e.template));
        // What a directory above it shows is the start of what the endpoint shows, unless the
        // template repeats a slash or has none in front.
        whole.truncate(host.len());
        whole.push_str(&e.template);
        let plain = e.template.starts_with('/') && !e.template.contains("//");
        if plain && !by_param && !contains_ci(&whole, word) {
            continue;
        }
        let place = Place::new(&e.template);
        let matches = |level: usize| {
            contains_ci(&format!("{host}{}", place.path(level)), word)
                || by_param && level == place.endpoint()
        };
        let Some(hit) = (0..=place.endpoint()).find(|&level| matches(level)) else {
            continue;
        };
        let key = place.node(host, hit).key;
        if !hits.contains(&key) {
            if hits.len() >= room {
                cut = true;
                break;
            }
            above.extend((0..hit).map(|level| place.node(host, level).key));
            hits.insert(key);
        }
    }
    if hits.is_empty() {
        return (nodes, hits, cut);
    }
    // The nodes to give count everything below them, matching or not.
    for e in endpoints {
        let place = Place::new(&e.template);
        nodes.count(host_node(host), &e.tally);
        for level in 0..=place.endpoint() {
            let node = place.node(host, level);
            if hits.contains(&node.key) || above.contains(&node.key) {
                nodes.count(node, &e.tally);
            } else {
                break;
            }
        }
    }
    (nodes, hits, cut)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use super::*;
    use crate::{PageQuery, RawExchange, TrafficOptions};

    struct Store {
        dir: PathBuf,
        tr: Arc<Traffic>,
    }

    impl Store {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("kage-map-{name}-{}", uuid::Uuid::new_v4()));
            let tr = Traffic::open(&dir, TrafficOptions::new("")).expect("open");
            Self { dir, tr }
        }

        fn record(&self, method: &str, url: &str, status: i32, tag: &str, origin: &str) {
            self.tr
                .record_raw(RawExchange {
                    method: method.into(),
                    url: url.into(),
                    status,
                    tag: tag.into(),
                    origin: origin.into(),
                    ..RawExchange::default()
                })
                .expect("record");
        }

        /// Paths of every shape the tree places apart, two tasks and a probe.
        fn filled(name: &str) -> Self {
            let s = Self::new(name);
            for (i, url) in [
                "https://a.test/",
                "https://a.test/?lang=en",
                "https://a.test/api/users/1?expand=roles",
                "https://a.test/api/users/2?page=1&expand=x",
                "https://a.test/api/users/",
                "https://a.test/api/users",
                "https://a.test/api//users/list",
                "https://a.test//api/users/twice",
                "https://a.test///x",
                "https://a.test/api/orders/7/items.json",
                "https://a.test/apix/other",
                "https://a.test/login",
                "https://api.b.test/v1/checkout/start?cart_id=3",
                "https://b.test/checkout",
                "https://b.test/shop/checkout/pay",
                "https://b.test/shop/list?Checkout=1",
                "https://b.test/shop/list?filter%5Bname%5D=1",
                "https://c.test:8443/only",
            ]
            .into_iter()
            .enumerate()
            {
                let tag = if i % 2 == 0 { "t1-w" } else { "t2-w" };
                let method = if i % 3 == 0 { "POST" } else { "GET" };
                s.record(method, url, 200 + i as i32 % 2, tag, "proxy");
            }
            s.record("GET", "https://a.test/api/fuzz", 200, "t1-w", "intruder");
            s
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            let _ = self.tr.close();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// The map of a small sender does not read what all others sent; below a host only that host
    /// is read.
    #[test]
    fn the_map_of_a_sender_does_not_read_every_exchange() {
        let s = Store::filled("plan");
        let q = SiteMapQuery {
            any_of: Some(crate::TagsOrHosts {
                tag_prefixes: vec!["t2-".into()],
                hosts: vec!["c.test:8443".into()],
                not_tag_prefixes: vec!["t1-".into()],
            }),
            ..SiteMapQuery::default()
        };
        for (of_one_host, host) in [(false, ""), (true, " AND host='a.test'")] {
            let shown = s.tr.shown(&q, of_one_host).expect("shown");
            let sql = format!(
                "EXPLAIN QUERY PLAN SELECT host,COUNT(*) FROM exchanges WHERE {}{host} GROUP BY host",
                shown.sql()
            );
            let plan: Vec<String> =
                s.tr.db
                    .with_conn(|c| {
                        let mut stmt = c.prepare(&sql)?;
                        stmt.query_map(shown.args(&[]).as_slice(), |r| r.get(3))?
                            .collect::<rusqlite::Result<_>>()
                            .map_err(DbError::from)
                    })
                    .expect("plan");
            assert!(
                !plan.iter().any(|step| step.starts_with("SCAN exchanges")),
                "{plan:#?}"
            );
        }
    }

    /// Opening every node level by level gives the nodes of the whole map.
    #[test]
    fn levels_add_up_to_the_whole_map() {
        let s = Store::filled("levels");
        for q in [
            SiteMapQuery::default(),
            SiteMapQuery {
                tag_prefix: "t1-".into(),
                ..SiteMapQuery::default()
            },
            SiteMapQuery {
                hosts: vec!["A.test".into(), "gone.test".into()],
                ..SiteMapQuery::default()
            },
            SiteMapQuery {
                host: "b.te".into(),
                ..SiteMapQuery::default()
            },
            SiteMapQuery {
                any_of: Some(crate::TagsOrHosts {
                    tag_prefixes: vec!["t2-".into()],
                    hosts: vec!["A.test".into(), "gone.test".into()],
                    not_tag_prefixes: vec!["t1-".into()],
                }),
                ..SiteMapQuery::default()
            },
        ] {
            let whole = s.tr.sitemap(&q).expect("map");
            assert!(whole.nodes.len() > 3, "{q:?}");
            let mut open = vec![String::new()];
            let mut found = Vec::new();
            while let Some(parent) = open.pop() {
                let below = s.tr.sitemap_children(&q, &parent).expect("children");
                assert!(!below.truncated);
                for node in below.nodes {
                    assert_eq!(node.parent, parent);
                    open.push(node.key.clone());
                    found.push(node);
                }
            }
            found.sort_by(|a, b| (&a.host, &a.key).cmp(&(&b.host, &b.key)));
            assert_eq!(found, whole.nodes, "{q:?}");
        }
        for key in ["gone.test", "a.test/gone/", "a.test/login", "a.test/"] {
            let below = s.tr.sitemap_children(&SiteMapQuery::default(), key);
            assert!(below.expect("children").nodes.is_empty(), "{key}");
        }
    }

    #[test]
    fn a_search_gives_the_topmost_matches_and_what_is_above() {
        let s = Store::filled("search");
        let q = SiteMapQuery::default();
        let whole = s.tr.sitemap(&q).expect("map");
        let find = |word: &str, limit: usize| {
            let (map, hits) = s.tr.sitemap_search(&q, word, limit).expect("search");
            for node in &map.nodes {
                assert!(whole.nodes.contains(node), "{node:?}");
            }
            let shown = |n: &SiteMapNode| {
                let mark = if hits.contains(&n.key) { "*" } else { "" };
                format!("{}{mark}", n.key)
            };
            let nodes: Vec<String> = map.nodes.iter().map(shown).collect();
            (nodes, map.truncated)
        };
        assert_eq!(
            find("CHECKOUT", 100).0,
            [
                "api.b.test",
                "api.b.test/v1/",
                "api.b.test/v1/checkout/*",
                "b.test",
                "b.test/checkout*",
                "b.test/shop/",
                "b.test/shop/checkout/*",
                "b.test/shop/list*",
            ]
        );
        assert_eq!(find("b.test", 100).0, ["api.b.test*", "b.test*"]);
        assert_eq!(find("test/log", 100).0, ["a.test", "a.test/login*"]);
        assert_eq!(
            find("filter[na", 100).0,
            ["b.test", "b.test/shop/", "b.test/shop/list*"]
        );
        assert_eq!(find("fuzz", 100), (vec![], false), "probes stay out");
        assert_eq!(find("nothing", 100), (vec![], false));
        assert_eq!(find(" ", 100), (vec![], false));
        let (nodes, truncated) = find("checkout", 2);
        assert_eq!(nodes.iter().filter(|k| k.ends_with('*')).count(), 2);
        assert!(truncated);
    }

    /// Templates are ruled out by their own text first. That must not lose a node whose shown path
    /// differs from it: a request without a path, or a template that repeats a slash.
    #[test]
    fn a_search_finds_what_the_whole_map_shows() {
        let s = Store::filled("search-whole");
        s.record("GET", "https://d.test", 200, "", "proxy");
        s.record("GET", "https://e.test/one//two/three", 200, "", "proxy");
        let q = SiteMapQuery::default();
        let whole = s.tr.sitemap(&q).expect("map");
        let by_key: HashMap<&str, &SiteMapNode> =
            whole.nodes.iter().map(|n| (n.key.as_str(), n)).collect();
        for word in [
            "d.test/", "one/two/", "//two", "test/", "users/", "//", "page", "e",
        ] {
            let matches = |n: &SiteMapNode| {
                contains_ci(&format!("{}{}", n.host, n.path), word)
                    || n.params.iter().any(|p| contains_ci(p, word))
            };
            let topmost = |n: &&SiteMapNode| {
                let mut above = by_key.get(n.parent.as_str());
                while let Some(node) = above {
                    if matches(node) {
                        return false;
                    }
                    above = by_key.get(node.parent.as_str());
                }
                matches(n)
            };
            let expected: HashSet<String> = whole
                .nodes
                .iter()
                .filter(topmost)
                .map(|n| n.key.clone())
                .collect();
            assert!(!expected.is_empty(), "{word}");
            let (_, hits) = s.tr.sitemap_search(&q, word, 100).expect("search");
            assert_eq!(hits, expected, "{word}");
        }
    }

    /// The newest exchange names its client on the endpoint, whatever order they came in.
    #[test]
    fn an_endpoint_shows_the_tag_of_its_newest_exchange() {
        let s = Store::new("tags");
        s.record("GET", "https://a.test/x/1", 200, "t1-w", "proxy");
        s.record("GET", "https://a.test/x/2", 200, "t2-w", "proxy");
        s.record("GET", "https://b.test/", 200, "", "proxy");
        let ids = |tag: &str| {
            let q = PageQuery {
                tag: tag.into(),
                ..PageQuery::default()
            };
            s.tr.page(&q, 0, 10).expect("page").0[0].id.clone()
        };
        s.tr.db
            .with_conn(|c| {
                c.execute("UPDATE exchanges SET ts=ts+60 WHERE id=?", [ids("t1-w")])
                    .map_err(DbError::from)
            })
            .expect("age");
        let map = s.tr.sitemap(&SiteMapQuery::default()).expect("map");
        let tags: Vec<(&str, &str)> = map
            .nodes
            .iter()
            .map(|n| (n.key.as_str(), n.last_tag.as_str()))
            .collect();
        assert_eq!(
            tags,
            [
                ("a.test", ""),
                ("a.test/x/", ""),
                ("a.test/x/{id}", "t1-w"),
                ("b.test", ""),
                ("b.test/", ""),
            ]
        );
        assert_eq!(s.tr.recorded_hosts().expect("hosts"), ["a.test", "b.test"]);
    }
}

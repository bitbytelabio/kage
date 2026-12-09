// Exposed files and panels (VCS metadata, env files, actuators, status pages, ASP.NET trace and
// ELMAH logs, admin UIs), cloud resource endpoints, and dangling-DNS takeover fingerprints.
fn rules() {
    [
        #{ id: "exposure.file", name: "Sensitive file exposed", severity: "high", confidence: "firm",
           background: "A file that should never be served (VCS metadata, environment files, debug endpoints, server status pages) is publicly readable. It can reveal source code, credentials or internal state.",
           remediation: "Remove the file from the web root or block the path in the server configuration.",
           cwe: [538], references: ["https://cwe.mitre.org/data/definitions/538.html"] },
        #{ id: "exposure.panel", name: "Admin or monitoring interface exposed", severity: "medium", confidence: "firm",
           background: "An administration, monitoring or API documentation interface is reachable. It widens the attack surface and may expose data or actions without strong authentication.",
           remediation: "Restrict the interface to internal networks or put it behind authentication.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html"] },
        #{ id: "exposure.cloud_endpoint", name: "Cloud resource endpoint disclosed", severity: "info", confidence: "firm",
           background: "A response names a cloud storage bucket, database endpoint or resource ARN. Misconfigured cloud resources are often readable or writable once their name is known.",
           remediation: "Check the resource's access policy and avoid exposing internal resource names.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html"] },
        #{ id: "takeover.dangling", name: "Possible subdomain takeover", severity: "high", confidence: "tentative",
           background: "The host answers with a hosting provider's \"no such site\" page. If its DNS still points to that provider, anyone can claim the resource and serve content on this domain.",
           remediation: "Remove the dangling DNS record or reclaim the resource at the provider.",
           cwe: [284], references: ["https://cwe.mitre.org/data/definitions/284.html"] },
    ]
}
fn path_of(url) {
    let u = url;
    let i = u.index_of("#");
    if i >= 0 { u = u.sub_string(0, i); }
    i = u.index_of("?");
    if i >= 0 { u = u.sub_string(0, i); }
    let s = u.index_of("://");
    if s >= 0 {
        let rest = u.sub_string(s + 3);
        let p = rest.index_of("/");
        u = if p >= 0 { rest.sub_string(p) } else { "/" };
    }
    u.to_lower()
}
fn files() {
    [
        #{ name: "Git config", path: `/\.git/config$`, body: `\[core\]`, severity: "high" },
        #{ name: "Git HEAD", path: `/\.git/head$`, body: `^ref: refs/`, severity: "high" },
        #{ name: "Subversion metadata", path: `/\.svn/(?:entries|wc\.db)$`, body: `^(?:[0-9]+\s|SQLite format 3)`, severity: "high" },
        #{ name: "Environment file", path: `/\.env(?:\.[a-z]+)?$`, body: `(?m)^[A-Z][A-Z0-9_]{2,}=`, severity: "high" },
        #{ name: ".DS_Store", path: `/\.ds_store$`, body: `Bud1`, severity: "medium" },
        #{ name: "npm debug log", path: `/npm-debug\.log$`, body: `npm ERR!|[0-9]+ (?:verbose|info) cli`, severity: "low" },
        #{ name: "web.config", path: `/web\.config$`, body: `<configuration`, severity: "medium" },
        #{ name: "GitLab CI config", path: `/\.gitlab-ci\.yml$`, body: `(?m)^(?:stages|script|image):`, severity: "medium" },
        #{ name: "Dockerrun config", path: `/dockerrun\.aws\.json$`, body: `"AWSEBDockerrunVersion"`, severity: "medium" },
        #{ name: "phpinfo()", path: `.`, body: `<title>phpinfo\(\)</title>|<h1 class="p">PHP Version`, severity: "medium" },
        #{ name: "Spring Boot env actuator", path: `/(?:actuator/)?env$`, body: `"propertySources"`, severity: "high" },
        #{ name: "Spring Boot heapdump", path: `/(?:actuator/)?heapdump$`, body: `^JAVA PROFILE`, severity: "high" },
        #{ name: "Spring Boot actuator index", path: `/actuator/?$`, body: `"_links"`, severity: "low" },
        #{ name: "Go pprof", path: `/debug/pprof/?$`, body: `Types of profiles available`, severity: "medium" },
        #{ name: "Laravel Telescope", path: `/telescope`, body: `<title>Telescope`, severity: "medium" },
        #{ name: "Apache server-status", path: `/server-status$`, body: `Apache Server Status for`, severity: "medium" },
        #{ name: "Apache server-info", path: `/server-info$`, body: `Apache Server Information`, severity: "medium" },
        #{ name: "WordPress readme", path: `/readme\.html$`, body: `WordPress`, severity: "info" },
        #{ name: "ASP.NET trace.axd", path: `/trace\.axd$`, body: `(?i)Application Trace|Requests to this Application`, severity: "high" },
        #{ name: "ELMAH error log", path: `/elmah\.axd$`, body: `(?i)Error log for |ELMAH`, severity: "high" },
    ]
}
fn panels() {
    [
        #{ name: "Prometheus server", body: `<title>Prometheus Time Series Collection and Processing Server</title>`, severity: "medium" },
        #{ name: "Prometheus metrics", body: `(?m)^# TYPE (?:process_cpu_seconds_total|go_goroutines|go_gc_duration_seconds) `, severity: "low" },
        #{ name: "Swagger UI", body: `<title>Swagger UI</title>`, severity: "info" },
        #{ name: "OpenAPI document", body: `^\s*\{\s*"(?:swagger|openapi)"\s*:\s*"[23]\.`, severity: "info" },
        #{ name: "Jenkins dashboard", body: `<title>Dashboard \[Jenkins\]</title>`, severity: "info" },
        #{ name: "phpMyAdmin", body: `<title>phpMyAdmin`, severity: "info" },
        #{ name: "Elasticsearch", body: `"tagline"\s*:\s*"You Know, for Search"`, severity: "low" },
        #{ name: "SimpleSAMLphp", body: `SimpleSAMLphp installation page`, severity: "low" },
        #{ name: "ASP.NET page tracing", body: `<div id="__asptrace">`, severity: "medium" },
    ]
}
fn takeovers() {
    [
        #{ service: "AWS S3", body: "<Code>NoSuchBucket</Code>" },
        #{ service: "GitHub Pages", body: "There isn't a GitHub Pages site here." },
        #{ service: "Heroku", body: "herokucdn.com/error-pages/no-such-app.html" },
        #{ service: "Shopify", body: "Sorry, this shop is currently unavailable." },
        #{ service: "Fastly", body: "Fastly error: unknown domain:" },
        #{ service: "Pantheon", body: "The gods are wise, but do not know of the site which you seek." },
        #{ service: "Tumblr", body: "Whatever you were looking for doesn't currently exist at this address." },
        #{ service: "Zendesk", body: "Help Center Closed" },
        #{ service: "Netlify", body: "Not Found - Request ID:" },
    ]
}
fn scan(ex) {
    let out = [];
    let body = ex.resp_body;
    if ex.status == 200 && body != "" {
        let path = path_of(ex.url);
        for f in files() {
            if !regex_is_match(f.path, path) { continue; }
            let m = regex_find(f.body, body);
            if type_of(m) == "string" {
                out.push(#{ rule: "exposure.file", severity: f.severity, title: f.name + " exposed", evidence: ex.url, dedup_key: f.name, marker: m });
            }
        }
        for p in panels() {
            let m = regex_find(p.body, body);
            if type_of(m) == "string" {
                out.push(#{ rule: "exposure.panel", severity: p.severity, title: p.name + " exposed", evidence: ex.url, dedup_key: p.name, marker: m });
            }
        }
    }
    let found = [];
    let n = 0;
    for m in regex_find_all(`\b[a-z0-9-]+\.firebaseio\.com\b|\b[a-z0-9.-]+\.s3[.-](?:[a-z0-9-]+\.)?amazonaws\.com\b|\bs3://[a-z0-9.-]{3,63}\b|\b[a-z0-9]{3,24}\.blob\.core\.windows\.net\b|\bstorage\.googleapis\.com/[a-z0-9._-]{3,63}\b|\b[a-z0-9.-]+\.rds\.amazonaws\.com\b|\b[a-z0-9.-]+\.(?:cache|elb)\.amazonaws\.com\b|\barn:aws:[a-z0-9-]+:[a-z0-9-]*:[0-9]{12}:[A-Za-z0-9/_+=.@:-]+`, body) {
        n += 1;
        if n > 200 || found.len() >= 10 { break; }
        if ex.host != "" && m.contains(ex.host) { continue; }
        if !found.contains(m) { found.push(m); }
    }
    for m in found {
        out.push(#{ rule: "exposure.cloud_endpoint", severity: "info", title: "Cloud endpoint " + m + " in a response", evidence: m, dedup_key: m, marker: m });
    }
    for t in takeovers() {
        if body.contains(t.body) {
            out.push(#{ rule: "takeover.dangling", severity: "high", title: "Possible " + t.service + " subdomain takeover", evidence: t.body, dedup_key: t.service, marker: t.body });
        }
    }
    out
}

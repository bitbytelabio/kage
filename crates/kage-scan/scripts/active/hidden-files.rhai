// Exposed files and panels (CWE-527/538/321/215/200/942/530): repository metadata, configs,
// keys, debug pages, actuator endpoints, API docs, admin panels, backups and cross-domain
// policies under the web root. One request per entry, compared with a random sibling so a
// catch-all page cannot pass.

fn remediation(rule) {
    if rule == "exposed-key" {
        "Remove private keys from the web root, rotate the exposed key, and keep secrets outside the deployment tree."
    } else if rule == "exposed-backup" {
        "Remove backups and database dumps from the web root and deploy only built artifacts."
    } else if rule == "exposed-vcs" || rule == "exposed-config" {
        "Remove version-control and configuration files from the web root, deny dot-files in the web server, and rotate any credentials they hold."
    } else if rule == "exposed-debug" || rule == "exposed-actuator" || rule == "exposed-panel" {
        "Disable debug pages, actuator endpoints and admin panels in production, or require authentication and network restrictions."
    } else if rule == "crossdomain-wildcard" {
        "List the trusted domains in the cross-domain policy instead of a wildcard."
    } else {
        "Confirm the documentation and API endpoints are meant to be public; otherwise require authentication."
    }
}

fn detail(rule, path) {
    "The server returned " + path + ", which should not be reachable from the internet: it discloses internals or gives access the deployment did not intend."
}

// `[path, body regex, content-type condition, rule, severity, cwe, title]` (`HOST` substituted).
fn entries(host) {
    let key = "-----BEGIN [A-Z ]*PRIVATE KEY-----";
    let phpinfo = "<title>phpinfo\\(\\)</title>|<h1 class=\"p\">PHP Version";
    let swagger = "(?i)swagger-ui|<title>Swagger UI</title>";
    let openapi = "^\\s*\\{\\s*\"(?:swagger|openapi)\"\\s*:";
    let typename = "\"__typename\"\\s*:\\s*\"";
    let sql = "(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump";
    [
        ["/.git/config", "\\[core\\]", "", "exposed-vcs", "high", "527", "Git repository metadata exposed (/.git/config)"],
        ["/.env", "(?m)^[A-Z][A-Z0-9_]{2,}=", "!html", "exposed-config", "high", "538", "Environment file exposed (/.env)"],
        ["/actuator/env", "\"propertySources\"|\"activeProfiles\"", "", "exposed-actuator", "high", "215", "Spring Boot environment exposed (/actuator/env)"],
        ["/actuator/heapdump", "JAVA PROFILE", "", "exposed-actuator", "high", "215", "Spring Boot heap dump exposed (/actuator/heapdump)"],
        ["/.git/HEAD", "^ref: refs/", "", "exposed-vcs", "high", "527", "Git repository metadata exposed (/.git/HEAD)"],
        ["/.svn/wc.db", "^SQLite format 3", "", "exposed-vcs", "high", "527", "Subversion metadata exposed (/.svn/wc.db)"],
        ["/.svn/entries", "^(?:[0-9]+\\s|<\\?xml)", "!html", "exposed-vcs", "high", "527", "Subversion metadata exposed (/.svn/entries)"],
        ["/.hg/hgrc", "\\[paths\\]", "", "exposed-vcs", "high", "527", "Mercurial configuration exposed (/.hg/hgrc)"],
        ["/.DS_Store", "Bud1", "", "exposed-vcs", "medium", "527", "macOS .DS_Store exposed"],
        ["/.aws/credentials", "aws_access_key_id", "", "exposed-config", "high", "538", "AWS credentials exposed (/.aws/credentials)"],
        ["/.npmrc", "_authToken", "", "exposed-config", "high", "538", "npm token exposed (/.npmrc)"],
        ["/.docker/config.json", "\"auths\"", "", "exposed-config", "high", "538", "Docker registry credentials exposed (/.docker/config.json)"],
        ["/.htpasswd", "(?m)^[A-Za-z0-9._-]+:(?:\\$apr1\\$|\\$2[aby]\\$|\\{SHA\\})", "", "exposed-config", "high", "538", "Password file exposed (/.htpasswd)"],
        ["/web.config", "<configuration", "", "exposed-config", "medium", "538", "IIS configuration exposed (/web.config)"],
        ["/.htaccess", "(?im)^\\s*(?:RewriteRule|RewriteCond|Deny from|Allow from|Require |AuthType|ErrorDocument|Options )", "!html", "exposed-config", "medium", "538", "Apache configuration exposed (/.htaccess)"],
        ["/config/database.yml", "adapter:[\\s\\S]*database:", "!html", "exposed-config", "high", "538", "Database configuration exposed (/config/database.yml)"],
        ["/app/etc/local.xml", "(?s)<config.*<connection>", "", "exposed-config", "high", "538", "Magento configuration exposed (/app/etc/local.xml)"],
        ["/sftp-config.json", "\"save_before_upload\"", "", "exposed-config", "high", "538", "SFTP credentials exposed (/sftp-config.json)"],
        ["/WS_FTP.ini", "\\[_config_\\]", "", "exposed-config", "medium", "538", "FTP configuration exposed (/WS_FTP.ini)"],
        ["/filezilla.xml", "<FileZilla", "", "exposed-config", "medium", "538", "FileZilla configuration exposed (/filezilla.xml)"],
        ["/.gitlab-ci.yml", "(?m)^(?:stages|script|image):", "!html", "exposed-config", "medium", "538", "CI pipeline exposed (/.gitlab-ci.yml)"],
        ["/Dockerrun.aws.json", "\"AWSEBDockerrunVersion\"", "", "exposed-config", "medium", "538", "Elastic Beanstalk configuration exposed (/Dockerrun.aws.json)"],
        ["/.idea/WebServers.xml", "name=\"WebServers\"", "", "exposed-config", "medium", "538", "IDE server configuration exposed (/.idea/WebServers.xml)"],
        ["/id_rsa", key, "", "exposed-key", "high", "321", "Private key exposed (/id_rsa)"],
        ["/.ssh/id_rsa", key, "", "exposed-key", "high", "321", "Private key exposed (/.ssh/id_rsa)"],
        ["/server.key", key, "", "exposed-key", "high", "321", "Private key exposed (/server.key)"],
        ["/key.pem", key, "", "exposed-key", "high", "321", "Private key exposed (/key.pem)"],
        ["/elmah.axd", "(?i)Error log for |ELMAH", "", "exposed-debug", "high", "215", "ELMAH error log exposed (/elmah.axd)"],
        ["/trace.axd", "(?i)Application Trace|Requests to this Application", "", "exposed-debug", "high", "215", "ASP.NET request trace exposed (/trace.axd)"],
        ["/phpinfo.php", phpinfo, "", "exposed-debug", "medium", "215", "phpinfo() exposed (/phpinfo.php)"],
        ["/info.php", phpinfo, "", "exposed-debug", "medium", "215", "phpinfo() exposed (/info.php)"],
        ["/test.php", phpinfo, "", "exposed-debug", "medium", "215", "phpinfo() exposed (/test.php)"],
        ["/_profiler/", "(?i)Symfony Profiler", "", "exposed-debug", "high", "215", "Symfony profiler exposed (/_profiler/)"],
        ["/app_dev.php/_profiler/", "(?i)Symfony Profiler", "", "exposed-debug", "high", "215", "Symfony profiler exposed (/app_dev.php/_profiler/)"],
        ["/telescope/requests", "<title>Telescope|Laravel</strong> Telescope", "", "exposed-debug", "high", "215", "Laravel Telescope exposed (/telescope/requests)"],
        ["/_ignition/health-check", "can_execute_commands", "", "exposed-debug", "medium", "215", "Laravel Ignition exposed (/_ignition/health-check)"],
        ["/__clockwork/latest", "\"jobQueue\"|\"webVitals\"", "", "exposed-debug", "high", "215", "Clockwork debug data exposed (/__clockwork/latest)"],
        ["/debug/pprof/", "Types of profiles available", "", "exposed-debug", "medium", "215", "Go pprof exposed (/debug/pprof/)"],
        ["/server-status", "Apache Server Status for", "", "exposed-debug", "medium", "215", "Apache status page exposed (/server-status)"],
        ["/server-info", "Apache Server Information", "", "exposed-debug", "medium", "215", "Apache server information exposed (/server-info)"],
        ["/npm-debug.log", "npm ERR!|[0-9]+ (?:verbose|info) cli", "", "exposed-debug", "low", "215", "npm debug log exposed (/npm-debug.log)"],
        ["/actuator", "\"_links\"", "", "exposed-actuator", "low", "215", "Spring Boot actuator exposed (/actuator)"],
        ["/actuator/health", "\"status\"\\s*:\\s*\"(?:UP|DOWN)\"", "", "exposed-actuator", "low", "215", "Spring Boot health endpoint exposed (/actuator/health)"],
        ["/actuator/mappings", "\"dispatcherServlets\"", "", "exposed-actuator", "medium", "215", "Spring Boot mappings exposed (/actuator/mappings)"],
        ["/actuator/configprops", "\"contexts\"[\\s\\S]*\"beans\"", "", "exposed-actuator", "medium", "215", "Spring Boot configuration exposed (/actuator/configprops)"],
        ["/actuator/threaddump", "\"threadName\"", "", "exposed-actuator", "medium", "215", "Spring Boot thread dump exposed (/actuator/threaddump)"],
        ["/actuator/httptrace", "\"timestamp\"[\\s\\S]*\"method\"", "", "exposed-actuator", "high", "215", "Spring Boot HTTP traces exposed (/actuator/httptrace)"],
        ["/env", "\"propertySources\"|\"activeProfiles\"", "", "exposed-actuator", "high", "215", "Spring Boot environment exposed (/env)"],
        ["/heapdump", "JAVA PROFILE", "", "exposed-actuator", "high", "215", "Spring Boot heap dump exposed (/heapdump)"],
        ["/swagger-ui.html", swagger, "", "exposed-api-docs", "info", "200", "API documentation exposed (/swagger-ui.html)"],
        ["/swagger/index.html", swagger, "", "exposed-api-docs", "info", "200", "API documentation exposed (/swagger/index.html)"],
        ["/v2/api-docs", openapi, "", "exposed-api-docs", "info", "200", "API documentation exposed (/v2/api-docs)"],
        ["/v3/api-docs", openapi, "", "exposed-api-docs", "info", "200", "API documentation exposed (/v3/api-docs)"],
        ["/swagger.json", openapi, "", "exposed-api-docs", "info", "200", "API documentation exposed (/swagger.json)"],
        ["/openapi.json", openapi, "", "exposed-api-docs", "info", "200", "API documentation exposed (/openapi.json)"],
        ["/graphql?query=%7B__typename%7D", typename, "", "exposed-api-docs", "info", "200", "GraphQL endpoint exposed (/graphql)"],
        ["/api/graphql?query=%7B__typename%7D", typename, "", "exposed-api-docs", "info", "200", "GraphQL endpoint exposed (/api/graphql)"],
        ["/.well-known/openid-configuration", "\"registration_endpoint\"", "", "exposed-api-docs", "low", "200", "OpenID configuration exposed (/.well-known/openid-configuration)"],
        ["/metrics", "(?m)^# TYPE (?:process_cpu_seconds_total|go_goroutines|go_gc_duration_seconds) ", "", "exposed-panel", "low", "200", "Metrics endpoint exposed (/metrics)"],
        ["/api/v1/status/config", "\"status\"\\s*:\\s*\"success\"[\\s\\S]*\"yaml\"", "", "exposed-panel", "medium", "200", "Prometheus configuration exposed (/api/v1/status/config)"],
        ["/v2/keys/", "\"node\"\\s*:[\\s\\S]*\"key\"", "", "exposed-panel", "high", "200", "etcd keys exposed (/v2/keys/)"],
        ["/phpmyadmin/", "<title>phpMyAdmin", "", "exposed-panel", "info", "200", "phpMyAdmin exposed (/phpmyadmin/)"],
        ["/adminer.php", "adminer\\.org", "", "exposed-panel", "medium", "200", "Adminer exposed (/adminer.php)"],
        ["/crossdomain.xml", "<allow-access-from[^>]+domain=\"\\*\"", "", "crossdomain-wildcard", "medium", "942", "Cross-domain policy allows any origin (/crossdomain.xml)"],
        ["/clientaccesspolicy.xml", "<domain uri=\"\\*\"", "", "crossdomain-wildcard", "medium", "942", "Silverlight policy allows any origin (/clientaccesspolicy.xml)"],
        ["/backup.zip", "^PK\\x03\\x04", "", "exposed-backup", "high", "530", "Backup archive exposed (/backup.zip)"],
        ["/www.zip", "^PK\\x03\\x04", "", "exposed-backup", "high", "530", "Backup archive exposed (/www.zip)"],
        ["/site.zip", "^PK\\x03\\x04", "", "exposed-backup", "high", "530", "Backup archive exposed (/site.zip)"],
        ["/" + host + ".zip", "^PK\\x03\\x04", "", "exposed-backup", "high", "530", "Backup archive exposed (/" + host + ".zip)"],
        ["/backup.tar.gz", "[\\s\\S]", "gzip|x-tar|octet-stream", "exposed-backup", "high", "530", "Backup archive exposed (/backup.tar.gz)"],
        ["/" + host + ".tar.gz", "[\\s\\S]", "gzip|x-tar|octet-stream", "exposed-backup", "high", "530", "Backup archive exposed (/" + host + ".tar.gz)"],
        ["/backup.sql", sql, "!html", "exposed-backup", "high", "530", "Database dump exposed (/backup.sql)"],
        ["/dump.sql", sql, "!html", "exposed-backup", "high", "530", "Database dump exposed (/dump.sql)"],
        ["/database.sql", sql, "!html", "exposed-backup", "high", "530", "Database dump exposed (/database.sql)"]
    ]
}

fn ct_ok(cond, ct) {
    if cond == "" {
        return true;
    }
    if cond.starts_with("!") {
        return !ct.contains(cond.sub_string(1));
    }
    regex_is_match(cond, ct)
}

fn check(ex) {
    let found = [];
    let t = kg_token();
    let b1 = kg_get(ex, "/" + t);
    let b2 = kg_get(ex, "/." + t);
    let host = if ex.host.starts_with("[") {
        let close = ex.host.index_of("]");
        if close > 1 { ex.host.sub_string(1, close - 1) } else { ex.host }
    } else if ex.host.split(":").len() > 2 {
        // A bare IPv6 address (hosts are stored unbracketed).
        ex.host
    } else {
        ex.host.split(":")[0]
    };
    for e in entries(host) {
        let path = e[0];
        let r = kg_get(ex, path);
        if r.status != 200 || r.len == 0 {
            continue;
        }
        let b = if path.starts_with("/.") { b2 } else { b1 };
        if b.status == 200 && kg_similar(b, r) >= 0.9 {
            continue;
        }
        if !ct_ok(e[2], kg_header(r, "content-type").to_lower()) {
            continue;
        }
        let m = regex_find(e[1], r.body);
        if m == () {
            continue;
        }
        found.push(kg_url_issue(e[3], e[6], e[4], "firm", r,
            path + " → " + kg_around(r.body, m),
            detail(e[3], path), e[5], remediation(e[3])));
    }
    found
}

// Leaked secrets in a response: cloud keys, private keys, vendor tokens, connection strings,
// high-entropy assignments, JWTs, JSON Web Key Sets and private JWKs, and unsigned (alg none)
// JWTs in requests or responses.
fn rules() {
    [
        #{ id: "secret.aws_key", name: "AWS access key disclosed", severity: "high", confidence: "certain",
           background: "A response contains an AWS access key id. Together with its secret key it grants API access to the AWS account it belongs to.",
           remediation: "Rotate the key and remove it from responses; serve cloud credentials only to back-end services.",
           cwe: [798, 200], references: ["https://cwe.mitre.org/data/definitions/798.html"] },
        #{ id: "secret.private_key", name: "Private key disclosed", severity: "high", confidence: "certain",
           background: "A response contains a PEM private key. Anyone holding it can impersonate its owner or decrypt traffic protected by it.",
           remediation: "Revoke and replace the key pair, and remove the key from anything the server serves.",
           cwe: [321, 200], references: ["https://cwe.mitre.org/data/definitions/321.html"] },
        #{ id: "secret.gcp_key", name: "Google API key disclosed", severity: "medium", confidence: "firm",
           background: "A response contains a Google API key. Keys without API and referrer restrictions can be abused for billable or data-exposing calls.",
           remediation: "Restrict the key to the APIs and referrers that need it, or rotate it and keep it server-side.",
           cwe: [798], references: ["https://cwe.mitre.org/data/definitions/798.html"] },
        #{ id: "secret.assignment", name: "Hard-coded secret disclosed", severity: "medium", confidence: "tentative",
           background: "A response assigns a high-entropy value to a secret-like name (api_key, secret, token, password). It may be a live credential.",
           remediation: "Rotate the value if it is a credential and stop sending secrets to clients.",
           cwe: [798, 200], references: ["https://cwe.mitre.org/data/definitions/798.html"] },
        #{ id: "secret.jwt", name: "JSON Web Token disclosed", severity: "low", confidence: "tentative",
           background: "A response body contains a JSON Web Token. Tokens exposed outside their intended channel can be replayed to act as their subject.",
           remediation: "Return tokens only to the client they belong to, keep them out of cacheable or shared responses, and keep their lifetime short.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html"] },
        #{ id: "secret.token", name: "Service API token disclosed", severity: "high", confidence: "firm",
           background: "A response contains a token in a vendor's documented format (GitHub, Slack, Stripe, OpenAI and others). A live token grants API access to the account that issued it.",
           remediation: "Revoke and rotate the token, and keep service credentials server-side.",
           cwe: [798, 200], references: ["https://cwe.mitre.org/data/definitions/798.html", "https://cwe.mitre.org/data/definitions/200.html"] },
        #{ id: "secret.connection_string", name: "Connection string with password disclosed", severity: "high", confidence: "firm",
           background: "A response contains a database, storage or service connection string that embeds a password. Anyone can use it to reach the back-end service directly.",
           remediation: "Rotate the password and keep connection strings in server-side configuration.",
           cwe: [798, 260], references: ["https://cwe.mitre.org/data/definitions/798.html", "https://cwe.mitre.org/data/definitions/260.html"] },
        #{ id: "secret.aws_secret", name: "AWS secret access key disclosed", severity: "high", confidence: "certain",
           background: "A response assigns a 40-character value to an AWS secret access key. With the matching key id it signs API calls as that AWS identity.",
           remediation: "Deactivate and rotate the key pair, and never send AWS credentials to clients.",
           cwe: [798], references: ["https://cwe.mitre.org/data/definitions/798.html"] },
        #{ id: "secret.jwks", name: "JSON Web Key Set disclosed", severity: "info", confidence: "certain",
           background: "A response contains a JSON Web Key Set. Public key sets are expected at discovery endpoints, but a set served elsewhere may hold keys not meant to be public and maps the token signing setup for attacks such as algorithm confusion.",
           remediation: "Confirm the set holds only public keys and is served only where clients need it.",
           cwe: [200], references: ["https://cwe.mitre.org/data/definitions/200.html", "https://portswigger.net/kb/issues/00600700_json-web-key-set-disclosed"] },
        #{ id: "secret.jwk_private", name: "JWT private key disclosed", severity: "high", confidence: "certain",
           background: "A response contains a JSON Web Key with private members (d, p, q, dp, dq, qi) or a symmetric key (k). Anyone holding it can sign tokens the server accepts.",
           remediation: "Replace the key pair, remove private members from served keys, and keep signing keys server-side.",
           cwe: [321, 200], references: ["https://cwe.mitre.org/data/definitions/321.html", "https://portswigger.net/kb/issues/00600800_jwt-private-key-disclosed"] },
        #{ id: "secret.jwt_alg_none", name: "Unsigned JWT (alg none)", severity: "medium", confidence: "firm",
           background: "A JSON Web Token uses the none algorithm, so it carries no signature. If the server accepts such tokens, anyone can forge claims and impersonate any user.",
           remediation: "Reject tokens with alg none and verify every token against an allow-listed algorithm and key.",
           cwe: [345], references: ["https://cwe.mitre.org/data/definitions/345.html", "https://portswigger.net/web-security/jwt"] },
    ]
}
fn token_kinds() {
    [
        #{ name: "GitHub token", severity: "high", re: `\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}\b` },
        #{ name: "GitHub refresh token", severity: "high", re: `\bghr_[A-Za-z0-9]{36,76}\b` },
        #{ name: "GitHub fine-grained token", severity: "high", re: `\bgithub_pat_[A-Za-z0-9_]{82}\b` },
        #{ name: "GitLab token", severity: "high", re: `\b(?:glpat-[A-Za-z0-9_-]{20}|glptt-[0-9a-f]{40}|GR1348941[A-Za-z0-9_-]{20})` },
        #{ name: "Slack token", severity: "high", re: `\bxox[abposr]-[0-9A-Za-z-]{10,250}` },
        #{ name: "Slack webhook", severity: "medium", re: `https://hooks\.slack\.com/services/T[A-Za-z0-9_]{8,12}/B[A-Za-z0-9_]{8,12}/[A-Za-z0-9_]{24}` },
        #{ name: "Discord webhook", severity: "medium", re: `https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,68}` },
        #{ name: "Microsoft Teams webhook", severity: "medium", re: `https://(?:outlook\.office\.com/webhook|[a-z0-9-]+\.webhook\.office\.com/webhookb2)/[A-Za-z0-9@/-]{40,}` },
        #{ name: "Stripe live key", severity: "high", re: `\b[rs]k_live_[0-9A-Za-z]{24,99}\b` },
        #{ name: "Stripe test key", severity: "low", re: `\b[rs]k_test_[0-9A-Za-z]{24,99}\b` },
        #{ name: "SendGrid API key", severity: "high", re: `\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b` },
        #{ name: "Twilio API key", severity: "medium", re: `\bSK[0-9a-fA-F]{32}\b` },
        #{ name: "Mailgun API key", severity: "medium", re: `\bkey-[0-9a-z]{32}\b` },
        #{ name: "Mailchimp API key", severity: "medium", re: `\b[0-9a-f]{32}-us[0-9]{1,2}\b` },
        #{ name: "npm token", severity: "high", re: `\bnpm_[A-Za-z0-9]{36}\b` },
        #{ name: "PyPI token", severity: "high", re: `\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}` },
        #{ name: "RubyGems API key", severity: "high", re: `\brubygems_[a-f0-9]{48}\b` },
        #{ name: "NuGet API key", severity: "medium", re: `\boy2[a-z0-9]{43}\b` },
        #{ name: "Shopify token", severity: "high", re: `\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b` },
        #{ name: "Square token", severity: "high", re: `\bsq0(?:atp-[A-Za-z0-9_-]{22}|csp-[A-Za-z0-9_-]{43})` },
        #{ name: "OpenAI API key", severity: "high", re: `\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}` },
        #{ name: "OpenAI legacy API key", severity: "high", re: `\bsk-[A-Za-z0-9]{48}\b` },
        #{ name: "Anthropic API key", severity: "high", re: `\bsk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_-]{80,110}` },
        #{ name: "Google OAuth access token", severity: "medium", re: `\bya29\.[0-9A-Za-z_-]{20,}` },
        #{ name: "Google OAuth client secret", severity: "high", re: `\bGOCSPX-[A-Za-z0-9_-]{28}` },
        #{ name: "Telegram bot token", severity: "medium", re: `\b[0-9]{8,10}:AA[A-Za-z0-9_-]{32,33}` },
        #{ name: "DigitalOcean token", severity: "high", re: `\bdo[opr]_v1_[a-f0-9]{64}\b` },
        #{ name: "HashiCorp Vault token", severity: "high", re: `\bhv[bs]\.[A-Za-z0-9_-]{24,}` },
        #{ name: "Doppler token", severity: "high", re: `\bdp\.pt\.[A-Za-z0-9]{43}\b` },
        #{ name: "Atlassian API token", severity: "medium", re: `\bATATT3[A-Za-z0-9_=-]{180,}` },
        #{ name: "Dynatrace token", severity: "high", re: `\bdt0[a-zA-Z][0-9]{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64}\b` },
        #{ name: "New Relic key", severity: "high", re: `\bNR(?:AK-[A-Z0-9]{27}|RA-[a-f0-9]{42})\b` },
        #{ name: "age secret key", severity: "high", re: `\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b` },
        #{ name: "Alibaba Cloud AccessKey ID", severity: "medium", re: `\bLTAI[A-Za-z0-9]{17,21}\b` },
        #{ name: "Facebook access token", severity: "medium", re: `\bEAACEdEose0cBA[A-Za-z0-9]+` },
        #{ name: "Mapbox secret token", severity: "high", re: `\bsk\.eyJ1Ijoi[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{20,}` },
        #{ name: "FCM server key", severity: "high", re: `\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}` },
        #{ name: "AWS AppSync API key", severity: "medium", re: `\bda2-[a-z0-9]{26}\b` },
        #{ name: "Hugging Face token", severity: "high", re: `\bhf_[A-Za-z]{34}\b` },
        #{ name: "Databricks token", severity: "high", re: `\bdapi[a-f0-9]{32}(?:-[0-9])?\b` },
        #{ name: "Postman API key", severity: "high", re: `\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b` },
        #{ name: "Linear API key", severity: "high", re: `\blin_api_[A-Za-z0-9]{40}\b` },
        #{ name: "Grafana service account token", severity: "high", re: `\bglsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}\b` },
        #{ name: "PlanetScale token", severity: "high", re: `\bpscale_tkn_[A-Za-z0-9_.-]{43}` },
        #{ name: "Pulumi token", severity: "high", re: `\bpul-[a-f0-9]{40}\b` },
        #{ name: "Braintree access token", severity: "high", re: `access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}` },
    ]
}
fn is_placeholder(pw) {
    regex_is_match(`(?i)^(?:pass(?:word)?|pwd|secret|changeme|x+|\*+|<[^>]*>|\{\{[^}]*\}\}|%[^%]*%|\$\{?[A-Za-z_]+\}?)$`, pw)
}
fn tokens(text) {
    let out = [];
    let seen = [];
    for k in token_kinds() {
        for m in regex_find_all(k.re, text) {
            if seen.contains(m) { continue; }
            seen.push(m);
            out.push(#{ rule: "secret.token", severity: k.severity, title: k.name + " in a response", evidence: k.name + ": " + mask_secret(m), dedup_key: m, marker: m });
            if out.len() >= 20 { return out; }
        }
    }
    out
}
fn connection_strings(text) {
    let out = [];
    for c in regex_captures_all(`\b(mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqps?|mssql|sqlserver|ftp|ldaps?|https?)://([^\s:@/"'<>]+):([^\s@/"'<>]+)@([A-Za-z0-9.-]+)`, text) {
        if out.len() >= 10 { return out; }
        let pw = c[3];
        if is_placeholder(pw) { continue; }
        let marker = if c[0].len() <= 200 { c[0] } else { pw };
        out.push(#{ rule: "secret.connection_string", severity: "high", title: c[1] + " connection string with password", evidence: c[1] + "://" + c[2] + ":" + mask_secret(pw) + "@" + c[4], dedup_key: c[1] + "://" + c[2] + "@" + c[4], marker: marker });
    }
    for p in [
        #{ kind: "JDBC", re: `jdbc:[a-z0-9]+:[^\s"'<>]*?(?i:password|pwd)=([^\s;&"'<>]+)` },
        #{ kind: "ADO.NET", re: `(?i)(?:Server|Data Source)=[^;"'<>\n]+;[^"'<>\n]*?(?:Password|Pwd)=([^;"'<>\s]+)` },
        #{ kind: "Azure storage", re: `DefaultEndpointsProtocol=https?;AccountName=[A-Za-z0-9]+;AccountKey=([A-Za-z0-9+/=]{40,})` },
        #{ kind: "Cloudinary", re: `cloudinary://[0-9]+:([A-Za-z0-9_.-]+)@[A-Za-z0-9_.-]+` },
    ] {
        for c in regex_captures_all(p.re, text) {
            if out.len() >= 10 { return out; }
            let pw = c[1];
            if is_placeholder(pw) { continue; }
            let shown = c[0];
            shown.replace(pw, mask_secret(pw));
            let marker = if c[0].len() <= 200 { c[0] } else { pw };
            out.push(#{ rule: "secret.connection_string", severity: "high", title: p.kind + " connection string with password", evidence: shown, dedup_key: pw, marker: marker });
        }
    }
    out
}
// The first JWT in `text` whose header says alg none.
fn unsigned_jwts(text, part) {
    let n = 0;
    for t in regex_find_all(`\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*`, text) {
        n += 1;
        if n > 20 { break; }
        let head = t.split(".")[0];
        let none = false;
        try {
            none = regex_is_match(`(?i)"alg"\s*:\s*"none"`, base64url_decode(head).as_string());
        } catch { }
        if none {
            return [#{ rule: "secret.jwt_alg_none", severity: "medium", title: "Unsigned JWT (alg none) in the " + part, evidence: mask_secret(t), dedup_key: head, marker: t, marker_part: part }];
        }
    }
    []
}
fn scan(ex) {
    let text = ex.resp_head + "\n" + ex.resp_body;
    let out = tokens(text);
    out += connection_strings(text);
    for c in regex_captures_all(`(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?:[^A-Za-z0-9/+=]|$)`, text) {
        let v = c[1];
        out.push(#{ rule: "secret.aws_secret", severity: "high", title: "AWS secret access key in a response", evidence: "aws_secret_access_key=" + mask_secret(v), dedup_key: v, marker: v });
        if out.len() >= 40 { break; }
    }
    let pk_found = false;
    for part in [ex.resp_head, ex.resp_body] {
        for m in regex_find_all(`\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`, part) {
            out.push(#{ rule: "secret.aws_key", severity: "high", title: "AWS access key id in a response", evidence: mask_secret(m), dedup_key: m, marker: m });
        }
        if !pk_found {
            let pk = regex_find(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`, part);
            if type_of(pk) == "string" {
                pk_found = true;
                out.push(#{ rule: "secret.private_key", severity: "high", title: "Private key in a response", evidence: pk, dedup_key: ex.url_template, marker: pk });
            }
        }
        for m in regex_find_all(`\bAIza[0-9A-Za-z_-]{35}\b`, part) {
            out.push(#{ rule: "secret.gcp_key", severity: "medium", title: "Google API key in a response", evidence: mask_secret(m), dedup_key: m, marker: m });
        }
        for c in regex_captures_all(`(?i)["']?(api[_-]?key|secret|client[_-]?secret|access[_-]?token|passw(?:or)?d)["']?\s*[:=]\s*["']([A-Za-z0-9/+_\-.]{16,})["']`, part) {
            let name = c[1];
            let value = c[2];
            if shannon_entropy(value) < 3.5 { continue; }
            out.push(#{ rule: "secret.assignment", severity: "medium", title: "Hard-coded " + name + " in a response", evidence: name + "=" + mask_secret(value), dedup_key: value, marker: value });
        }
    }
    let jwt = regex_find(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`, ex.resp_body);
    if type_of(jwt) == "string" {
        out.push(#{ rule: "secret.jwt", severity: "low", title: "JWT in a response body", evidence: mask_secret(jwt), dedup_key: ex.url_template, marker: jwt });
    }
    let body = ex.resp_body;
    if body.contains("\"kty\"") {
        if regex_is_match(`"keys"\s*:\s*\[`, body) {
            out.push(#{ rule: "secret.jwks", severity: "info", title: "JSON Web Key Set in a response", evidence: ex.url, dedup_key: ex.url_template, marker: "\"keys\"" });
        }
        let jwk_re = `"(d|p|q|dp|dq|qi|k)"\s*:\s*"([A-Za-z0-9_-]{16,})"`;
        let m = regex_find(jwk_re, body);
        if type_of(m) == "string" {
            let c = regex_captures_all(jwk_re, m)[0];
            out.push(#{ rule: "secret.jwk_private", severity: "high", title: "Private JWK member " + c[1] + " in a response", evidence: c[1] + ": " + mask_secret(c[2]), dedup_key: c[2], marker: c[2] });
        }
    }
    out += unsigned_jwts(ex.req_head, "request");
    out += unsigned_jwts(text, "response");
    out
}

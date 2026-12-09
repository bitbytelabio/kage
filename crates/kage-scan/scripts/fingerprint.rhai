// Technology fingerprints (Wappalyzer-style, passive): server software, languages, frameworks,
// CMS and shops, WAF/CDN/proxies, JavaScript libraries and admin/devops apps, from headers,
// cookies, generator tags, HTML markers, script URLs and the request path.
fn rules() {
    [
        #{ id: "tech.detected", name: "Technology detected", severity: "info", confidence: "firm",
           background: "The response reveals a technology in use (server, framework, CMS, CDN/WAF, JavaScript library or admin application), sometimes with its version. Attackers use this inventory to choose exploits and default-credential attacks.",
           remediation: "Remove version details where possible (Server, X-Powered-By, generator tags) and keep every listed component patched.",
           cwe: [497], references: ["https://cwe.mitre.org/data/definitions/497.html", "https://www.zaproxy.org/docs/desktop/addons/technology-detection/"] },
    ]
}
fn is_html(ex) {
    let ct = ex.content_type.to_lower();
    ct.contains("text/html") || ct.contains("application/xhtml+xml")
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
fn version_in(s) {
    let v = regex_find(`[0-9]+(?:\.[0-9]+)+`, s);
    if type_of(v) == "string" { v } else { "" }
}
fn hit(name, version, evidence, marker, part) {
    #{ name: name, version: version, evidence: evidence, marker: marker, part: part }
}
fn products() {
    #{ "apache": "Apache HTTP Server", "httpd": "Apache HTTP Server", "nginx": "nginx", "openresty": "OpenResty", "tengine": "Tengine",
       "microsoft-iis": "Microsoft IIS", "microsoft-httpapi": "Microsoft HTTPAPI", "litespeed": "LiteSpeed", "openlitespeed": "OpenLiteSpeed",
       "lighttpd": "lighttpd", "caddy": "Caddy", "envoy": "Envoy", "istio-envoy": "Envoy", "h2o": "H2O", "cherokee": "Cherokee", "hiawatha": "Hiawatha",
       "gunicorn": "Gunicorn", "uvicorn": "Uvicorn", "hypercorn": "Hypercorn", "daphne": "Daphne", "werkzeug": "Werkzeug", "waitress": "Waitress",
       "tornadoserver": "Tornado", "cherrypy": "CherryPy", "twistedweb": "Twisted Web", "aiohttp": "aiohttp", "wsgiserver": "Python wsgiref",
       "simplehttp": "Python http.server", "basehttp": "Python http.server", "cpython": "Python", "python": "Python",
       "jetty": "Eclipse Jetty", "apache-coyote": "Apache Tomcat", "tomcat": "Apache Tomcat", "glassfish": "GlassFish", "payara": "Payara Server",
       "wildfly": "WildFly", "jboss": "JBoss", "jboss-eap": "JBoss EAP", "undertow": "Undertow", "resin": "Resin",
       "ibm_http_server": "IBM HTTP Server", "websphere": "IBM WebSphere", "webseal": "IBM WebSEAL", "lotus-domino": "IBM Domino", "domino": "IBM Domino",
       "weblogic": "Oracle WebLogic Server", "oracle-http-server": "Oracle HTTP Server", "netweaver": "SAP NetWeaver",
       "kestrel": "Kestrel", "asp.net": "ASP.NET", "arr": "IIS Application Request Routing",
       "akamaighost": "Akamai", "akamainetstorage": "Akamai NetStorage", "cloudflare": "Cloudflare", "cloudfront": "Amazon CloudFront",
       "amazons3": "Amazon S3", "awselb": "AWS Elastic Load Balancing", "ecs": "Edgio (Edgecast)", "gws": "Google Web Server",
       "gse": "Google Servlet Engine", "esf": "Google ESF", "google": "Google Cloud", "uploadserver": "Google Cloud Storage",
       "microsoft-azure-application-gateway": "Azure Application Gateway", "windows-azure-blob": "Azure Blob Storage",
       "ats": "Apache Traffic Server", "varnish": "Varnish", "squid": "Squid", "bigip": "F5 BIG-IP", "big-ip": "F5 BIG-IP",
       "netscaler": "Citrix NetScaler", "ddos-guard": "DDoS-Guard", "sucuri": "Sucuri", "imunify360-webshield": "Imunify360",
       "kong": "Kong", "traefik": "Traefik", "haproxy": "HAProxy",
       "vercel": "Vercel", "netlify": "Netlify", "github.com": "GitHub Pages", "vegur": "Heroku", "heroku": "Heroku", "fly": "Fly.io",
       "pepyaka": "Wix", "squarespace": "Squarespace",
       "cowboy": "Cowboy", "puma": "Puma", "phusion_passenger": "Phusion Passenger", "unicorn": "Unicorn", "webrick": "WEBrick", "thin": "Thin",
       "mongrel": "Mongrel", "rocket": "Rocket", "zope": "Zope", "goahead": "GoAhead", "goahead-webs": "GoAhead", "rompager": "RomPager",
       "allegro-software-rompager": "RomPager", "mini_httpd": "mini_httpd", "micro_httpd": "micro_httpd", "thttpd": "thttpd", "boa": "Boa",
       "miniserv": "Webmin", "couchdb": "Apache CouchDB", "minio": "MinIO", "nexus": "Sonatype Nexus", "artifactory": "JFrog Artifactory", "splunkd": "Splunk",
       "node.js": "Node.js", "deno": "Deno", "bun": "Bun", "erlang": "Erlang",
       "php": "PHP", "hhvm": "HHVM", "express": "Express", "next.js": "Next.js", "nuxt": "Nuxt.js", "sails": "Sails.js", "koa": "Koa",
       "servlet": "Java Servlet", "jsp": "JavaServer Pages", "jsf": "JavaServer Faces", "java": "Java", "perl": "Perl", "ruby": "Ruby",
       "mod_perl": "mod_perl", "mod_ssl": "mod_ssl", "openssl": "OpenSSL", "mod_wsgi": "mod_wsgi", "mod_jk": "mod_jk", "mod_fcgid": "mod_fcgid",
       "mod_python": "mod_python", "mod_security": "ModSecurity", "plesklin": "Plesk", "pleskwin": "Plesk", "plesk": "Plesk",
       "craft": "Craft CMS", "thinkphp": "ThinkPHP", "nette": "Nette Framework", "zend": "Zend Framework" }
}
fn os_names() {
    #{ "ubuntu": "Ubuntu", "debian": "Debian", "centos": "CentOS", "red hat": "Red Hat Enterprise Linux", "rhel": "Red Hat Enterprise Linux",
       "fedora": "Fedora", "rocky": "Rocky Linux", "almalinux": "AlmaLinux", "suse": "SUSE Linux", "alpine": "Alpine Linux", "raspbian": "Raspbian",
       "gentoo": "Gentoo", "freebsd": "FreeBSD", "openbsd": "OpenBSD", "amazon linux": "Amazon Linux", "unix": "Unix", "win32": "Windows", "win64": "Windows" }
}
fn header_marks() {
    [
        #{ h: "X-AspNet-Version", has: "", tech: "ASP.NET", ver: true },
        #{ h: "X-AspNetMvc-Version", has: "", tech: "ASP.NET MVC", ver: true },
        #{ h: "X-Drupal-Cache", has: "", tech: "Drupal", ver: false },
        #{ h: "X-Drupal-Dynamic-Cache", has: "", tech: "Drupal", ver: false },
        #{ h: "X-Pingback", has: "", tech: "WordPress", ver: false },
        #{ h: "Link", has: "api.w.org", tech: "WordPress", ver: false },
        #{ h: "X-Redirect-By", has: "WordPress", tech: "WordPress", ver: false },
        #{ h: "X-Powered-By", has: "WP Engine", tech: "WP Engine", ver: false },
        #{ h: "X-Kinsta-Cache", has: "", tech: "Kinsta", ver: false },
        #{ h: "X-Pantheon-Styx-Hostname", has: "", tech: "Pantheon", ver: false },
        #{ h: "X-AH-Environment", has: "", tech: "Acquia Cloud", ver: false },
        #{ h: "X-Shopify-Stage", has: "", tech: "Shopify", ver: false },
        #{ h: "X-ShopId", has: "", tech: "Shopify", ver: false },
        #{ h: "X-Magento-Cache-Debug", has: "", tech: "Magento", ver: false },
        #{ h: "X-Magento-Tags", has: "", tech: "Magento", ver: false },
        #{ h: "X-Wix-Request-Id", has: "", tech: "Wix", ver: false },
        #{ h: "X-Content-Encoded-By", has: "Joomla", tech: "Joomla", ver: true },
        #{ h: "X-Discourse-Route", has: "", tech: "Discourse", ver: false },
        #{ h: "Liferay-Portal", has: "", tech: "Liferay", ver: true },
        #{ h: "X-Umbraco-Version", has: "", tech: "Umbraco", ver: true },
        #{ h: "MicrosoftSharePointTeamServices", has: "", tech: "Microsoft SharePoint", ver: true },
        #{ h: "SPRequestGuid", has: "", tech: "Microsoft SharePoint", ver: false },
        #{ h: "X-OWA-Version", has: "", tech: "Outlook Web App", ver: true },
        #{ h: "X-FEServer", has: "", tech: "Microsoft Exchange Server", ver: false },
        #{ h: "X-Jenkins", has: "", tech: "Jenkins", ver: true },
        #{ h: "X-Hudson", has: "", tech: "Jenkins", ver: false },
        #{ h: "X-Gitlab-Feature-Category", has: "", tech: "GitLab", ver: false },
        #{ h: "kbn-name", has: "", tech: "Kibana", ver: false },
        #{ h: "kbn-version", has: "", tech: "Kibana", ver: true },
        #{ h: "X-Elastic-Product", has: "Elasticsearch", tech: "Elasticsearch", ver: false },
        #{ h: "X-Confluence-Request-Time", has: "", tech: "Atlassian Confluence", ver: false },
        #{ h: "X-AREQUESTID", has: "", tech: "Atlassian Jira", ver: false },
        #{ h: "X-Seraph-LoginReason", has: "", tech: "Atlassian Jira/Confluence", ver: false },
        #{ h: "X-JFrog-Version", has: "", tech: "JFrog Artifactory", ver: true },
        #{ h: "X-Artifactory-Id", has: "", tech: "JFrog Artifactory", ver: false },
        #{ h: "X-Influxdb-Version", has: "", tech: "InfluxDB", ver: true },
        #{ h: "X-Consul-Index", has: "", tech: "HashiCorp Consul", ver: false },
        #{ h: "X-Kubernetes-PF-FlowSchema-UID", has: "", tech: "Kubernetes API server", ver: false },
        #{ h: "X-Oracle-DMS-ECID", has: "", tech: "Oracle Fusion Middleware", ver: false },
        #{ h: "X-Varnish", has: "", tech: "Varnish", ver: false },
        #{ h: "X-LiteSpeed-Cache", has: "", tech: "LiteSpeed Cache", ver: false },
        #{ h: "X-Turbo-Charged-By", has: "LiteSpeed", tech: "LiteSpeed", ver: false },
        #{ h: "X-Mod-Pagespeed", has: "", tech: "mod_pagespeed", ver: true },
        #{ h: "X-Page-Speed", has: "", tech: "mod_pagespeed", ver: true },
        #{ h: "X-Rack-Cache", has: "", tech: "Rack", ver: false },
        #{ h: "X-Nextjs-Cache", has: "", tech: "Next.js", ver: false },
        #{ h: "X-Nextjs-Prerender", has: "", tech: "Next.js", ver: false },
        #{ h: "X-SvelteKit-Page", has: "", tech: "SvelteKit", ver: false },
        #{ h: "CF-Ray", has: "", tech: "Cloudflare", ver: false },
        #{ h: "CF-Cache-Status", has: "", tech: "Cloudflare", ver: false },
        #{ h: "X-Amz-Cf-Id", has: "", tech: "Amazon CloudFront", ver: false },
        #{ h: "X-Amz-Apigw-Id", has: "", tech: "Amazon API Gateway", ver: false },
        #{ h: "X-Amzn-RequestId", has: "", tech: "Amazon Web Services", ver: false },
        #{ h: "X-Amz-Request-Id", has: "", tech: "Amazon S3", ver: false },
        #{ h: "X-Served-By", has: "cache-", tech: "Fastly", ver: false },
        #{ h: "Fastly-Debug-Digest", has: "", tech: "Fastly", ver: false },
        #{ h: "X-Akamai-Transformed", has: "", tech: "Akamai", ver: false },
        #{ h: "Akamai-GRN", has: "", tech: "Akamai", ver: false },
        #{ h: "X-Azure-Ref", has: "", tech: "Azure Front Door", ver: false },
        #{ h: "X-MSEdge-Ref", has: "", tech: "Azure CDN", ver: false },
        #{ h: "X-Vercel-Id", has: "", tech: "Vercel", ver: false },
        #{ h: "X-NF-Request-Id", has: "", tech: "Netlify", ver: false },
        #{ h: "X-GitHub-Request-Id", has: "", tech: "GitHub", ver: false },
        #{ h: "Fly-Request-Id", has: "", tech: "Fly.io", ver: false },
        #{ h: "X-Render-Origin-Server", has: "", tech: "Render", ver: false },
        #{ h: "X-Cloud-Trace-Context", has: "", tech: "Google Cloud", ver: false },
        #{ h: "X-GUploader-UploadID", has: "", tech: "Google Cloud Storage", ver: false },
        #{ h: "X-Sucuri-ID", has: "", tech: "Sucuri", ver: false },
        #{ h: "X-Iinfo", has: "", tech: "Imperva Incapsula", ver: false },
        #{ h: "X-CDN", has: "Incapsula", tech: "Imperva Incapsula", ver: false },
        #{ h: "X-DataDome", has: "", tech: "DataDome", ver: false },
        #{ h: "X-Kong-Upstream-Latency", has: "", tech: "Kong", ver: false },
        #{ h: "X-Envoy-Upstream-Service-Time", has: "", tech: "Envoy", ver: false },
        #{ h: "WWW-Authenticate", has: "NTLM", tech: "NTLM authentication", ver: false },
        #{ h: "WWW-Authenticate", has: "Negotiate", tech: "Kerberos/Negotiate authentication", ver: false },
    ]
}
fn cookie_exact() {
    #{ "PHPSESSID": "PHP", "JSESSIONID": "Java", "ASP.NET_SessionId": "ASP.NET", ".ASPXAUTH": "ASP.NET", "__RequestVerificationToken": "ASP.NET MVC",
       "CFID": "Adobe ColdFusion", "CFTOKEN": "Adobe ColdFusion", "laravel_session": "Laravel", "ci_session": "CodeIgniter", "CAKEPHP": "CakePHP",
       "symfony": "Symfony", "sf_redirect": "Symfony", "_session_id": "Ruby on Rails", "rack.session": "Rack", "csrftoken": "Django",
       "connect.sid": "Express", "koa.sess": "Koa", "koa:sess": "Koa", "sails.sid": "Sails.js", "PLAY_SESSION": "Play Framework",
       "CraftSessionId": "Craft CMS", "october_session": "October CMS", ".DOTNETNUKE": "DNN", "dnn_IsMobile": "DNN",
       "SC_ANALYTICS_GLOBAL_COOKIE": "Sitecore", "GUEST_LANGUAGE_ID": "Liferay", "__ac": "Plone", "DokuWiki": "DokuWiki",
       "joomla_user_state": "Joomla", "be_typo_user": "TYPO3", "fe_typo_user": "TYPO3", "exp_last_visit": "ExpressionEngine",
       "frontend": "Magento", "OCSESSID": "OpenCart", "SHOP_SESSION_TOKEN": "BigCommerce", "secure_customer_sig": "Shopify",
       "bblastvisit": "vBulletin", "xf_session": "XenForo", "xf_csrf": "XenForo", "_forum_session": "Discourse", "roundcube_sessid": "Roundcube",
       "ZM_AUTH_TOKEN": "Zimbra", "ZM_TEST": "Zimbra", "X-OWA-CANARY": "Outlook Web App", "oc_sessionPassphrase": "Nextcloud",
       "nc_session_id": "Nextcloud", "frontend_lang": "Odoo", "grafana_session": "Grafana", "_gitlab_session": "GitLab",
       "i_like_gitea": "Gitea", "i_like_gogs": "Gogs", "atlassian.xsrf.token": "Atlassian Jira", "seraph.confluence": "Atlassian Confluence",
       "rememberMe": "Apache Shiro", "cf_clearance": "Cloudflare", "AWSELB": "AWS Elastic Load Balancing", "ARRAffinity": "Azure App Service",
       "ARRAffinitySameSite": "Azure App Service", "citrix_ns_id": "Citrix NetScaler", "ak_bmsc": "Akamai Bot Manager", "bm_sv": "Akamai Bot Manager",
       "bm_sz": "Akamai Bot Manager", "_abck": "Akamai Bot Manager", "datadome": "DataDome", "_pxhd": "PerimeterX", "_pxvid": "PerimeterX",
       "barra_counter_session": "Barracuda WAF", "wordfence_verifiedHuman": "Wordfence", "DSID": "Ivanti Connect Secure",
       "DSSignInURL": "Ivanti Connect Secure", "SVPNCOOKIE": "Fortinet FortiGate", "MRHSession": "F5 BIG-IP APM", "LastMRH_Session": "F5 BIG-IP APM",
       "webvpn": "Cisco ASA", "webvpncontext": "Cisco ASA", "ObSSOCookie": "Oracle Access Manager", "SMSESSION": "Broadcom SiteMinder" }
}
fn cookie_prefixes() {
    [ ["ASPSESSIONID", "Classic ASP"], [".AspNetCore.", "ASP.NET Core"], ["JSESSIONID.", "Jenkins"], ["wp-settings-", "WordPress"],
      ["wordpress_", "WordPress"], ["wp_woocommerce_session_", "WooCommerce"], ["woocommerce_", "WooCommerce"], ["mage-cache-", "Magento"],
      ["PrestaShop-", "PrestaShop"], ["_shopify_", "Shopify"], ["MoodleSession", "Moodle"], ["phpbb", "phpBB"], ["mybb", "MyBB"],
      ["KEYCLOAK_", "Keycloak"], ["SimpleSAML", "SimpleSAMLphp"], ["_shibsession_", "Shibboleth"], ["__cf", "Cloudflare"],
      ["AWSALB", "AWS Elastic Load Balancing"], ["BIGipServer", "F5 BIG-IP"], ["TS01", "F5 BIG-IP ASM"], ["NSC_", "Citrix NetScaler"],
      ["incap_ses_", "Imperva Incapsula"], ["visid_incap_", "Imperva Incapsula"], ["nlbi_", "Imperva Incapsula"], ["__ddg", "DDoS-Guard"],
      ["sucuri_cloudproxy_uuid_", "Sucuri"], ["BNI__BARRACUDA", "Barracuda WAF"], ["wfvt_", "Wordfence"], ["next-auth.", "NextAuth.js"],
      ["__Secure-next-auth.", "NextAuth.js"], ["__Host-next-auth.", "NextAuth.js"], ["OAMAuthnCookie", "Oracle Access Manager"],
      ["PD-S-SESSION-ID", "IBM WebSEAL"], ["LtpaToken", "IBM WebSphere"], ["BITRIX_SM_", "1C-Bitrix"], ["UMB_", "Umbraco"], ["UMB-", "Umbraco"] ]
}
fn html_marks() {
    [
        #{ s: "/wp-content/", tech: "WordPress", v: "" },
        #{ s: "/wp-includes/", tech: "WordPress", v: "" },
        #{ s: "/wp-content/plugins/woocommerce/", tech: "WooCommerce", v: "" },
        #{ s: "/wp-content/plugins/elementor/", tech: "Elementor", v: "" },
        #{ s: "drupal-settings-json", tech: "Drupal", v: "" },
        #{ s: "Drupal.settings", tech: "Drupal", v: "" },
        #{ s: "/sites/default/files/", tech: "Drupal", v: "" },
        #{ s: "/media/jui/", tech: "Joomla", v: "" },
        #{ s: "/media/system/js/", tech: "Joomla", v: "" },
        #{ s: "/typo3conf/", tech: "TYPO3", v: "" },
        #{ s: "/typo3temp/", tech: "TYPO3", v: "" },
        #{ s: "data-mage-init", tech: "Magento", v: "" },
        #{ s: "/skin/frontend/", tech: "Magento", v: "" },
        #{ s: "cdn.shopify.com", tech: "Shopify", v: "" },
        #{ s: "var prestashop", tech: "PrestaShop", v: "" },
        #{ s: "catalog/view/theme/", tech: "OpenCart", v: "" },
        #{ s: "cdn11.bigcommerce.com", tech: "BigCommerce", v: "" },
        #{ s: "demandware.static", tech: "Salesforce Commerce Cloud", v: "" },
        #{ s: "/_ui/responsive/", tech: "SAP Commerce Cloud", v: "" },
        #{ s: "osCsid=", tech: "osCommerce", v: "" },
        #{ s: "static.wixstatic.com", tech: "Wix", v: "" },
        #{ s: "static1.squarespace.com", tech: "Squarespace", v: "" },
        #{ s: "data-wf-page", tech: "Webflow", v: "" },
        #{ s: "/etc.clientlibs/", tech: "Adobe Experience Manager", v: "" },
        #{ s: "/content/dam/", tech: "Adobe Experience Manager", v: "" },
        #{ s: "/-/media/", tech: "Sitecore", v: "" },
        #{ s: "Liferay.ThemeDisplay", tech: "Liferay", v: "" },
        #{ s: "DotNetNuke", tech: "DNN", v: "" },
        #{ s: "/CMSPages/", tech: "Kentico", v: "" },
        #{ s: "CCM_DISPATCHER_FILENAME", tech: "Concrete CMS", v: "" },
        #{ s: "/bitrix/", tech: "1C-Bitrix", v: "" },
        #{ s: "/sfsites/", tech: "Salesforce Experience Cloud", v: "" },
        #{ s: "_spPageContextInfo", tech: "Microsoft SharePoint", v: "" },
        #{ s: "/owa/auth/", tech: "Outlook Web App", v: "" },
        #{ s: "new rcube_webmail", tech: "Roundcube", v: "" },
        #{ s: "mw.config.set", tech: "MediaWiki", v: "" },
        #{ s: "RLCONF=", tech: "MediaWiki", v: "" },
        #{ s: "data-xf-init", tech: "XenForo", v: "" },
        #{ s: "https://www.phpbb.com/", tech: "phpBB", v: "" },
        #{ s: "gon.gitlab_url", tech: "GitLab", v: "" },
        #{ s: "Powered by Gitea", tech: "Gitea", v: `Powered by Gitea\s+Version:\s*([0-9][0-9.]*)` },
        #{ s: `name="ajs-version-number"`, tech: "Atlassian Jira/Confluence", v: `name="ajs-version-number" content="([0-9][0-9.]*)"` },
        #{ s: "grafanaBootData", tech: "Grafana", v: `"buildInfo":\{[^}]{0,200}?"version":"([0-9][0-9.]*)"` },
        #{ s: "kbn-injected-metadata", tech: "Kibana", v: "" },
        #{ s: "MetabaseBootstrap", tech: "Metabase", v: "" },
        #{ s: "jupyter-config-data", tech: "Jupyter", v: "" },
        #{ s: "<title>Kubernetes Dashboard", tech: "Kubernetes Dashboard", v: "" },
        #{ s: "<title>Argo CD</title>", tech: "Argo CD", v: "" },
        #{ s: "<title>Harbor</title>", tech: "Harbor", v: "" },
        #{ s: "<title>Airflow", tech: "Apache Airflow", v: "" },
        #{ s: "Zabbix SIA", tech: "Zabbix", v: "" },
        #{ s: "<title>Nagios", tech: "Nagios", v: "" },
        #{ s: "<title>SonarQube", tech: "SonarQube", v: "" },
        #{ s: "<title>Portainer", tech: "Portainer", v: "" },
        #{ s: "<title>phpMyAdmin", tech: "phpMyAdmin", v: "" },
        #{ s: "https://www.adminer.org/", tech: "Adminer", v: "" },
        #{ s: "<title>pgAdmin 4", tech: "pgAdmin", v: "" },
        #{ s: "cPanel_magic_revision", tech: "cPanel", v: "" },
        #{ s: "<title>DirectAdmin", tech: "DirectAdmin", v: "" },
        #{ s: "<title>Mattermost", tech: "Mattermost", v: "" },
        #{ s: "<title>Rocket.Chat", tech: "Rocket.Chat", v: "" },
        #{ s: "kc-form-login", tech: "Keycloak", v: "" },
        #{ s: "okta-sign-in", tech: "Okta", v: "" },
        #{ s: "amazoncognito.com", tech: "Amazon Cognito", v: "" },
        #{ s: ".supabase.co", tech: "Supabase", v: "" },
        #{ s: ".firebaseapp.com", tech: "Firebase", v: "" },
        #{ s: "SimpleSAMLphp", tech: "SimpleSAMLphp", v: "" },
        #{ s: "/Shibboleth.sso/", tech: "Shibboleth", v: "" },
        #{ s: "/logon/LogonPoint/", tech: "Citrix Gateway", v: "" },
        #{ s: "/dana-na/", tech: "Ivanti Connect Secure", v: "" },
        #{ s: "ftnt-fortinet-grid", tech: "Fortinet FortiGate", v: "" },
        #{ s: "global-protect/", tech: "Palo Alto GlobalProtect", v: "" },
        #{ s: "/+CSCOE+/", tech: "Cisco ASA", v: "" },
        #{ s: "/_next/static/", tech: "Next.js", v: "" },
        #{ s: "__NEXT_DATA__", tech: "Next.js", v: "" },
        #{ s: "self.__next_f", tech: "Next.js", v: "" },
        #{ s: "window.__NUXT__", tech: "Nuxt.js", v: "" },
        #{ s: "/_nuxt/", tech: "Nuxt.js", v: "" },
        #{ s: `ng-version="`, tech: "Angular", v: `ng-version="([0-9][0-9.]*)"` },
        #{ s: " ng-app", tech: "AngularJS", v: "" },
        #{ s: "data-ng-app", tech: "AngularJS", v: "" },
        #{ s: "data-reactroot", tech: "React", v: "" },
        #{ s: "data-reactid", tech: "React", v: "" },
        #{ s: "data-v-app", tech: "Vue.js", v: "" },
        #{ s: `data-server-rendered="true"`, tech: "Vue.js", v: "" },
        #{ s: "__sveltekit", tech: "SvelteKit", v: "" },
        #{ s: "data-sveltekit-", tech: "SvelteKit", v: "" },
        #{ s: "<astro-island", tech: "Astro", v: "" },
        #{ s: "window.__remixContext", tech: "Remix", v: "" },
        #{ s: `id="___gatsby"`, tech: "Gatsby", v: "" },
        #{ s: "ember-view", tech: "Ember.js", v: "" },
        #{ s: "data-turbo-", tech: "Turbo", v: "" },
        #{ s: `hx-get="`, tech: "htmx", v: "" },
        #{ s: `hx-post="`, tech: "htmx", v: "" },
        #{ s: `x-data="`, tech: "Alpine.js", v: "" },
        #{ s: "csrfmiddlewaretoken", tech: "Django", v: "" },
        #{ s: "__VIEWSTATE", tech: "ASP.NET Web Forms", v: "" },
        #{ s: "__RequestVerificationToken", tech: "ASP.NET MVC", v: "" },
        #{ s: `content="authenticity_token"`, tech: "Ruby on Rails", v: "" },
        #{ s: "javax.faces.ViewState", tech: "JavaServer Faces", v: "" },
        #{ s: "Wicket.Ajax", tech: "Apache Wicket", v: "" },
        #{ s: "__APOLLO_STATE__", tech: "Apollo Client", v: "" },
        #{ s: "GraphiQL", tech: "GraphiQL", v: "" },
        #{ s: "<redoc", tech: "Redoc", v: "" },
        #{ s: "swagger-ui", tech: "Swagger UI", v: "" },
        #{ s: "__cf_email__", tech: "Cloudflare", v: "" },
        #{ s: "/cdn-cgi/", tech: "Cloudflare", v: "" },
    ]
}
fn lib_files() {
    #{ "jquery": "jQuery", "jquery-ui": "jQuery UI", "jquery-migrate": "jQuery Migrate", "jquery.mobile": "jQuery Mobile", "jquery.validate": "jQuery Validation",
       "bootstrap": "Bootstrap", "popper": "Popper", "angular": "AngularJS", "react": "React", "react-dom": "React", "vue": "Vue.js", "vue.global": "Vue.js",
       "vue.runtime": "Vue.js", "preact": "Preact", "svelte": "Svelte", "ember": "Ember.js", "backbone": "Backbone.js", "underscore": "Underscore.js",
       "lodash": "Lodash", "moment": "Moment.js", "handlebars": "Handlebars", "mustache": "Mustache", "knockout": "Knockout.js", "dojo": "Dojo",
       "prototype": "Prototype", "mootools": "MooTools", "mootools-core": "MooTools", "ext-all": "Ext JS", "yui": "YUI", "tinymce": "TinyMCE",
       "ckeditor": "CKEditor", "froala_editor": "Froala Editor", "quill": "Quill", "d3": "D3", "chart": "Chart.js", "highcharts": "Highcharts",
       "echarts": "Apache ECharts", "select2": "Select2", "jquery.datatables": "DataTables", "datatables": "DataTables", "purify": "DOMPurify",
       "dompurify": "DOMPurify", "axios": "Axios", "swfobject": "SWFObject", "require": "RequireJS", "socket.io": "Socket.io", "three": "Three.js",
       "swiper": "Swiper", "swiper-bundle": "Swiper", "htmx": "htmx", "alpine": "Alpine.js", "modernizr": "Modernizr", "leaflet": "Leaflet",
       "mapbox-gl": "Mapbox GL JS", "plupload": "Plupload", "pdfobject": "PDFObject", "video": "Video.js", "jszip": "JSZip", "markdown-it": "markdown-it",
       "marked": "Marked", "highlight": "highlight.js", "blazor.server": "Blazor", "blazor.webassembly": "Blazor", "blazor.web": "Blazor",
       "turbo": "Turbo", "stimulus": "Stimulus", "font-awesome": "Font Awesome", "fontawesome": "Font Awesome", "tailwind": "Tailwind CSS",
       "bulma": "Bulma", "foundation": "Foundation", "materialize": "Materialize CSS", "semantic": "Semantic UI", "uikit": "UIkit",
       "ua-parser": "ua-parser-js", "jplayer": "jPlayer", "flowplayer": "Flowplayer", "sortable": "SortableJS", "clipboard": "clipboard.js",
       "hammer": "Hammer.js", "gsap": "GSAP", "anime": "anime.js", "matomo": "Matomo", "piwik": "Matomo" }
}
// Script host (or parent domain) -> technology.
fn script_hosts() {
    #{ "googletagmanager.com": "Google Tag Manager", "google-analytics.com": "Google Analytics", "js.stripe.com": "Stripe",
       "paypal.com": "PayPal", "paypalobjects.com": "PayPal", "braintreegateway.com": "Braintree", "hcaptcha.com": "hCaptcha",
       "challenges.cloudflare.com": "Cloudflare Turnstile", "static.cloudflareinsights.com": "Cloudflare Web Analytics", "cdn.auth0.com": "Auth0",
       "sentry-cdn.com": "Sentry", "js-agent.newrelic.com": "New Relic", "datadoghq-browser-agent.com": "Datadog RUM", "static.hotjar.com": "Hotjar",
       "hs-scripts.com": "HubSpot", "connect.facebook.net": "Facebook Pixel", "cdn.segment.com": "Segment", "widget.intercom.io": "Intercom",
       "maps.googleapis.com": "Google Maps", "kit.fontawesome.com": "Font Awesome", "use.typekit.net": "Adobe Fonts", "fonts.googleapis.com": "Google Fonts",
       "cdn.matomo.cloud": "Matomo", "snap.licdn.com": "LinkedIn Insight Tag", "clarity.ms": "Microsoft Clarity", "cdn.shopify.com": "Shopify",
       "assets.adobedtm.com": "Adobe Experience Platform Launch", "cdn.cookielaw.org": "OneTrust" }
}
fn path_exts() {
    #{ "php": "PHP", "php3": "PHP", "php5": "PHP", "phtml": "PHP", "asp": "Classic ASP", "aspx": "ASP.NET", "ashx": "ASP.NET", "asmx": "ASP.NET",
       "axd": "ASP.NET", "svc": "WCF", "jsp": "JavaServer Pages", "jspx": "JavaServer Pages", "jsf": "JavaServer Faces", "faces": "JavaServer Faces",
       "do": "Java (Struts/Spring MVC)", "action": "Apache Struts", "cfm": "Adobe ColdFusion", "cfc": "Adobe ColdFusion", "nsf": "IBM Domino",
       "pl": "Perl", "cgi": "CGI" }
}
fn path_needles() {
    [ ["/wp-admin/", "WordPress"], ["/wp-json/", "WordPress"], ["/wp-content/", "WordPress"], ["/sites/default/files/", "Drupal"], ["/_next/", "Next.js"],
      ["/_nuxt/", "Nuxt.js"], ["/actuator", "Spring Boot"], ["/rest/api/2/", "Atlassian Jira"], ["/wiki/rest/api/", "Atlassian Confluence"],
      ["/owa/", "Outlook Web App"], ["/ecp/", "Microsoft Exchange Server"], ["/dana-na/", "Ivanti Connect Secure"], ["/+cscoe+/", "Cisco ASA"],
      ["/global-protect/", "Palo Alto GlobalProtect"], ["/remote/logincheck", "Fortinet FortiGate"], ["/sap/bc/", "SAP NetWeaver"],
      ["/irj/portal", "SAP NetWeaver Portal"], ["/_layouts/", "Microsoft SharePoint"], ["/_vti_bin/", "Microsoft SharePoint"], ["/typo3/", "TYPO3"],
      ["/umbraco/", "Umbraco"], ["/sitecore/", "Sitecore"], ["/bitrix/", "1C-Bitrix"], ["/ocs/v", "Nextcloud"], ["/index.php/apps/", "Nextcloud"],
      ["/manager/html", "Apache Tomcat"], ["/console/login/loginform.jsp", "Oracle WebLogic Server"], ["/solr/", "Apache Solr"],
      ["/_cluster/", "Elasticsearch"], ["/api/v1/namespaces", "Kubernetes API server"], ["/v2/_catalog", "Docker Registry"], ["/jmx-console", "JBoss"],
      ["/administrator/index.php", "Joomla"] ]
}
// Detector A: product tokens in Server, X-Powered-By and Via, plus the OS in a banner.
fn header_products(ex) {
    let out = [];
    let prods = products();
    let skip = ["http", "https", "h2", "h3", "server", "version", "build"];
    for h in ["Server", "X-Powered-By", "Via"] {
        for v in header_values(ex.resp_head, h) {
            let ev = h + ": " + v;
            let n = 0;
            for c in regex_captures_all(`([A-Za-z][A-Za-z0-9_.+-]{0,40})(?:/([0-9][0-9A-Za-z._+~-]{0,30}))?`, v) {
                n += 1;
                if n > 20 { break; }
                let tok = c[1];
                let key = tok.to_lower();
                if skip.contains(key) { continue; }
                let ver = if type_of(c[2]) == "string" { c[2] } else { "" };
                if prods.contains(key) {
                    let pv = if key == "apache-coyote" { "" } else { ver };
                    out.push(hit(prods[key], pv, ev, c[0], "response"));
                } else if h != "Via" && ver != "" {
                    out.push(hit(tok, ver, ev, c[0], "response"));
                }
            }
            if h == "Via" { continue; }
            let oses = os_names();
            for c in regex_captures_all(`(?i)\b(Ubuntu|Debian|CentOS|Red Hat|RHEL|Fedora|Rocky|AlmaLinux|SUSE|Alpine|Raspbian|Gentoo|FreeBSD|OpenBSD|Amazon Linux|Unix|Win32|Win64)\b`, v) {
                let k = c[1].to_lower();
                if oses.contains(k) { out.push(hit(oses[k], "", ev, c[1], "response")); }
            }
        }
    }
    out
}
// Detector B: headers that only one product sends.
fn header_markers(ex) {
    let out = [];
    for m in header_marks() {
        for v in header_values(ex.resp_head, m.h) {
            if m.has == "" || v.contains(m.has) {
                let ver = if m.ver { version_in(v) } else { "" };
                out.push(hit(m.tech, ver, m.h + ": " + v, m.h, "response"));
                break;
            }
        }
    }
    out
}
// "WordPress 6.4.2" -> #{ name: "WordPress", version: "6.4.2" }; () when no name is left.
fn parse_generator(g) {
    let t = g;
    t.trim();
    let v = regex_find(`[0-9]+(?:\.[0-9]+)+|\b[0-9]+\b`, t);
    if type_of(v) != "string" { v = ""; }
    let name = if v != "" { t.sub_string(0, t.index_of(v)) } else { t };
    for sep in [" - ", " | ", " (", ";", ","] {
        let i = name.index_of(sep);
        if i > 0 { name = name.sub_string(0, i); }
    }
    name = regex_replace_all(`[\s!:/vV-]+$`, name, "");
    name.trim();
    if name.len() < 2 { return (); }
    if name.len() > 60 { name = name.sub_string(0, 60); }
    #{ name: name, version: v }
}
// Detector C: X-Generator / X-Powered-CMS and <meta name="generator">.
fn generators(ex) {
    let vals = [];
    for h in ["X-Generator", "X-Powered-CMS"] {
        for v in header_values(ex.resp_head, h) { vals.push(v); }
    }
    if is_html(ex) && ex.resp_body != "" {
        let head = ex.resp_body.sub_string(0, 65536);
        for re in [`(?i)<meta\b[^>]*\bname\s*=\s*["']?generator["']?[^>]*\bcontent\s*=\s*["']([^"'>]{1,100})`,
                   `(?i)<meta\b[^>]*\bcontent\s*=\s*["']([^"'>]{1,100})["'][^>]*\bname\s*=\s*["']?generator\b`] {
            for c in regex_captures_all(re, head) { vals.push(c[1]); }
        }
    }
    let out = [];
    let n = 0;
    for g in vals {
        n += 1;
        if n > 3 { break; }
        let p = parse_generator(g);
        if type_of(p) == "()" { continue; }
        out.push(hit(p.name, p.version, "generator: " + g, g, "response"));
    }
    out
}
// Detector D: session and infrastructure cookie names, set or sent.
fn cookies(ex) {
    let names = [];
    for v in header_values(ex.resp_head, "Set-Cookie") {
        if names.len() >= 60 { break; }
        let i = v.index_of("=");
        let n = if i >= 0 { v.sub_string(0, i) } else { v };
        n.trim();
        names.push(["Set-Cookie: ", n, "response"]);
    }
    for v in header_values(ex.req_head, "Cookie") {
        for p in v.split(";") {
            if names.len() >= 60 { break; }
            let i = p.index_of("=");
            let n = if i >= 0 { p.sub_string(0, i) } else { p };
            n.trim();
            names.push(["Cookie: ", n, "request"]);
        }
    }
    let out = [];
    let exact = cookie_exact();
    let prefixes = cookie_prefixes();
    for e in names {
        let n = e[1];
        if n == "" { continue; }
        let tech = "";
        if exact.contains(n) {
            tech = exact[n];
        } else {
            for p in prefixes {
                if n.starts_with(p[0]) { tech = p[1]; break; }
            }
            if tech == "" && (n.starts_with("SESS") || n.starts_with("SSESS")) && regex_is_match(`^S?SESS[0-9a-f]{32}$`, n) { tech = "Drupal"; }
        }
        if tech != "" { out.push(hit(tech, "", e[0] + n, n, e[2])); }
    }
    out
}
// Detector E: product-specific strings in HTML.
fn html_markers(ex) {
    let out = [];
    let body = ex.resp_body;
    for m in html_marks() {
        if !body.contains(m.s) { continue; }
        let ver = "";
        let marker = m.s;
        if m.v != "" {
            let c = regex_captures_all(m.v, body);
            if !c.is_empty() {
                ver = c[0][1];
                marker = c[0][0];
            }
        }
        out.push(hit(m.tech, ver, "HTML contains " + m.s, marker, "response"));
    }
    out
}
// Detector F: library file names and third-party hosts of scripts and stylesheets.
fn script_urls(ex) {
    let out = [];
    let libs = lib_files();
    let hosts = script_hosts();
    let n = 0;
    for c in regex_captures_all(`(?i)<(?:script|link)\b[^>]*\b(?:src|href)\s*=\s*["']?([^"'\s>]+)`, ex.resp_body) {
        n += 1;
        if n > 150 { break; }
        let u = c[1];
        let path = u.split("?")[0].split("#")[0];
        let segs = path.split("/");
        let file = segs[segs.len() - 1].to_lower();
        let ext = regex_find(`\.(?:m?js|css)$`, file);
        if type_of(ext) == "string" {
            let base = file.sub_string(0, file.len() - ext.len());
            base = regex_replace_all(`(?:\.min|-min|\.slim|\.bundle|\.pkgd|\.full|\.umd|\.prod|\.production|\.development|\.esm|\.all)+$`, base, "");
            let ver = "";
            let m = regex_captures_all(`^(.+?)[-._@]v?([0-9]+(?:\.[0-9]+)+)$`, base);
            if !m.is_empty() {
                base = m[0][1];
                ver = m[0][2];
            } else {
                m = regex_captures_all(`[/@]v?([0-9]+(?:\.[0-9]+)+)/`, u);
                if m.is_empty() { m = regex_captures_all(`[?&](?:ver|v|version)=v?([0-9]+(?:\.[0-9]+)+)`, u); }
                if !m.is_empty() { ver = m[0][1]; }
            }
            if libs.contains(base) { out.push(hit(libs[base], ver, "script " + u, u, "response")); }
        }
        let l = u.to_lower();
        let h = if l.starts_with("//") { host_of(ex.scheme + ":" + u) } else if l.starts_with("http://") || l.starts_with("https://") { host_of(u) } else { "" };
        if h == "" { continue; }
        let d = h;
        loop {
            if hosts.contains(d) {
                out.push(hit(hosts[d], "", "script " + u, u, "response"));
                break;
            }
            let dot = d.index_of(".");
            if dot < 0 { break; }
            d = d.sub_string(dot + 1);
        }
        if (h == "www.google.com" || h == "www.recaptcha.net" || h.ends_with("gstatic.com")) && u.contains("/recaptcha/") {
            out.push(hit("reCAPTCHA", "", "script " + u, u, "response"));
        }
    }
    out
}
// Detector G: the request path's extension and product-specific paths.
fn request_path(ex) {
    let out = [];
    let p = path_of(ex.url);
    let segs = p.split("/");
    let m = regex_captures_all(`\.([a-z0-9]{1,6})$`, segs[segs.len() - 1]);
    if !m.is_empty() {
        let exts = path_exts();
        let ext = m[0][1];
        if exts.contains(ext) { out.push(hit(exts[ext], "", "URL extension ." + ext, "", "request")); }
    }
    for nd in path_needles() {
        if p.contains(nd[0]) { out.push(hit(nd[1], "", "URL path contains " + nd[0], "", "request")); }
    }
    out
}
fn scan(ex) {
    let hits = header_products(ex);
    hits += header_markers(ex);
    hits += generators(ex);
    hits += cookies(ex);
    if is_html(ex) && ex.resp_body != "" {
        hits += html_markers(ex);
        hits += script_urls(ex);
    }
    hits += request_path(ex);
    let found = #{};
    for h in hits {
        let k = h.name.to_lower();
        if !found.contains(k) || (found[k].version == "" && h.version != "") { found[k] = h; }
    }
    let out = [];
    for k in found.keys() {
        if out.len() >= 30 { break; }
        let h = found[k];
        let suffix = if h.version != "" { " " + h.version } else { "" };
        let title = "Technology: " + h.name + suffix;
        out.push(#{ rule: "tech.detected", severity: "info", title: title, evidence: h.evidence, dedup_key: k + "@" + h.version, marker: h.marker, marker_part: h.part });
    }
    out
}

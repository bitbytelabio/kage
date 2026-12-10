// React2Shell (CVE-2025-55182, CWE-94): a React Server Components action request built from
// the public advisory, answered with the deserialisation error the exploit triggers.

fn check(ex) {
    let found = [];
    let base = scan.probe(ex.id);
    let framework = kg_header(base, "x-powered-by").contains("Next.js")
        || kg_header(base, "vary").contains("RSC")
        || base.body.contains("/_next/")
        || base.body.contains("__NEXT_DATA__");
    if !framework && kg_strength() != "high" {
        return found;
    }
    let t = kg_token();
    let b = "----kg" + t;
    let body = "--" + b + "\r\nContent-Disposition: form-data; name=\"1\"\r\n\r\n{}\r\n--" + b
        + "\r\nContent-Disposition: form-data; name=\"0\"\r\n\r\n[\"$1:a:a\"]\r\n--" + b + "--\r\n";
    let r = scan.probe(ex.id, "", "", #{method: "POST", path: "/", body: body, content_type: "multipart/form-data; boundary=" + b, set_header: [
        "Next-Action: x",
        "Next-Router-State-Tree: %5B%22%22%2C%7B%22children%22%3A%5B%22__PAGE__%22%2C%7B%7D%2Cnull%2Cnull%5D%7D%2Cnull%2Cnull%2Ctrue%5D"
    ]});
    if r.status == 500 && r.body.contains("E{\"digest\"") {
        found.push(kg_req_issue("react2shell", "React2Shell (CVE-2025-55182)", "critical", "firm", r,
            "the crafted Server Components action → 500 " + kg_around(r.body, "E{\"digest\""),
            "The server deserialised the crafted Flight payload and failed inside the action handler, the condition the React2Shell exploit needs for remote code execution.",
            "94", "Upgrade React Server Components / Next.js to a fixed release and keep actions behind authentication."));
    }
    found
}

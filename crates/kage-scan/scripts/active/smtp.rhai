// SMTP header injection (CWE-93): a line break and a Bcc header in a mail field, proven when
// the mail server contacts {{oast:smtp-injection}} (filed when the hit arrives).

fn check(ex) {
    let names = "(?i)(mail|e-?mail|to|from|cc|bcc|subject|name|message|comment|contact|reply|feedback)";
    for p in kg_points(ex, 40) {
        if !regex_is_match(names, p.name) {
            continue;
        }
        kg_blind(ex.id, p.id, p.value + "\r\nBcc: kg@{{oast:smtp-injection}}", #{});
        kg_blind(ex.id, p.id, p.value + "\nBcc: kg@{{oast:smtp-injection}}", #{});
    }
    []
}

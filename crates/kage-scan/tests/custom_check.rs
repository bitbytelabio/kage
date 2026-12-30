//! Custom active-check validation: a caller's script compiles with the prelude and `scan`
//! available, and syntax errors name the caller's line.

#[test]
fn accepts_a_check_using_scan_and_reports_caller_lines() {
    let src = "fn check(ex) {\n    let p = scan.points(ex.id).items[0];\n    let r = scan.probe(ex.id, p.id, \"x\");\n    [kg_issue(\"my-rule\", \"t\", \"low\", \"firm\", p, r, \"ev\", \"d\", \"20\", \"fix\")]\n}\n";
    kage_scan::validate_active_script(src).expect("scan.probe and kg_* are available");

    let bad = "fn check(ex) {\n    let x = ;\n}\n";
    let err = kage_scan::validate_active_script(bad).unwrap_err();
    assert!(err.contains("line 2"), "error names caller line 2: {err}");
    assert!(!err.contains("line 1"), "not prelude line 1: {err}");
}

use linpeas_rs::core::gtfobins::{find, find_function, GtfobinContext, GTFOBINS};

#[test]
fn database_loads_without_panic() {
    let _ = GTFOBINS.len();
}

#[test]
fn lookup_unknown_returns_none() {
    assert!(find("definitely-not-a-binary-xyz-99999").is_none());
}

#[test]
fn all_entries_have_reference() {
    for e in GTFOBINS {
        assert!(
            e.reference.starts_with("https://gtfobins.github.io/"),
            "{} has invalid reference",
            e.name
        );
    }
}

#[test]
fn all_entries_have_functions() {
    for e in GTFOBINS {
        assert!(!e.functions.is_empty(), "{} has no functions", e.name);
    }
}

#[test]
fn find_function_returns_matching_context() {
    // Only runs if database is populated
    if GTFOBINS.is_empty() {
        return;
    }
    for e in GTFOBINS {
        for f in e.functions {
            let found = find_function(e.name, f.context);
            assert!(
                found.is_some(),
                "{} context {:?} not found",
                e.name,
                f.context
            );
        }
    }
}

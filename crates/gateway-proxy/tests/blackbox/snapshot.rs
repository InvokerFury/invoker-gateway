//! The parts that this task adds to the snapshot.
use std::collections::HashMap;

use gateway_config::{Limits, Timeouts, compile};

use crate::support::config;
use crate::support::gateway::{ALL, route};

#[test]
fn defaults_routes_and_header_check() {
    let addr = "127.0.0.1:9000".parse().unwrap();
    let hosts = "[\"a.test\", \"b.test\", \"c.test\"]";
    let two = [
        route("many", "x", "prefix", "/m", "").replace("[\"x\"]", hosts),
        route("one", "a.test", "exact", "/o", ""),
    ]
    .concat();
    let snapshot = compile(config(addr, addr, &two).as_bytes()).unwrap();
    assert_eq!(*snapshot.limits(), Limits::default());
    assert_eq!(*snapshot.timeouts(), Timeouts::default());
    let mut names = HashMap::new();
    for route in snapshot.routes() {
        *names.entry(route.name.to_string()).or_insert(0) += 1;
    }
    assert_eq!(
        names,
        HashMap::from([("many".to_owned(), 3), ("one".to_owned(), 1)])
    );

    let with = |headers: &str| {
        let text = config(addr, addr, &format!("{ALL}{headers}"));
        compile(text.as_bytes()).unwrap().has_configured_headers()
    };
    for headers in [
        "",
        "[headers]\n",
        "[headers]\nreject = []\nremove = []\nallow = []\n",
    ] {
        assert!(!with(headers), "{headers:?}");
    }
    // The last one is already on the built-in list, and still a configured name.
    for list in [
        "reject = [\"X-A\"]",
        "remove = [\"X-A\"]",
        "allow = [\"api_key\"]",
        "remove = [\"X-Real-IP\"]",
    ] {
        assert!(with(&format!("[headers]\n{list}\n")), "{list}");
    }
}

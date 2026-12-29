//! Route lookups and conflicts between routes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a panic is a failed test"
)]

mod common;

use common::{invalid, rejects, valid, with_routes};
use gateway_config::{Lookup, NoRoute, Snapshot, compile};
use gateway_core::{CanonicalHost, CanonicalPath};
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::select;

/// One route per pair of kind and path, on host `h`.
fn routes(list: &[(&str, &str)]) -> String {
    let table =
        |(index, (kind, path)): (usize, &(&str, &str))| route(index, "h", kind, path, "'GET'");
    with_routes(&list.iter().enumerate().map(table).collect::<String>())
}

fn route(index: usize, host: &str, kind: &str, path: &str, methods: &str) -> String {
    format!(
        "[[routes]]\nname = 'r{index}'\nhosts = ['{host}']\nmatch = '{kind}'\npath = '{path}'\n\
         methods = [{methods}]\nupstream = 'u'\n"
    )
}

fn lookup<'s>(snapshot: &'s Snapshot, host: &str, method: &str, path: &str) -> Lookup<'s> {
    let host = CanonicalHost::parse(host.as_bytes()).unwrap();
    snapshot.route(
        &host,
        method,
        &CanonicalPath::parse(path.as_bytes()).unwrap(),
    )
}

/// The route's index in the file, or why there is none.
fn selected(snapshot: &Snapshot, path: &str) -> Result<usize, NoRoute> {
    match lookup(snapshot, "h", "GET", path) {
        Lookup::Route(route) => Ok(route.name.trim_start_matches('r').parse().unwrap()),
        Lookup::NoRoute(reason) => Err(reason),
        other @ Lookup::MethodNotAllowed(_) => panic!("{other:?}"),
    }
}

#[test]
fn documented_lookups() {
    use NoRoute::{NearMatch, NoPath};
    type Expected<'a> = &'a [(&'a str, Result<usize, NoRoute>)];
    let rows: &[(&[(&str, &str)], Expected<'_>)] = &[
        (
            &[("prefix", "/admin")],
            &[
                ("/admin", Ok(0)),
                ("/admin/", Ok(0)),
                ("/admin/x", Ok(0)),
                ("/administrator", Err(NoPath)),
                ("/admin.json", Err(NearMatch)),
            ],
        ),
        (
            &[("exact", "/admin")],
            &[
                ("/admin", Ok(0)),
                ("/admin/", Err(NearMatch)),
                ("/Admin", Err(NearMatch)),
                ("/admin/x", Err(NoPath)),
                ("/", Err(NoPath)),
            ],
        ),
        (
            &[
                ("prefix", "/"),
                ("prefix", "/a"),
                ("prefix", "/a/b"),
                ("exact", "/a/b"),
            ],
            &[
                ("/", Ok(0)),
                ("/x", Ok(0)),
                ("/a", Ok(1)),
                ("/a/x", Ok(1)),
                ("/a/b/c", Ok(2)),
                ("/a/b", Ok(3)),
            ],
        ),
        (
            &[("prefix", "/"), ("exact", "/admin")],
            &[
                ("/admin", Ok(1)),
                ("/Admin", Err(NearMatch)),
                ("/admin/", Err(NearMatch)),
                ("/admin.json", Err(NearMatch)),
                ("/ADMIN.json/", Err(NearMatch)),
                ("/administrator", Ok(0)),
                ("/admin/x", Ok(0)),
            ],
        ),
        (
            &[("prefix", "/"), ("exact", "/admin/")],
            &[
                ("/admin/", Ok(1)),
                ("/admin", Err(NearMatch)),
                ("/Admin/", Err(NearMatch)),
                ("/admin.json", Err(NearMatch)),
            ],
        ),
        (
            &[("prefix", "/"), ("exact", "/")],
            &[("/orders", Ok(0)), ("/", Ok(1))],
        ),
        (
            &[("exact", "/orders"), ("prefix", "/orders")],
            &[
                ("/orders", Ok(0)),
                ("/orders/x", Ok(1)),
                ("/orders/", Err(NearMatch)),
            ],
        ),
        (
            &[("prefix", "/orders")],
            &[
                ("/orders", Ok(0)),
                ("/orders/x", Ok(0)),
                ("/orders/", Ok(0)),
            ],
        ),
        (
            &[("exact", "/a/"), ("exact", "/a.")],
            &[("/a.", Ok(1)), ("/a/", Ok(0))],
        ),
    ];
    for (list, requests) in rows {
        let snapshot = valid(&routes(list));
        for (path, expected) in *requests {
            assert_eq!(selected(&snapshot, path), *expected, "{list:?} {path}");
        }
    }
}

#[test]
fn routes_of_another_host_are_never_used() {
    let tables = [
        route(0, "a", "exact", "/x", "'GET'"),
        route(1, "b", "prefix", "/", "'GET'"),
        route(2, "[2001:db8::1]", "prefix", "/", "'GET'"),
    ];
    let snapshot = valid(&with_routes(&tables.concat()));
    let name = |host, path| match lookup(&snapshot, host, "GET", path) {
        Lookup::Route(route) => Ok(route.name.as_str()),
        Lookup::NoRoute(reason) => Err(reason),
        other @ Lookup::MethodNotAllowed(_) => panic!("{other:?}"),
    };
    assert_eq!(name("a", "/x"), Ok("r0"));
    assert_eq!(name("a", "/y"), Err(NoRoute::NoPath));
    assert_eq!(name("b", "/x"), Ok("r1"));
    assert_eq!(name("B.:8443", "/x"), Ok("r1"));
    assert_eq!(name("[2001:DB8::0:1]:1", "/x"), Ok("r2"));
    for host in ["c", "a.b", "b.a", "aa"] {
        assert_eq!(name(host, "/x"), Err(NoRoute::UnknownHost));
    }
}

#[test]
fn a_method_never_selects_another_route() {
    let tables = [
        route(0, "h", "prefix", "/", "'GET', 'DELETE'"),
        route(1, "h", "prefix", "/orders", "'GET'"),
    ];
    let snapshot = valid(&with_routes(&tables.concat()));
    match lookup(&snapshot, "h", "DELETE", "/orders/1") {
        Lookup::MethodNotAllowed(route) => assert_eq!(route.methods, ["GET"]),
        other => panic!("{other:?}"),
    }
    for method in ["HEAD", "get", "", "GET "] {
        let result = lookup(&snapshot, "h", method, "/orders");
        assert!(matches!(result, Lookup::MethodNotAllowed(_)), "{method}");
    }
    assert!(matches!(
        lookup(&snapshot, "h", "DELETE", "/x"),
        Lookup::Route(_)
    ));
}

#[test]
fn default_methods_and_upgrade() {
    let source = routes(&[("prefix", "/")]).replace("methods = ['GET']\n", "");
    let snapshot = valid(&source);
    for method in ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
        match lookup(&snapshot, "h", method, "/") {
            Lookup::Route(route) => assert!(!route.upgrade),
            other => panic!("{other:?}"),
        }
    }
    for method in ["CONNECT", "TRACE", "PROPFIND", "get"] {
        let result = lookup(&snapshot, "h", method, "/");
        assert!(matches!(result, Lookup::MethodNotAllowed(_)), "{method}");
    }
    let snapshot = valid(&format!("{source}upgrade = true\n"));
    assert!(matches!(lookup(&snapshot, "h", "GET", "/"), Lookup::Route(route) if route.upgrade));
}

#[test]
fn conflicting_routes_are_rejected() {
    for (first, second) in [
        (("exact", "/a"), ("exact", "/a")),
        (("prefix", "/a"), ("prefix", "/a")),
        (("exact", "/a"), ("exact", "/A")),
        (("exact", "/a"), ("exact", "/a/")),
        (("exact", "/a/"), ("prefix", "/a")),
        (("prefix", "/a"), ("exact", "/A")),
        (("prefix", "/"), ("prefix", "/")),
    ] {
        let source = routes(&[first, second]);
        let (start, end) = source.rsplit_once("path = ").unwrap();
        rejects(
            &format!("{start}path = §{end}"),
            &["routes `r0` on line 13 and `r1` on line 20 have paths"],
        );
    }
    valid(&routes(&[("exact", "/a"), ("prefix", "/a")]));
    valid(&routes(&[("exact", "/"), ("prefix", "/")]));
    valid(&routes(&[("exact", "/a"), ("exact", "/a.")]));
    let two = |host, methods| {
        route(0, "h", "exact", "/a", "'GET'") + &route(1, host, "exact", "/a", methods)
    };
    valid(&with_routes(&two("i", "'GET'")));
    let errors = invalid(&with_routes(&two("h", "'POST'"))).to_string();
    assert!(
        errors.contains("routes `r0` on line 13 and `r1` on line 20"),
        "{errors}"
    );
}

/// A second version of the contract, written with segments instead of text.
#[derive(Debug, Clone, PartialEq)]
struct Rule {
    exact: bool,
    path: String,
}

fn segments(path: &str) -> Vec<String> {
    let path = path.to_ascii_lowercase();
    let mut segments: Vec<_> = path.split('/').skip(1).map(str::to_owned).collect();
    segments.pop_if(|last| last.is_empty());
    segments
}

impl Rule {
    fn matches(&self, path: &str) -> bool {
        path == self.path
            || !self.exact && (self.path == "/" || path.starts_with(&format!("{}/", self.path)))
    }

    fn nearly_matches(&self, path: &str) -> bool {
        let (rule, path) = (segments(&self.path), segments(path));
        let Some((last, parents)) = rule.split_last() else {
            return !self.exact || path.is_empty();
        };
        path.len() >= rule.len()
            && (!self.exact || path.len() == rule.len())
            && path.starts_with(parents)
            && (path[parents.len()] == *last
                || path[parents.len()].starts_with(&format!("{last}.")))
    }

    fn strength(&self) -> (usize, bool) {
        (self.path.len(), self.exact)
    }

    fn conflicts(&self, other: &Self) -> bool {
        segments(&self.path) == segments(&other.path)
            && (self.exact == other.exact || self.path != other.path)
    }
}

fn brute_force(rules: &[Rule], path: &str) -> Option<usize> {
    let matching = (0..rules.len()).filter(|&index| rules[index].matches(path));
    let best = matching.max_by_key(|&index| rules[index].strength())?;
    let shadowed = rules
        .iter()
        .any(|rule| rule.nearly_matches(path) && rule.strength() > rules[best].strength());
    (!shadowed).then_some(best)
}

fn path() -> impl Strategy<Value = String> {
    let segment = select(vec!["a", "A", "a.", "a.b", "ab", "b", ".a"]);
    (vec(segment, 0..4), any::<bool>()).prop_map(|(segments, slash)| {
        let slash = if slash || segments.is_empty() {
            "/"
        } else {
            ""
        };
        let path: String = segments
            .iter()
            .map(|segment| format!("/{segment}"))
            .collect();
        path + slash
    })
}

fn rule() -> impl Strategy<Value = Rule> {
    (any::<bool>(), path()).prop_map(|(exact, path)| Rule {
        exact: exact || path.len() > 1 && path.ends_with('/'),
        path,
    })
}

fn rules_file(rules: &[(usize, Rule)]) -> String {
    let table = |(index, rule): &(usize, Rule)| {
        let kind = if rule.exact { "exact" } else { "prefix" };
        route(*index, "h", kind, &rule.path, "'GET'")
    };
    with_routes(&rules.iter().map(table).collect::<String>())
}

proptest! {
    #[test]
    fn lookups_equal_a_brute_force_search_in_any_order(
        (rules, shuffled) in vec(rule(), 1..12).prop_flat_map(|candidates| {
            let mut rules: Vec<Rule> = Vec::new();
            for rule in candidates {
                if !rules.iter().any(|other| other.conflicts(&rule)) {
                    rules.push(rule);
                }
            }
            let numbered: Vec<_> = rules.iter().cloned().enumerate().collect();
            (Just(rules), Just(numbered).prop_shuffle())
        }),
        requests in vec(path(), 20),
    ) {
        let numbered: Vec<_> = rules.iter().cloned().enumerate().collect();
        let snapshot = valid(&rules_file(&numbered));
        let other = valid(&rules_file(&shuffled));
        let own = rules.iter().map(|rule| &rule.path);
        for path in requests.iter().chain(own) {
            let expected = brute_force(&rules, path);
            prop_assert_eq!(selected(&snapshot, path).ok(), expected, "{}", path);
            prop_assert_eq!(selected(&snapshot, path), selected(&other, path), "{}", path);
        }
    }

    #[test]
    fn a_file_is_rejected_exactly_when_two_routes_conflict(rules in vec(rule(), 2..5)) {
        let conflict = rules.iter().enumerate().any(|(index, rule)| {
            rules[..index].iter().any(|other| other.conflicts(rule))
        });
        let numbered: Vec<_> = rules.into_iter().enumerate().collect();
        prop_assert_eq!(compile(rules_file(&numbered).as_bytes()).is_err(), conflict);
    }
}

use proptest::prelude::*;

use super::MatchKind::*;
use super::*;

fn canonical(path: &str) -> CanonicalPath<'_> {
    CanonicalPath::parse(path.as_bytes()).unwrap()
}

fn pattern(kind: MatchKind, path: &str) -> PathPattern {
    PathPattern::new(kind, &canonical(path)).unwrap()
}

#[test]
fn matches_the_documented_paths() {
    let rows: &[(MatchKind, &str, &[&str], &[&str])] = &[
        (
            Prefix,
            "/admin",
            &["/admin", "/admin/", "/admin/x"],
            &["/", "/Admin", "/administrator", "/admin.json"],
        ),
        (
            Exact,
            "/admin",
            &["/admin"],
            &["/", "/Admin", "/admin/", "/admin/x", "/admin.json"],
        ),
        (Exact, "/admin/", &["/admin/"], &["/admin", "/admin/x"]),
        (Prefix, "/", &["/", "/a", "/a/", "/.a"], &[]),
        (Exact, "/", &["/"], &["/a"]),
    ];
    for (kind, path, yes, no) in rows {
        let pattern = pattern(*kind, path);
        for request in *yes {
            assert!(
                pattern.matches(&canonical(request)),
                "{pattern:?} {request}"
            );
        }
        for request in *no {
            assert!(
                !pattern.matches(&canonical(request)),
                "{pattern:?} {request}"
            );
        }
    }
}

#[test]
fn nearly_matches_the_documented_paths() {
    let near = ["/admin", "/Admin", "/admin/", "/admin.json", "/ADMIN.json/"];
    let below = ["/admin/x", "/Admin/x", "/admin.json/x"];
    for exact in [pattern(Exact, "/admin"), pattern(Exact, "/admin/")] {
        assert!(
            near.iter()
                .all(|path| exact.nearly_matches(&canonical(path)))
        );
        assert!(
            !below
                .iter()
                .any(|path| exact.nearly_matches(&canonical(path)))
        );
        assert!(!exact.nearly_matches(&canonical("/administrator")));
        assert!(!exact.nearly_matches(&canonical("/adm")));
    }
    let prefix = pattern(Prefix, "/admin");
    let all = near.iter().chain(&below);
    assert!(
        all.into_iter()
            .all(|path| prefix.nearly_matches(&canonical(path)))
    );
    assert!(!prefix.nearly_matches(&canonical("/administrator")));

    assert!(pattern(Prefix, "/").nearly_matches(&canonical("/any/path")));
    assert!(pattern(Exact, "/").nearly_matches(&canonical("/")));
    assert!(!pattern(Exact, "/").nearly_matches(&canonical("/orders")));
}

#[test]
fn a_prefix_must_not_end_with_a_slash() {
    let path = canonical("/admin/");
    assert_eq!(
        PathPattern::new(Prefix, &path),
        Err(PatternError::PrefixEndsWithSlash)
    );
    assert!(PathPattern::new(Exact, &path).is_ok());
    assert!(PathPattern::new(Prefix, &canonical("/")).is_ok());
}

proptest! {
    #[test]
    fn every_match_is_a_near_match(
        exact in any::<bool>(),
        path in "(/[aA.b]{1,2}){0,2}/?",
        request in "(/[aA.b]{1,2}){0,3}/?",
    ) {
        let kind = if exact { Exact } else { Prefix };
        if let (Ok(path), Ok(request)) =
            (CanonicalPath::parse(path.as_bytes()), CanonicalPath::parse(request.as_bytes()))
            && let Ok(pattern) = PathPattern::new(kind, &path)
        {
            prop_assert!(!pattern.matches(&request) || pattern.nearly_matches(&request));
        }
    }
}

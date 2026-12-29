use std::collections::BTreeMap;
use std::sync::Arc;

use gateway_core::{CanonicalHost, CanonicalPath, MatchKind, PathPattern};
use toml::Spanned;

use super::upstreams::Upstreams;
use super::{NAME_RULE, check_count, is_name, start};
use crate::error::Errors;
use crate::router::Router;
use crate::schema::{self, List, Table};
use crate::snapshot::{Protocol, Route};

const MAX_ROUTES: usize = 10_000;
const MAX_ROUTES_PER_HOST: usize = 1000;
const MAX_HOSTS: usize = 16;
const MAX_METHODS: usize = 16;
const MAX_METHOD_LEN: usize = 32;
const MAX_PATH_LEN: usize = 1024;

const DEFAULT_METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// What the checks across routes need, also for a route with an error elsewhere.
#[derive(Clone)]
struct Candidate {
    /// For messages: the name if it is valid.
    name: String,
    path_at: usize,
    pattern: PathPattern,
    /// `None` if there is an error.
    route: Option<Arc<Route>>,
}

pub(super) fn router(
    list: List<Table<schema::Route>>,
    upstreams: &Upstreams,
    errors: &mut Errors<'_>,
) -> Router {
    check_count(&list, 1..=MAX_ROUTES, "routes", errors);
    let mut names = BTreeMap::new();
    let mut hosts = BTreeMap::<String, Vec<Candidate>>::new();
    for table in list.into_inner() {
        let Table(table) = table.into_inner();
        check_name(&table.name, &mut names, errors);
        let route_hosts = route_hosts(&table.hosts, errors);
        let Some(candidate) = candidate(table, upstreams, errors) else {
            continue;
        };
        for (at, host) in route_hosts {
            let routes = hosts.entry(host).or_default();
            match routes.len() {
                0..MAX_ROUTES_PER_HOST => routes.push(candidate.clone()),
                MAX_ROUTES_PER_HOST => {
                    errors.push(at, "this host has more than 1000 routes");
                    routes.push(candidate.clone()); // so that this is reported once
                }
                _ => {}
            }
        }
    }
    for candidates in hosts.values() {
        check_conflicts(candidates, errors);
    }
    let routes = hosts.into_iter().map(|(host, candidates)| {
        let routes = candidates
            .into_iter()
            .filter_map(|candidate| candidate.route);
        (host, routes.collect())
    });
    Router::new(routes.collect())
}

fn check_name(
    text: &Spanned<String>,
    names: &mut BTreeMap<String, usize>,
    errors: &mut Errors<'_>,
) {
    let (at, name) = (start(text), text.get_ref());
    if !is_name(name) {
        errors.push(at, NAME_RULE);
    } else if let Some(&first) = names.get(name) {
        let line = errors.line(first);
        errors.push(
            at,
            format!("route `{name}` is already defined on line {line}"),
        );
    } else {
        names.insert(name.clone(), at);
    }
}

fn candidate(
    table: schema::Route,
    upstreams: &Upstreams,
    errors: &mut Errors<'_>,
) -> Option<Candidate> {
    let kind = match table.kind.get_ref().as_str() {
        "exact" => Some(MatchKind::Exact),
        "prefix" => Some(MatchKind::Prefix),
        _ => {
            errors.push(start(&table.kind), "expected `exact` or `prefix`");
            None
        }
    };
    let pattern = pattern(kind, &table.path, errors);
    let methods = methods(table.methods.as_ref(), errors);
    let declared = upstreams.get(table.upstream.get_ref());
    if declared.is_none() {
        let message = match table.upstream.get_ref() {
            name if is_name(name) => format!("there is no upstream `{name}`"),
            _ => NAME_RULE.to_owned(),
        };
        errors.push(start(&table.upstream), message);
    }
    let upgrade = table.upgrade.as_ref().is_some_and(|value| *value.get_ref());
    if let Some(value) = table.upgrade.filter(|_| upgrade) {
        if methods
            .as_ref()
            .is_some_and(|methods| !methods.iter().any(|method| method == "GET"))
        {
            errors.push(start(&value), "`upgrade` needs `GET` in `methods`");
        }
        if declared.is_some_and(|declared| declared.protocol == Some(Protocol::Http2)) {
            errors.push(start(&value), "`upgrade` needs an `http1` upstream");
        }
    }

    let pattern = pattern?;
    let path_at = start(&table.path);
    let name = table.name.into_inner();
    let route = methods
        .zip(declared.and_then(|declared| declared.upstream.clone()))
        .map(|(methods, upstream)| {
            Arc::new(Route {
                name: name.clone(),
                pattern: pattern.clone(),
                methods,
                upstream,
                upgrade,
            })
        });
    Some(Candidate {
        name: if is_name(&name) { name } else { "?".to_owned() },
        path_at,
        pattern,
        route,
    })
}

fn pattern(
    kind: Option<MatchKind>,
    text: &Spanned<String>,
    errors: &mut Errors<'_>,
) -> Option<PathPattern> {
    let (at, path) = (start(text), text.get_ref());
    if path.len() > MAX_PATH_LEN {
        errors.push(at, "path is longer than 1024 bytes");
        return None;
    }
    let canonical = match CanonicalPath::parse(path.as_bytes()) {
        Ok(canonical) => canonical,
        Err(reason) => {
            errors.push(at, reason.to_string());
            return None;
        }
    };
    if canonical.as_str() != path {
        errors.push(
            at,
            format!("path must be written as `{}`", canonical.as_str()),
        );
        return None;
    }
    PathPattern::new(kind?, &canonical)
        .map_err(|reason| errors.push(at, reason.to_string()))
        .ok()
}

/// Returns the valid hosts with their positions.
fn route_hosts(list: &List<String>, errors: &mut Errors<'_>) -> Vec<(usize, String)> {
    check_count(list, 1..=MAX_HOSTS, "hosts", errors);
    let mut hosts = Vec::new();
    for entry in list.get_ref().iter().take(MAX_HOSTS) {
        let (at, text) = (start(entry), entry.get_ref());
        match CanonicalHost::parse(text.as_bytes()) {
            Err(reason) => errors.push(at, reason.to_string()),
            Ok(host) if host.as_str() != text => {
                errors.push(at, format!("host must be written as `{}`", host.as_str()));
            }
            Ok(_) if hosts.iter().any(|(_, host)| host == text) => {
                errors.push(at, format!("host `{text}` is listed twice"));
            }
            Ok(_) => hosts.push((at, text.clone())),
        }
    }
    hosts
}

fn methods(list: Option<&List<String>>, errors: &mut Errors<'_>) -> Option<Vec<String>> {
    let Some(list) = list else {
        return Some(DEFAULT_METHODS.map(str::to_owned).to_vec());
    };
    check_count(list, 1..=MAX_METHODS, "methods", errors);
    let mut methods = Vec::new();
    let mut valid = true;
    for entry in list.get_ref().iter().take(MAX_METHODS) {
        let method = entry.get_ref();
        let allowed = |byte: u8| byte.is_ascii_uppercase() || byte == b'-';
        let error = if !(1..=MAX_METHOD_LEN).contains(&method.len()) || !method.bytes().all(allowed)
        {
            "expected a method of 1 to 32 characters of A-Z and `-`"
        } else if matches!(method.as_str(), "CONNECT" | "TRACE") {
            "`CONNECT` and `TRACE` are not supported"
        } else if methods.contains(method) {
            "this method is listed twice"
        } else {
            methods.push(method.clone());
            continue;
        };
        errors.push(start(entry), error);
        valid = false;
    }
    valid.then_some(methods)
}

/// Reports routes of one host whose paths an upstream could confuse. `candidates` are in the
/// order of the file.
fn check_conflicts(candidates: &[Candidate], errors: &mut Errors<'_>) {
    let mut groups = BTreeMap::<String, Vec<&Candidate>>::new();
    for candidate in candidates {
        let path = candidate.pattern.as_str();
        let key = path.strip_suffix('/').unwrap_or(path).to_ascii_lowercase();
        groups.entry(key).or_default().push(candidate);
    }
    for group in groups.values() {
        for (index, second) in group.iter().enumerate() {
            let Some(first) = group
                .iter()
                .take(index)
                .find(|first| conflict(first, second))
            else {
                continue;
            };
            let message = format!(
                "routes `{}` on line {} and `{}` on line {} have paths that differ at most in case \
                 or a trailing slash",
                first.name,
                errors.line(first.path_at),
                second.name,
                errors.line(second.path_at),
            );
            errors.push(second.path_at, message);
        }
    }
}

/// For two paths that are equal without case and trailing slash. Only an exact and a prefix route
/// with the identical path can be told apart.
fn conflict(a: &Candidate, b: &Candidate) -> bool {
    a.pattern.kind() == b.pattern.kind() || a.pattern.as_str() != b.pattern.as_str()
}

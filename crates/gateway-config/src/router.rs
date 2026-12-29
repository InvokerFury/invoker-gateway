use std::cmp::Reverse;
use std::sync::Arc;

use gateway_core::{CanonicalHost, CanonicalPath, MatchKind};

use crate::snapshot::Route;

/// The result of a route lookup.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Lookup<'s> {
    Route(&'s Arc<Route>),
    /// Answer with 405 and the methods of this route. No other route may be tried.
    MethodNotAllowed(&'s Arc<Route>),
    /// Answer with 404.
    NoRoute(NoRoute),
}

/// Why there is no route. For logs only, the client always gets 404.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoRoute {
    UnknownHost,
    NoPath,
    /// An upstream could read the path as that of a route that wins over the matching one.
    NearMatch,
}

/// Routes by host. Both levels are sorted, so the order in the file has no effect.
#[derive(Debug, PartialEq)]
pub(crate) struct Router(Vec<(String, Vec<Arc<Route>>)>);

impl Router {
    pub(crate) fn new(mut hosts: Vec<(String, Vec<Arc<Route>>)>) -> Self {
        hosts.sort_by(|(a, _), (b, _)| a.cmp(b));
        for (_, routes) in &mut hosts {
            routes.sort_by(|a, b| {
                let path = |route: &Route| route.pattern.as_str().to_owned();
                (Reverse(strength(a)), path(a)).cmp(&(Reverse(strength(b)), path(b)))
            });
        }
        Self(hosts)
    }

    pub(crate) fn routes(&self) -> impl Iterator<Item = &Arc<Route>> {
        self.0.iter().flat_map(|(_, routes)| routes)
    }

    pub(crate) fn lookup(
        &self,
        host: &CanonicalHost<'_>,
        method: &str,
        path: &CanonicalPath<'_>,
    ) -> Lookup<'_> {
        let host = self
            .0
            .binary_search_by(|(name, _)| name.as_str().cmp(host.as_str()));
        let Some((_, routes)) = host.ok().and_then(|index| self.0.get(index)) else {
            return Lookup::NoRoute(NoRoute::UnknownHost);
        };

        // The first near match is the strongest one, because the strongest route comes first.
        let mut near: Option<&Route> = None;
        for route in routes {
            // Every match is also a near match.
            if !route.pattern.nearly_matches(path) {
                continue;
            }
            if !route.pattern.matches(path) {
                near = near.or(Some(route));
                continue;
            }
            if near.is_some_and(|near| strength(near) > strength(route)) {
                break;
            }
            return if route.methods.iter().any(|allowed| allowed == method) {
                Lookup::Route(route)
            } else {
                Lookup::MethodNotAllowed(route)
            };
        }
        Lookup::NoRoute(match near {
            Some(_) => NoRoute::NearMatch,
            None => NoRoute::NoPath,
        })
    }
}

/// The longer path wins, then exact over prefix.
fn strength(route: &Route) -> (usize, bool) {
    let pattern = &route.pattern;
    (pattern.as_str().len(), pattern.kind() == MatchKind::Exact)
}

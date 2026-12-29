//! What this build does not enforce yet, see "Settings that are not enforced yet" in
//! `docs/architecture/configuration.md`. The task that adds a feature deletes its lines here.

use gateway_config::{Limits, Snapshot, Timeouts, Transport};

pub(crate) const WARNING: &str = "\
warning: this build is not safe for untrusted traffic. Not enforced yet:
  - limits and timeouts (IGW-016)
  - check of the request head (IGW-012)
  - header rules (IGW-013)
  - handling of early responses (IGW-015)
  - request logs (IGW-008)";

/// One line for each setting that the operator would wrongly rely on.
pub(crate) fn refusals(snapshot: &Snapshot) -> Vec<String> {
    let mut lines = Vec::new();
    if snapshot.has_configured_headers() {
        lines.push(refusal(
            "`headers.reject`, `headers.remove` and `headers.allow` must be empty",
            "IGW-013",
        ));
    }
    let with_tls = snapshot
        .routes()
        .find(|route| matches!(route.upstream.transport, Transport::Tls(_)));
    if let Some(route) = with_tls {
        let what = format!(
            "`upstreams.tls` of upstream `{}`, used by route `{}`",
            route.upstream.name, route.name
        );
        lines.push(refusal(&what, "IGW-014"));
    }
    if let Some(route) = snapshot.routes().find(|route| route.upgrade) {
        let what = format!("`routes.upgrade = true` of route `{}`", route.name);
        lines.push(refusal(&what, "IGW-017"));
    }
    lines.extend(changed_limits(snapshot.limits()));
    lines.extend(changed_timeouts(snapshot.timeouts()));
    lines
}

fn refusal(what: &str, task: &str) -> String {
    format!("not supported by this build: {what} ({task})")
}

fn changed_limits(limits: &Limits) -> Vec<String> {
    let default = Limits::default();
    let fields = [
        (
            "max_header_bytes",
            limits.max_header_bytes != default.max_header_bytes,
        ),
        (
            "max_header_count",
            limits.max_header_count != default.max_header_count,
        ),
        (
            "max_body_bytes",
            limits.max_body_bytes != default.max_body_bytes,
        ),
    ];
    changed("limits", &fields, *limits != default)
}

fn changed_timeouts(timeouts: &Timeouts) -> Vec<String> {
    let default = Timeouts::default();
    let fields = [
        (
            "client_read_ms",
            timeouts.client_read != default.client_read,
        ),
        (
            "client_write_ms",
            timeouts.client_write != default.client_write,
        ),
        (
            "client_keepalive_s",
            timeouts.client_keepalive != default.client_keepalive,
        ),
        (
            "upstream_connect_ms",
            timeouts.upstream_connect != default.upstream_connect,
        ),
        (
            "upstream_read_ms",
            timeouts.upstream_read != default.upstream_read,
        ),
        (
            "upstream_write_ms",
            timeouts.upstream_write != default.upstream_write,
        ),
        (
            "upstream_idle_ms",
            timeouts.upstream_idle != default.upstream_idle,
        ),
        (
            "request_total_ms",
            timeouts.request_total != default.request_total,
        ),
        (
            "upgrade_idle_ms",
            timeouts.upgrade_idle != default.upgrade_idle,
        ),
        ("shutdown_s", timeouts.shutdown != default.shutdown),
    ];
    changed("timeouts", &fields, *timeouts != default)
}

/// `any` covers a field that is missing in `fields`, for example because it is new.
fn changed(table: &str, fields: &[(&str, bool)], any: bool) -> Vec<String> {
    let mut lines: Vec<String> = fields
        .iter()
        .filter(|(_, changed)| *changed)
        .map(|(field, _)| {
            let task = match *field {
                "upgrade_idle_ms" => "IGW-017",
                _ => "IGW-016",
            };
            let what = format!("`{table}.{field}` with a value other than its default");
            refusal(&what, task)
        })
        .collect();
    if any && lines.is_empty() {
        let what = format!("`{table}` with a value other than its default");
        lines.push(refusal(&what, "IGW-016"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_in_an_unknown_field_is_refused() {
        assert_eq!(changed("limits", &[("known", false)], true).len(), 1);
        assert_eq!(changed("limits", &[("known", false)], false).len(), 0);
    }
}

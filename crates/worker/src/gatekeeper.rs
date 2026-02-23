// SPDX-License-Identifier: MIT

use clawmesh_types::{Action, DomainWhitelist, Layer, PlanStep};

pub fn layer_for_action(action: &Action) -> Layer {
    match action {
        Action::Open { .. }
        | Action::Snapshot
        | Action::GetText { .. }
        | Action::Screenshot { .. }
        | Action::GetAttribute { .. }
        | Action::GetTitle
        | Action::GetUrl
        | Action::GetCookies
        | Action::ListElements
        | Action::WaitForNavigation { .. } => Layer::A,

        Action::Click { .. }
        | Action::Type { .. }
        | Action::Scroll { .. }
        | Action::Select { .. }
        | Action::Hover { .. }
        | Action::WaitForSelector { .. }
        | Action::GoBack
        | Action::GoForward => Layer::B,

        Action::EvaluateScript { .. }
        | Action::GetLocalStorage { .. }
        | Action::CustomPlaywright { .. } => Layer::C,
    }
}

pub fn layers_required_steps(steps: &[PlanStep]) -> Vec<Layer> {
    let mut layers: Vec<Layer> = steps.iter().map(|s| layer_for_action(s.action())).collect();
    layers.sort();
    layers.dedup();
    layers
}

pub fn commit_required(layers: &[Layer]) -> bool {
    layers.iter().any(|l| matches!(l, Layer::B | Layer::C))
}

pub fn side_effects_steps(steps: &[PlanStep]) -> Vec<String> {
    let mut effects = Vec::new();
    for step in steps {
        match step.action() {
            Action::Click { selector, .. } => {
                effects.push(format!("click on {selector} may trigger navigation"));
            }
            Action::Type { selector, .. } => {
                effects.push(format!("type into {selector} modifies page state"));
            }
            Action::Scroll { .. } => effects.push("scroll changes viewport state".to_string()),
            Action::Select { selector, .. } => {
                effects.push(format!("select on {selector} modifies form state"));
            }
            Action::GoBack => effects.push("history back may change URL".to_string()),
            Action::GoForward => effects.push("history forward may change URL".to_string()),
            Action::EvaluateScript { .. }
            | Action::GetLocalStorage { .. }
            | Action::CustomPlaywright { .. } => {
                effects.push("script execution has arbitrary side effects".to_string());
            }
            _ => {}
        }
    }
    effects
}

pub fn validate_layer_c(
    layer_c_enabled: bool,
    is_local: bool,
    layers: &[Layer],
) -> Result<(), String> {
    if !layers.contains(&Layer::C) {
        return Ok(());
    }
    if !layer_c_enabled {
        return Err("Layer C is disabled by hard policy (layer_c_enabled=false)".to_string());
    }
    if !is_local {
        return Err("Layer C is local-only and cannot be used cross-device".to_string());
    }
    Ok(())
}

pub fn validate_domain_whitelist(
    target_domains: &[String],
    whitelist: &Option<DomainWhitelist>,
    layers: &[Layer],
) -> Result<(), String> {
    if !layers.contains(&Layer::B) {
        return Ok(());
    }
    let Some(whitelist) = whitelist else {
        return Err("Layer B actions require an explicit domain whitelist".to_string());
    };

    for domain in target_domains {
        if !domain_is_whitelisted(domain, &whitelist.domains) {
            return Err(format!(
                "target domain '{domain}' is not in whitelist; add it under whitelist.domains"
            ));
        }
    }
    Ok(())
}

fn domain_is_whitelisted(domain: &str, patterns: &[String]) -> bool {
    let domain = normalize_domain(domain);
    patterns.iter().any(|p| domain_matches_pattern(&domain, p))
}

fn domain_matches_pattern(domain: &str, pattern: &str) -> bool {
    let pattern = normalize_domain(pattern);
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        // Safety guard: avoid patterns like `*.com` which effectively match a huge portion of the web.
        if !suffix.contains('.') {
            return false;
        }

        let suffix_with_dot = format!(".{suffix}");
        let Some(prefix) = domain.strip_suffix(&suffix_with_dot) else {
            return false;
        };
        if prefix.is_empty() {
            return false;
        }
        // RFC 6125-style single-label wildcard: `*.example.com` matches `a.example.com` but not
        // `a.b.example.com`.
        return !prefix.contains('.');
    }
    domain == pattern
}

fn normalize_domain(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_mapping_matches_spec() {
        assert_eq!(
            layer_for_action(&Action::Snapshot),
            Layer::A,
            "Snapshot should be Layer A"
        );
        assert_eq!(
            layer_for_action(&Action::Click {
                selector: "#x".into(),
                timeout_ms: None,
            }),
            Layer::B,
            "Click should be Layer B"
        );
        assert_eq!(
            layer_for_action(&Action::EvaluateScript { script: "1".into() }),
            Layer::C,
            "EvaluateScript should be Layer C"
        );
    }

    #[test]
    fn empty_steps_require_no_layers_and_no_commit() {
        let steps: Vec<PlanStep> = vec![];
        let layers = layers_required_steps(&steps);
        assert!(layers.is_empty());
        assert!(!commit_required(&layers));
        assert!(side_effects_steps(&steps).is_empty());
    }

    #[test]
    fn whitelist_is_required_for_layer_b() {
        let layers = vec![Layer::A, Layer::B];
        assert!(validate_domain_whitelist(&["example.com".into()], &None, &layers).is_err());
        let ok = Some(DomainWhitelist {
            domains: vec!["example.com".into()],
        });
        assert!(validate_domain_whitelist(&["example.com".into()], &ok, &layers).is_ok());
        assert!(validate_domain_whitelist(&["evil.com".into()], &ok, &layers).is_err());
    }

    #[test]
    fn whitelist_domain_matching_is_case_insensitive_and_ignores_trailing_dot() {
        let layers = vec![Layer::B];
        let ok = Some(DomainWhitelist {
            domains: vec!["example.com".into(), "example.com".into()],
        });
        assert!(
            validate_domain_whitelist(&["Example.COM.".into()], &ok, &layers).is_ok(),
            "domain normalization should be case-insensitive and ignore trailing dots"
        );
    }

    #[test]
    fn wildcard_domains_match_subdomains_only() {
        assert!(domain_matches_pattern("a.example.com", "*.example.com"));
        assert!(!domain_matches_pattern("a.b.example.com", "*.example.com"));
        assert!(!domain_matches_pattern("example.com", "*.example.com"));
    }

    #[test]
    fn wildcard_tld_is_rejected() {
        assert!(!domain_matches_pattern("example.com", "*.com"));
        assert!(!domain_matches_pattern("evil.com", "*.com"));
    }

    #[test]
    fn layer_c_requires_explicit_enable_and_local_only() {
        let steps: Vec<PlanStep> = vec![
            Action::Snapshot.into(),
            Action::EvaluateScript { script: "1".into() }.into(),
        ];
        let layers = layers_required_steps(&steps);
        assert!(layers.contains(&Layer::C));

        assert!(
            validate_layer_c(false, true, &layers).is_err(),
            "layer_c_enabled=false must block even local"
        );
        assert!(
            validate_layer_c(true, false, &layers).is_err(),
            "layer C must be local-only"
        );
        assert!(validate_layer_c(true, true, &layers).is_ok());
    }
}

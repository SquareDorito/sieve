use crate::ir::{RuleId, ScriptletRule};
use crate::parser::parse_domain_list;
use crate::scriptlets::validate_scriptlet;

/// Parses a `##+js(name, arg0, ...)` or `#@#+js(...)` scriptlet rule and validates it
/// against the audited scriptlet registry.
pub fn parse_scriptlet_rule(
    raw: &str,
    domains_part: &str,
    is_exception: bool,
    body_after_open_paren: &str,
    id: RuleId,
    source_list: u16,
    source_line: u32,
) -> Result<ScriptletRule, String> {
    let trimmed = body_after_open_paren.trim();
    let inner = trimmed
        .strip_suffix(')')
        .ok_or_else(|| "scriptlet rule missing closing ')'".to_string())?;

    let parts = split_scriptlet_args(inner);
    if parts.is_empty() || parts[0].is_empty() {
        return Err("scriptlet rule missing scriptlet name".to_string());
    }

    let name = &parts[0];
    let args = &parts[1..];
    let validated = validate_scriptlet(name, args).map_err(|e| e.to_string())?;

    let (include_domains, exclude_domains, include_domain_names, _) =
        parse_domain_list(domains_part, ',');

    Ok(ScriptletRule {
        id,
        raw: raw.to_string(),
        is_exception,
        include_domains,
        exclude_domains,
        include_domain_names,
        canonical_name: validated.canonical_name,
        args: validated.args,
        source_list,
        source_line,
    })
}

fn split_scriptlet_args(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;

    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if let Some(q) = in_quote {
            if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '\'' | '"' if current.trim().is_empty() => {
                in_quote = Some(ch);
            }
            ',' => {
                out.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let tail = current.trim().to_string();
    if !tail.is_empty() || !out.is_empty() {
        out.push(tail);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_rule;

    #[test]
    fn parses_valid_scriptlet_with_alias() {
        let parsed = parse_rule(
            "videoplatform.test##+js(set, canRunAds, true)",
            RuleId(0),
            0,
            1,
        )
        .unwrap()
        .unwrap();
        match parsed {
            crate::ir::ParsedRule::Scriptlet(s) => {
                assert_eq!(s.canonical_name, "set-constant");
                assert_eq!(s.args, vec!["canRunAds", "true"]);
                assert_eq!(s.include_domains.len(), 1);
            }
            other => panic!("expected scriptlet, got {other:?}"),
        }
    }

    #[test]
    fn rejects_unaudited_scriptlet() {
        let err = parse_rule("example.com##+js(evil-exec, alert(1))", RuleId(0), 0, 1);
        assert!(err.is_err());
    }
}

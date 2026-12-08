use crate::ir::{CosmeticRule, ProceduralOp, RuleId};
use crate::parser::parse_domain_list;

const PROCEDURAL_MARKERS: &[&str] = &[
    ":has(",
    ":has-text(",
    ":xpath(",
    ":upward(",
    ":remove(",
    ":style(",
];

/// Parses a cosmetic (`##` or `#@#`) rule into standard CSS or procedural AST form.
pub fn parse_cosmetic_rule(
    raw: &str,
    domains_part: &str,
    is_exception: bool,
    selector_body: &str,
    id: RuleId,
    source_list: u16,
    source_line: u32,
) -> Result<CosmeticRule, String> {
    let selector = selector_body.trim();
    if selector.is_empty() {
        return Err("empty cosmetic selector".to_string());
    }

    let (include_domains, exclude_domains, include_domain_names, _) =
        parse_domain_list(domains_part, ',');

    let (base_selector, procedural_ops) = parse_procedural_selector(selector)?;

    Ok(CosmeticRule {
        id,
        raw: raw.to_string(),
        is_exception,
        include_domains,
        exclude_domains,
        include_domain_names,
        base_selector,
        procedural_ops,
        source_list,
        source_line,
    })
}

/// Splits a selector into a base CSS selector and a chain of procedural AST operators.
fn parse_procedural_selector(selector: &str) -> Result<(String, Vec<ProceduralOp>), String> {
    let first_idx = find_first_procedural_marker(selector);
    let Some(start_pos) = first_idx else {
        return Ok((selector.to_string(), Vec::new()));
    };

    let base = selector[..start_pos].trim().to_string();
    let mut rest = &selector[start_pos..];
    let mut ops = Vec::new();

    while !rest.is_empty() {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        let Some((op_name, arg, remainder)) = consume_procedural_call(rest)? else {
            return Err(format!("malformed procedural selector tail: '{rest}'"));
        };
        let op = build_procedural_op(op_name, arg)?;
        ops.push(op);
        rest = remainder;
    }

    Ok((base, ops))
}

fn find_first_procedural_marker(selector: &str) -> Option<usize> {
    let bytes = selector.as_bytes();
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    let mut in_quote: Option<u8> = None;

    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if b == q && (idx == 0 || bytes[idx - 1] != b'\\') {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => in_quote = Some(b),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b':' if bracket_depth == 0 && paren_depth == 0 => {
                let tail = &selector[idx..];
                if PROCEDURAL_MARKERS.iter().any(|m| tail.starts_with(m)) {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn consume_procedural_call(input: &str) -> Result<Option<(&str, &str, &str)>, String> {
    if !input.starts_with(':') {
        return Ok(None);
    }
    let open_paren = input
        .find('(')
        .ok_or_else(|| format!("expected '(' in procedural operator '{input}'"))?;
    let name = &input[1..open_paren];

    let bytes = input.as_bytes();
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut close_paren = None;

    for (idx, &b) in bytes.iter().enumerate().skip(open_paren) {
        if let Some(q) = in_quote {
            if b == q && bytes[idx - 1] != b'\\' {
                in_quote = None;
            }
            continue;
        }
        match b {
            b'\'' | b'"' => in_quote = Some(b),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    close_paren = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }

    let end = close_paren
        .ok_or_else(|| format!("unclosed '(' in procedural operator ':{name}(...'"))?;
    let arg = &input[open_paren + 1..end];
    let remainder = &input[end + 1..];
    Ok(Some((name, arg, remainder)))
}

fn build_procedural_op(name: &str, raw_arg: &str) -> Result<ProceduralOp, String> {
    let arg = raw_arg.trim();
    match name {
        "has" => {
            if arg.is_empty() {
                return Err(":has() requires a selector argument".into());
            }
            Ok(ProceduralOp::Has {
                selector: arg.to_string(),
            })
        }
        "has-text" => {
            if arg.is_empty() {
                return Err(":has-text() requires a text or regex argument".into());
            }
            if arg.starts_with('/') && arg.len() >= 2 {
                if let Some(inner) = arg.strip_suffix("/i") {
                    let pat = &inner[1..];
                    regex_automata::meta::Regex::new(pat)
                        .map_err(|e| format!("invalid :has-text regex: {e}"))?;
                    return Ok(ProceduralOp::HasText {
                        pattern: pat.to_string(),
                        is_regex: true,
                        case_insensitive: true,
                    });
                } else if let Some(inner) = arg.strip_suffix('/') {
                    let pat = &inner[1..];
                    regex_automata::meta::Regex::new(pat)
                        .map_err(|e| format!("invalid :has-text regex: {e}"))?;
                    return Ok(ProceduralOp::HasText {
                        pattern: pat.to_string(),
                        is_regex: true,
                        case_insensitive: false,
                    });
                }
            }
            Ok(ProceduralOp::HasText {
                pattern: arg.to_string(),
                is_regex: false,
                case_insensitive: false,
            })
        }
        "xpath" => {
            if arg.is_empty() {
                return Err(":xpath() requires a query".into());
            }
            Ok(ProceduralOp::XPath {
                query: arg.to_string(),
            })
        }
        "upward" => {
            if let Ok(steps) = arg.parse::<u32>() {
                if steps == 0 || steps > 64 {
                    return Err(":upward(n) requires 1 <= n <= 64".into());
                }
                Ok(ProceduralOp::UpwardSteps { steps })
            } else if !arg.is_empty() {
                Ok(ProceduralOp::UpwardSelector {
                    selector: arg.to_string(),
                })
            } else {
                Err(":upward() requires a positive integer or selector".into())
            }
        }
        "remove" => Ok(ProceduralOp::Remove),
        "style" => {
            if arg.is_empty() {
                return Err(":style() requires CSS declarations".into());
            }
            Ok(ProceduralOp::Style {
                declaration: arg.to_string(),
            })
        }
        other => Err(format!("unsupported procedural operator ':{other}()'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_generic_and_domain_cosmetic_rules() {
        let g = parse_cosmetic_rule("##.ad-banner", "", false, ".ad-banner", RuleId(0), 0, 1)
            .unwrap();
        assert!(g.is_generic());
        assert!(!g.is_procedural());
        assert_eq!(g.base_selector, ".ad-banner");

        let d = parse_cosmetic_rule(
            "example.com,~news.example.com##.inline-ad",
            "example.com,~news.example.com",
            false,
            ".inline-ad",
            RuleId(1),
            0,
            2,
        )
        .unwrap();
        assert!(!d.is_generic());
        assert_eq!(d.include_domains.len(), 1);
        assert_eq!(d.exclude_domains.len(), 1);
    }

    #[test]
    fn parses_chained_procedural_ast() {
        let r = parse_cosmetic_rule(
            "site.test##div.card:has(span.ad):has-text(/Sponsored/i):upward(2):remove()",
            "site.test",
            false,
            "div.card:has(span.ad):has-text(/Sponsored/i):upward(2):remove()",
            RuleId(2),
            0,
            3,
        )
        .unwrap();
        assert_eq!(r.base_selector, "div.card");
        assert_eq!(
            r.procedural_ops,
            vec![
                ProceduralOp::Has {
                    selector: "span.ad".into()
                },
                ProceduralOp::HasText {
                    pattern: "Sponsored".into(),
                    is_regex: true,
                    case_insensitive: true
                },
                ProceduralOp::UpwardSteps { steps: 2 },
                ProceduralOp::Remove,
            ]
        );
    }
}

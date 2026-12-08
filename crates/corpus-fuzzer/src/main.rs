use adblock::Engine as BraveEngine;
use adblock::request::Request as BraveRequest;
use clap::Parser;
use serde::{Deserialize, Serialize};
use sieve_engine_core::ir::{extract_host_from_url, is_third_party};
use sieve_engine_core::{Engine as SieveEngine, RequestContext, ResourceType, Verdict};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "sieve-fuzzer",
    version,
    about = "Offline HAR & corpus differential fuzzer comparing Sieve against Brave's adblock-rust oracle"
)]
struct Cli {
    /// One or more raw filter list files fed identically to Sieve and Brave adblock-rust.
    #[arg(short, long, required = true)]
    rules: Vec<PathBuf>,
    /// Optional HAR archive files to replay.
    #[arg(long)]
    har: Vec<PathBuf>,
    /// Number of synthetic realistic requests to generate when no HAR is given (or in addition).
    #[arg(long, default_value_t = 0)]
    synthetic: usize,
    /// Optional path to write ranked JSON triage report.
    #[arg(long)]
    out_json: Option<PathBuf>,
    /// Optional path to write ranked Markdown triage backlog.
    #[arg(long)]
    out_md: Option<PathBuf>,
}

#[derive(Clone, Debug)]
struct CorpusRequest {
    url: String,
    source_url: String,
    resource_type: ResourceType,
    brave_type: String,
}

#[allow(clippy::enum_variant_names)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum FaultKind {
    FalsePositiveCritical,
    FalsePositive,
    FalseNegative,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum RootCause {
    PrecedenceMismatch,
    DomainScopeOrIndexMiss,
    RegexOrAnchorMismatch,
    OptionOrModifierGap,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Discrepancy {
    fault: FaultKind,
    root_cause: RootCause,
    url: String,
    source_url: String,
    resource_type: String,
    sieve_verdict: String,
    sieve_rule: Option<String>,
    brave_matched: bool,
    brave_filter: Option<String>,
    brave_exception: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClusterEntry {
    fault: FaultKind,
    root_cause: RootCause,
    count: usize,
    samples: Vec<Discrepancy>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FuzzReport {
    total_requests: usize,
    elapsed_ms: f64,
    urls_per_sec: f64,
    exact_agreements: usize,
    false_negatives: usize,
    false_positives: usize,
    critical_false_positives: usize,
    ranked_clusters: Vec<ClusterEntry>,
}

#[derive(Deserialize)]
struct HarRoot {
    log: HarLog,
}

#[derive(Deserialize)]
struct HarLog {
    entries: Vec<HarEntry>,
}

#[derive(Deserialize)]
struct HarEntry {
    request: HarRequest,
    #[serde(rename = "_resourceType")]
    resource_type: Option<String>,
}

#[derive(Deserialize)]
struct HarRequest {
    url: String,
    #[serde(default)]
    headers: Vec<HarHeader>,
}

#[derive(Deserialize)]
struct HarHeader {
    name: String,
    value: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let mut combined_rules = String::new();
    for path in &cli.rules {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("failed to read rules '{}': {e}", path.display()))?;
        combined_rules.push_str(&text);
        combined_rules.push('\n');
    }

    let sieve_engine = SieveEngine::from_filter_list(&combined_rules, 0);
    let brave_engine = BraveEngine::new_with_list_text(&combined_rules);

    let mut corpus = Vec::new();
    for har_path in &cli.har {
        corpus.extend(load_har(har_path)?);
    }
    let synth_count = if cli.synthetic > 0 {
        cli.synthetic
    } else if corpus.is_empty() {
        15_000
    } else {
        0
    };
    if synth_count > 0 {
        corpus.extend(generate_synthetic_corpus(synth_count));
    }

    let report = run_differential(&sieve_engine, &brave_engine, &corpus);
    println!(
        "Differential fuzz complete: {} requests in {:.1} ms ({:.0} URLs/sec) | agreements: {} | FN: {} | FP: {} (critical: {})",
        report.total_requests,
        report.elapsed_ms,
        report.urls_per_sec,
        report.exact_agreements,
        report.false_negatives,
        report.false_positives,
        report.critical_false_positives
    );

    if let Some(ref json_path) = cli.out_json {
        let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        fs::write(json_path, json)
            .map_err(|e| format!("failed to write '{}': {e}", json_path.display()))?;
    }

    if let Some(ref md_path) = cli.out_md {
        let md = render_markdown_backlog(&report);
        fs::write(md_path, md)
            .map_err(|e| format!("failed to write '{}': {e}", md_path.display()))?;
    }

    Ok(())
}

fn run_differential(
    sieve: &SieveEngine,
    brave: &BraveEngine,
    corpus: &[CorpusRequest],
) -> FuzzReport {
    let t0 = Instant::now();
    let mut exact_agreements = 0usize;
    let mut false_negatives = 0usize;
    let mut false_positives = 0usize;
    let mut critical_false_positives = 0usize;

    let mut clusters: BTreeMap<(FaultKind, RootCause), (usize, Vec<Discrepancy>)> = BTreeMap::new();

    for req in corpus {
        let sieve_res = sieve.match_request(&RequestContext {
            url: &req.url,
            source_url: &req.source_url,
            resource_type: req.resource_type,
        });
        let sieve_blocked = matches!(sieve_res.verdict, Verdict::Blocked | Verdict::Redirected);

        let brave_req = match BraveRequest::new(&req.url, &req.source_url, &req.brave_type, "GET") {
            Ok(r) => r,
            Err(_) => continue,
        };
        let brave_res = brave.check_network_request(&brave_req);
        let brave_blocked =
            brave_res.filter.is_some() && (brave_res.exception.is_none() || brave_res.important);

        if sieve_blocked == brave_blocked {
            exact_agreements += 1;
            continue;
        }

        let req_host = extract_host_from_url(&req.url).unwrap_or("");
        let src_host = extract_host_from_url(&req.source_url).unwrap_or("");
        let is_first_party = !is_third_party(req_host, src_host);
        let is_critical_asset = matches!(
            req.resource_type,
            ResourceType::Script
                | ResourceType::XmlHttpRequest
                | ResourceType::Stylesheet
                | ResourceType::Font
        );

        let fault = if sieve_blocked && !brave_blocked {
            false_positives += 1;
            if is_first_party && is_critical_asset {
                critical_false_positives += 1;
                FaultKind::FalsePositiveCritical
            } else {
                FaultKind::FalsePositive
            }
        } else {
            false_negatives += 1;
            FaultKind::FalseNegative
        };

        let brave_filter_str = brave_res
            .filter
            .as_ref()
            .and_then(|d| d.raw_line.clone());
        let brave_exception_str = brave_res
            .exception
            .as_ref()
            .and_then(|d| d.raw_line.clone());

        let root_cause = classify_root_cause(
            sieve_res.winning_rule.as_ref().map(|r| r.raw.as_str()),
            brave_filter_str.as_deref(),
            brave_exception_str.as_deref(),
        );

        let entry = clusters.entry((fault, root_cause)).or_insert_with(|| (0, Vec::new()));
        entry.0 += 1;
        if entry.1.len() < 5 {
            entry.1.push(Discrepancy {
                fault,
                root_cause,
                url: req.url.clone(),
                source_url: req.source_url.clone(),
                resource_type: req.resource_type.as_str().to_string(),
                sieve_verdict: format!("{:?}", sieve_res.verdict),
                sieve_rule: sieve_res.winning_rule.map(|r| r.raw),
                brave_matched: brave_blocked,
                brave_filter: brave_filter_str,
                brave_exception: brave_exception_str,
            });
        }
    }

    let elapsed_secs = t0.elapsed().as_secs_f64().max(1e-6);
    let mut ranked_clusters: Vec<ClusterEntry> = clusters
        .into_iter()
        .map(|((fault, root_cause), (count, samples))| ClusterEntry {
            fault,
            root_cause,
            count,
            samples,
        })
        .collect();
    ranked_clusters.sort_by(|a, b| a.fault.cmp(&b.fault).then_with(|| b.count.cmp(&a.count)));

    FuzzReport {
        total_requests: corpus.len(),
        elapsed_ms: elapsed_secs * 1000.0,
        urls_per_sec: corpus.len() as f64 / elapsed_secs,
        exact_agreements,
        false_negatives,
        false_positives,
        critical_false_positives,
        ranked_clusters,
    }
}

fn classify_root_cause(
    sieve_rule: Option<&str>,
    brave_filter: Option<&str>,
    brave_exception: Option<&str>,
) -> RootCause {
    if brave_exception.is_some()
        || sieve_rule.is_some_and(|r| r.contains("important") || r.starts_with("@@"))
    {
        return RootCause::PrecedenceMismatch;
    }
    let sample = brave_filter.or(sieve_rule).unwrap_or("");
    if sample.starts_with('/') && sample.contains("/$") {
        return RootCause::RegexOrAnchorMismatch;
    }
    if sample.contains("$domain=") || sample.starts_with("||") {
        return RootCause::DomainScopeOrIndexMiss;
    }
    RootCause::OptionOrModifierGap
}

fn load_har(path: &PathBuf) -> Result<Vec<CorpusRequest>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read HAR '{}': {e}", path.display()))?;
    let har: HarRoot = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid HAR '{}': {e}", path.display()))?;

    let mut out = Vec::with_capacity(har.log.entries.len());
    for entry in har.log.entries {
        let source_url = entry
            .request
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("referer"))
            .map(|h| h.value.clone())
            .unwrap_or_else(|| entry.request.url.clone());

        let raw_rt = entry.resource_type.as_deref().unwrap_or("other");
        let rt = ResourceType::from_name(raw_rt).unwrap_or(ResourceType::Other);
        let brave_type = to_brave_type(rt).to_string();

        out.push(CorpusRequest {
            url: entry.request.url,
            source_url,
            resource_type: rt,
            brave_type,
        });
    }
    Ok(out)
}

fn to_brave_type(rt: ResourceType) -> &'static str {
    match rt {
        ResourceType::Script => "script",
        ResourceType::Image => "image",
        ResourceType::Stylesheet => "stylesheet",
        ResourceType::Object => "object",
        ResourceType::XmlHttpRequest => "xmlhttprequest",
        ResourceType::Subdocument => "subdocument",
        ResourceType::Ping => "ping",
        ResourceType::WebSocket => "websocket",
        ResourceType::Media => "media",
        ResourceType::Font => "font",
        ResourceType::Document => "document",
        ResourceType::Other => "other",
    }
}

fn generate_synthetic_corpus(count: usize) -> Vec<CorpusRequest> {
    let templates = [
        (
            "https://googleads.g.doubleclick.net/pagead/ads?slot=",
            "https://www.cnn.com/world",
            ResourceType::Script,
        ),
        (
            "https://cdn.taboola.com/libtrc/loader.js?v=",
            "https://www.forbes.com/business",
            ResourceType::Script,
        ),
        (
            "https://www.google-analytics.com/analytics.js?t=",
            "https://shop.example.org/cart",
            ResourceType::Script,
        ),
        (
            "https://cdn.publisher.test/static/app.bundle.js?v=",
            "https://www.publisher.test/article",
            ResourceType::Script,
        ),
        (
            "https://api.publisher.test/v1/feed?page=",
            "https://www.publisher.test/article",
            ResourceType::XmlHttpRequest,
        ),
        (
            "https://engine.ad-delivery.net/loader.js?r=",
            "https://news.example.com/",
            ResourceType::Script,
        ),
        (
            "https://pixel.rubiconproject.com/tap.php?id=",
            "https://media.example.net/",
            ResourceType::Image,
        ),
        (
            "https://fonts.gstatic.com/s/inter/v12/font.woff2?n=",
            "https://docs.example.com/",
            ResourceType::Font,
        ),
    ];

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let (url_prefix, source, rt) = templates[i % templates.len()];
        out.push(CorpusRequest {
            url: format!("{url_prefix}{i}"),
            source_url: source.to_string(),
            resource_type: rt,
            brave_type: to_brave_type(rt).to_string(),
        });
    }
    out
}

fn render_markdown_backlog(report: &FuzzReport) -> String {
    let mut md = String::new();
    md.push_str("# Sieve Differential Fuzz Triage Backlog\n\n");
    md.push_str(&format!(
        "- **Total Requests:** {}\n- **Throughput:** {:.0} URLs/sec ({:.1} ms)\n- **Exact Agreements:** {}\n- **False Negatives:** {}\n- **False Positives:** {} (Critical: {})\n\n",
        report.total_requests,
        report.urls_per_sec,
        report.elapsed_ms,
        report.exact_agreements,
        report.false_negatives,
        report.false_positives,
        report.critical_false_positives
    ));
    if report.ranked_clusters.is_empty() {
        md.push_str("No discrepancies detected against Brave `adblock-rust`.\n");
        return md;
    }
    md.push_str("## Ranked Clusters\n\n");
    for (idx, c) in report.ranked_clusters.iter().enumerate() {
        md.push_str(&format!(
            "### {}. {:?} — {:?} ({} hits)\n",
            idx + 1,
            c.fault,
            c.root_cause,
            c.count
        ));
        for s in &c.samples {
            md.push_str(&format!(
                "- `{}` (`{}`) | Sieve: `{}` (`{}`) vs Brave: `{}` (`{}`)\n",
                s.url,
                s.resource_type,
                s.sieve_verdict,
                s.sieve_rule.as_deref().unwrap_or("none"),
                s.brave_matched,
                s.brave_filter.as_deref().unwrap_or("none"),
            ));
        }
        md.push('\n');
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differential_parity_against_brave_adblock_on_starter_rules() {
        let rules = include_str!("../../../lists/starter-rules.txt");
        let sieve = SieveEngine::from_filter_list(rules, 0);
        let brave = BraveEngine::new_with_list_text(rules);
        let corpus = generate_synthetic_corpus(200);
        let report = run_differential(&sieve, &brave, &corpus);
        assert_eq!(report.critical_false_positives, 0);
        assert_eq!(report.false_positives, 0);
        assert_eq!(report.false_negatives, 0);
        assert_eq!(report.exact_agreements, 200);
    }
}

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use sieve_engine_core::{
    CandidateOutcome, Engine, NetworkRule, RequestContext, ResourceType, Verdict, flags,
    parse_filter_list,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "sieve-cli",
    version,
    about = "Sieve filter list compiler, linter, tracer, fixture replayer, and MV3 DNR exporter"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Compile raw filter lists into a zero-copy ADBL v1 binary snapshot (.bin).
    Compile {
        /// One or more source filter list files.
        #[arg(short, long)]
        input: Vec<PathBuf>,
        /// Optional directories of `.txt` filter lists to include (sorted).
        #[arg(long)]
        input_dir: Vec<PathBuf>,
        /// Output snapshot binary path.
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Lint filter list files and report syntax warnings or $badfilter cancellations.
    Lint {
        #[arg(short, long, required = true)]
        input: Vec<PathBuf>,
    },
    /// Match a single URL against a binary snapshot or raw filter list.
    Match {
        #[arg(long, conflicts_with = "rules")]
        snapshot: Option<PathBuf>,
        #[arg(long, conflicts_with = "snapshot")]
        rules: Option<PathBuf>,
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "https://example.com/")]
        source: String,
        #[arg(long = "type", default_value = "script")]
        resource_type: String,
        /// Print full Candidate Funnel trace.
        #[arg(long)]
        trace: bool,
    },
    /// Replay exported .fixture.json regression bundles deterministically.
    Replay {
        #[arg(long, conflicts_with = "rules")]
        snapshot: Option<PathBuf>,
        #[arg(long, conflicts_with = "snapshot")]
        rules: Option<PathBuf>,
        #[arg(long, required = true)]
        fixture: Vec<PathBuf>,
    },
    /// Export high-priority network rules to Chrome MV3 declarativeNetRequest JSON ruleset(s).
    DnrExport {
        #[arg(short, long)]
        input: Vec<PathBuf>,
        #[arg(long)]
        input_dir: Vec<PathBuf>,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = 30_000)]
        max_rules: usize,
        /// Number of static ruleset shards (each up to `max_rules` rules).
        #[arg(long, default_value_t = 5)]
        shards: usize,
    },
    /// Export rules to Apple Safari Content Blocker JSON format (iOS / macOS Safari, up to 150k rules).
    SafariExport {
        #[arg(short, long)]
        input: Vec<PathBuf>,
        #[arg(long)]
        input_dir: Vec<PathBuf>,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = 150_000)]
        max_rules: usize,
    },
    /// Fetch enabled upstream filter lists declared in lists/sources.json.
    Fetch {
        #[arg(long, default_value = "lists/sources.json")]
        sources: PathBuf,
        #[arg(long, default_value = "lists/upstream")]
        out_dir: PathBuf,
    },
}

#[derive(Debug, Deserialize)]
struct SourcesManifest {
    lists: Vec<SourceListEntry>,
}

#[derive(Debug, Deserialize)]
struct SourceListEntry {
    id: String,
    name: String,
    url: String,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureBundle {
    test_case: String,
    url: String,
    #[serde(default)]
    requests: Vec<FixtureRequest>,
    #[serde(default)]
    expected_hidden_selectors: Vec<String>,
    #[serde(default)]
    sandbox_rules: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FixtureRequest {
    url: String,
    #[serde(rename = "type")]
    resource_type: String,
    expected_verdict: String,
    #[serde(default)]
    expected_redirect: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DnrRule {
    id: u32,
    priority: u32,
    action: DnrAction,
    condition: DnrCondition,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DnrAction {
    #[serde(rename = "type")]
    action_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect: Option<DnrRedirect>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DnrRedirect {
    #[serde(skip_serializing_if = "Option::is_none")]
    transform: Option<DnrUrlTransform>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DnrUrlTransform {
    query_transform: DnrQueryTransform,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DnrQueryTransform {
    remove_params: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DnrCondition {
    #[serde(skip_serializing_if = "Option::is_none")]
    url_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    regex_filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_types: Option<Vec<&'static str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    domain_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    initiator_domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    excluded_initiator_domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_url_filter_case_sensitive: Option<bool>,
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
    match cli.command {
        Commands::Compile {
            input,
            input_dir,
            output,
        } => {
            let paths = expand_inputs(&input, &input_dir)?;
            cmd_compile(&paths, &output)
        }
        Commands::Lint { input } => cmd_lint(&input),
        Commands::Match {
            snapshot,
            rules,
            url,
            source,
            resource_type,
            trace,
        } => cmd_match(snapshot.as_deref(), rules.as_deref(), &url, &source, &resource_type, trace),
        Commands::Replay {
            snapshot,
            rules,
            fixture,
        } => cmd_replay(snapshot.as_deref(), rules.as_deref(), &fixture),
        Commands::DnrExport {
            input,
            input_dir,
            output,
            max_rules,
            shards,
        } => {
            let paths = expand_inputs(&input, &input_dir)?;
            cmd_dnr_export(&paths, &output, max_rules, shards.max(1))
        }
        Commands::SafariExport {
            input,
            input_dir,
            output,
            max_rules,
        } => {
            let paths = expand_inputs(&input, &input_dir)?;
            cmd_safari_export(&paths, &output, max_rules)
        }
        Commands::Fetch { sources, out_dir } => cmd_fetch(&sources, &out_dir),
    }
}

fn expand_inputs(inputs: &[PathBuf], dirs: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut paths: Vec<PathBuf> = inputs.to_vec();
    for dir in dirs {
        if !dir.exists() {
            continue;
        }
        let mut dir_files = Vec::new();
        for entry in fs::read_dir(dir)
            .map_err(|e| format!("failed to read directory '{}': {e}", dir.display()))?
        {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("txt") {
                dir_files.push(path);
            }
        }
        dir_files.sort();
        paths.extend(dir_files);
    }
    if paths.is_empty() {
        return Err("no input filter list files provided".into());
    }
    Ok(paths)
}

fn cmd_fetch(sources_path: &Path, out_dir: &Path) -> Result<(), String> {
    let raw = fs::read_to_string(sources_path)
        .map_err(|e| format!("failed to read '{}': {e}", sources_path.display()))?;
    let manifest: SourcesManifest = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid sources JSON '{}': {e}", sources_path.display()))?;

    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create '{}': {e}", out_dir.display()))?;

    for entry in manifest.lists.iter().filter(|l| l.enabled) {
        let dest = out_dir.join(format!("{}.txt", entry.id));
        let status = std::process::Command::new("curl")
            .args(["-fsSL", "--retry", "2", "-o"])
            .arg(&dest)
            .arg(&entry.url)
            .status()
            .map_err(|e| format!("failed to spawn curl for {}: {e}", entry.name))?;
        if !status.success() {
            return Err(format!("curl failed fetching {} ({})", entry.name, entry.url));
        }
        let content = fs::read_to_string(&dest).unwrap_or_default();
        println!(
            "Fetched {} ({} lines) -> {}",
            entry.name,
            content.lines().count(),
            dest.display()
        );
    }
    Ok(())
}

fn read_inputs(paths: &[PathBuf]) -> Result<Vec<(u16, String)>, String> {
    let mut out = Vec::with_capacity(paths.len());
    for (idx, path) in paths.iter().enumerate() {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        out.push((idx as u16, content));
    }
    Ok(out)
}

fn load_engine(snapshot: Option<&Path>, rules: Option<&Path>) -> Result<Engine, String> {
    if let Some(snap_path) = snapshot {
        let bytes = fs::read(snap_path)
            .map_err(|e| format!("failed to read snapshot '{}': {e}", snap_path.display()))?;
        let t0 = Instant::now();
        let engine = Engine::from_snapshot_bytes(&bytes, true)
            .map_err(|e| format!("invalid snapshot '{}': {e}", snap_path.display()))?;
        eprintln!(
            "Loaded snapshot {} ({} bytes) in {:.2} ms",
            snap_path.display(),
            bytes.len(),
            t0.elapsed().as_secs_f64() * 1000.0
        );
        Ok(engine)
    } else if let Some(rules_path) = rules {
        let text = fs::read_to_string(rules_path)
            .map_err(|e| format!("failed to read rules '{}': {e}", rules_path.display()))?;
        Ok(Engine::from_filter_list(&text, 0))
    } else {
        Err("specify either --snapshot <file.bin> or --rules <list.txt>".into())
    }
}

fn cmd_compile(inputs: &[PathBuf], output: &Path) -> Result<(), String> {
    let t0 = Instant::now();
    let loaded = read_inputs(inputs)?;
    let refs: Vec<(u16, &str)> = loaded.iter().map(|(id, s)| (*id, s.as_str())).collect();
    let engine = Engine::from_filter_lists(&refs);
    let bytes = engine
        .to_snapshot_bytes()
        .map_err(|e| format!("snapshot serialization failed: {e}"))?;

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    fs::write(output, &bytes)
        .map_err(|e| format!("failed to write '{}': {e}", output.display()))?;

    let stats = engine.stats();
    println!(
        "Compiled {} network + {} cosmetic + {} scriptlet rules -> {} ({} bytes) in {:.2} ms",
        stats.network_rule_count,
        stats.cosmetic_rule_count,
        stats.scriptlet_rule_count,
        output.display(),
        bytes.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );
    Ok(())
}

fn cmd_lint(inputs: &[PathBuf]) -> Result<(), String> {
    let mut total_warnings = 0usize;
    for (idx, path) in inputs.iter().enumerate() {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        let report = parse_filter_list(&text, idx as u16);
        println!(
            "{}: {} network, {} cosmetic, {} scriptlet, {} badfilter-cancelled, {} warnings",
            path.display(),
            report.network_rules.len(),
            report.cosmetic_rules.len(),
            report.scriptlet_rules.len(),
            report.badfilter_nullified,
            report.warnings.len()
        );
        for w in &report.warnings {
            eprintln!("  line {}: {} -> {}", w.line, w.reason, w.raw);
        }
        total_warnings += report.warnings.len();
    }
    if total_warnings > 0 {
        Err(format!("{total_warnings} lint warning(s) found"))
    } else {
        Ok(())
    }
}

fn cmd_match(
    snapshot: Option<&Path>,
    rules: Option<&Path>,
    url: &str,
    source: &str,
    resource_type: &str,
    trace: bool,
) -> Result<(), String> {
    let engine = load_engine(snapshot, rules)?;
    let rt = ResourceType::from_name(resource_type)
        .ok_or_else(|| format!("unknown resource type '{resource_type}'"))?;
    let ctx = RequestContext {
        url,
        source_url: source,
        resource_type: rt,
    };

    let t0 = Instant::now();
    if trace {
        let traced = engine.match_request_traced(&ctx);
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        println!("Decision Trace: {url}");
        print!("Verdict: {:?}", traced.result.verdict);
        if let Some(ref win) = traced.result.winning_rule {
            println!(" by Filter: {} (list #{}, line {})", win.raw, win.source_list, win.source_line);
        } else {
            println!();
        }
        if let Some(ref red) = traced.result.redirect_target {
            println!("Redirect Surrogate: {red}");
        }
        if let Some(ref rw) = traced.result.rewritten_url {
            println!("Rewritten URL: {rw}");
        }
        println!("Latency: {elapsed_us:.2} us");
        println!("\n[Candidate Funnel]");
        println!("Total Rules Scanned: {} candidates", traced.candidates_scanned);
        for (i, c) in traced.candidates.iter().enumerate() {
            let prefix = if i + 1 == traced.candidates.len() {
                "└──"
            } else {
                "├──"
            };
            let status = match c.outcome {
                CandidateOutcome::Matched => "MATCHED",
                CandidateOutcome::Rejected => "REJECTED",
            };
            println!("{prefix} {}. {} ── {status} ({})", i + 1, c.raw, c.reason);
        }
        println!("\nPrecedence Outcome: {}", traced.precedence_summary);
    } else {
        let res = engine.match_request(&ctx);
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "url": url,
                "sourceUrl": source,
                "resourceType": rt.as_str(),
                "elapsedUs": elapsed_us,
                "result": res,
            }))
            .unwrap()
        );
    }
    Ok(())
}

fn cmd_replay(
    snapshot: Option<&Path>,
    rules: Option<&Path>,
    fixtures: &[PathBuf],
) -> Result<(), String> {
    let base_engine = load_engine(snapshot, rules)?;
    let mut passed = 0usize;
    let mut failed = 0usize;

    for path in fixtures {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read fixture '{}': {e}", path.display()))?;
        let bundle: FixtureBundle = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid fixture JSON '{}': {e}", path.display()))?;

        let mut engine = base_engine.clone();
        if let Some(ref sb) = bundle.sandbox_rules {
            engine.set_sandbox_rules(sb);
        }

        let mut case_ok = true;
        for req in &bundle.requests {
            let rt = ResourceType::from_name(&req.resource_type).unwrap_or(ResourceType::Other);
            let res = engine.match_request(&RequestContext {
                url: &req.url,
                source_url: &bundle.url,
                resource_type: rt,
            });
            let actual_verdict = verdict_str(res.verdict);
            if !actual_verdict.eq_ignore_ascii_case(&req.expected_verdict) {
                eprintln!(
                    "FAIL [{}] {}: expected verdict {}, got {}",
                    bundle.test_case, req.url, req.expected_verdict, actual_verdict
                );
                case_ok = false;
            }
            if let Some(ref exp_red) = req.expected_redirect
                && res.redirect_target.as_deref() != Some(exp_red.as_str())
            {
                eprintln!(
                    "FAIL [{}] {}: expected redirect {:?}, got {:?}",
                    bundle.test_case, req.url, exp_red, res.redirect_target
                );
                case_ok = false;
            }
        }

        if !bundle.expected_hidden_selectors.is_empty() {
            let host = sieve_engine_core::ir::extract_host_from_url(&bundle.url).unwrap_or("");
            let cos = engine.cosmetic_for_hostname(host);
            for sel in &bundle.expected_hidden_selectors {
                if !cos.css_selectors.contains(sel) {
                    eprintln!(
                        "FAIL [{}]: expected hidden selector '{}' not active for host '{}'",
                        bundle.test_case, sel, host
                    );
                    case_ok = false;
                }
            }
        }

        if case_ok {
            println!("PASS [{}] ({})", bundle.test_case, path.display());
            passed += 1;
        } else {
            failed += 1;
        }
    }

    println!("Replay complete: {passed} passed, {failed} failed");
    if failed > 0 {
        Err(format!("{failed} fixture(s) failed"))
    } else {
        Ok(())
    }
}

fn cmd_dnr_export(
    inputs: &[PathBuf],
    output: &Path,
    max_rules_per_shard: usize,
    shards: usize,
) -> Result<(), String> {
    let loaded = read_inputs(inputs)?;
    let total_cap = max_rules_per_shard.saturating_mul(shards);
    let mut all_dnr_rules = Vec::new();
    let mut seen_keys = std::collections::HashSet::<u64>::new();

    for (list_id, text) in &loaded {
        let report = parse_filter_list(text, *list_id);
        for rule in &report.network_rules {
            if all_dnr_rules.len() >= total_cap {
                break;
            }
            if !seen_keys.insert(rule.canonical_hash) {
                continue;
            }
            let local_id = (all_dnr_rules.len() % max_rules_per_shard) as u32 + 1;
            if let Some(dnr) = network_rule_to_dnr(rule, local_id) {
                all_dnr_rules.push(dnr);
            }
        }
    }

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }

    let stem = output
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("dnr-ruleset");
    let ext = output.extension().and_then(|s| s.to_str()).unwrap_or("json");
    let parent = output.parent().unwrap_or_else(|| Path::new("."));

    for shard_idx in 0..shards {
        let start = shard_idx * max_rules_per_shard;
        let end = ((shard_idx + 1) * max_rules_per_shard).min(all_dnr_rules.len());
        let slice = if start < all_dnr_rules.len() {
            &all_dnr_rules[start..end]
        } else {
            &[]
        };
        let shard_path = if shard_idx == 0 {
            output.to_path_buf()
        } else {
            parent.join(format!("{stem}-{}.{ext}", shard_idx + 1))
        };
        let json = serde_json::to_string(slice)
            .map_err(|e| format!("failed to serialize DNR ruleset: {e}"))?;
        fs::write(&shard_path, json)
            .map_err(|e| format!("failed to write '{}': {e}", shard_path.display()))?;
    }

    println!(
        "Exported {} Chrome MV3 declarativeNetRequest rules across {} shard(s) -> {}",
        all_dnr_rules.len(),
        shards,
        output.display()
    );
    Ok(())
}

fn is_valid_dnr_domain(d: &str) -> bool {
    !d.is_empty()
        && d.is_ascii()
        && !d.contains('*')
        && !d.starts_with('-')
        && !d.ends_with('-')
        && d.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn network_rule_to_dnr(rule: &NetworkRule, id: u32) -> Option<DnrRule> {
    if (rule.flags & flags::HAS_CSP) != 0 {
        return None;
    }

    // Validate `$domain=` initiator constraints for Chrome MV3 DNR
    let initiator_domains = if !rule.include_domain_names.is_empty() {
        let valid: Vec<String> = rule
            .include_domain_names
            .iter()
            .filter(|d| is_valid_dnr_domain(d))
            .cloned()
            .collect();
        if valid.is_empty() {
            return None;
        }
        Some(valid)
    } else {
        None
    };

    let excluded_initiator_domains = if !rule.exclude_domain_names.is_empty() {
        let valid: Vec<String> = rule
            .exclude_domain_names
            .iter()
            .filter(|d| is_valid_dnr_domain(d))
            .cloned()
            .collect();
        if valid.is_empty() {
            None
        } else {
            Some(valid)
        }
    } else {
        None
    };

    let priority = if rule.is_important() {
        3
    } else if rule.is_exception() {
        2
    } else {
        1
    };

    let action = if rule.is_exception() {
        DnrAction {
            action_type: "allow".into(),
            redirect: None,
        }
    } else if let Some(sieve_engine_core::RemoveParamSpec::Exact(ref param)) = rule.removeparam {
        DnrAction {
            action_type: "redirect".into(),
            redirect: Some(DnrRedirect {
                transform: Some(DnrUrlTransform {
                    query_transform: DnrQueryTransform {
                        remove_params: vec![param.clone()],
                    },
                }),
            }),
        }
    } else if (rule.flags & flags::HAS_REMOVEPARAM) != 0 {
        return None;
    } else {
        DnrAction {
            action_type: "block".into(),
            redirect: None,
        }
    };

    let (url_filter, regex_filter) = if rule.is_regex() {
        // Chrome DNR rejects RE2-incompatible or overly broad regexes; delegate regexes to WASM shadow/content
        return None;
    } else if rule.pattern.is_empty() || rule.pattern == "*" {
        // Chrome MV3 DNR rejects `urlFilter: "*"`; omit `urlFilter` to match all URLs.
        (None, None)
    } else {
        let mut uf = String::new();
        if (rule.flags & flags::DOMAIN_ANCHOR) != 0 {
            uf.push_str("||");
        } else if (rule.flags & flags::LEFT_ANCHOR) != 0 {
            uf.push('|');
        }
        uf.push_str(&rule.pattern);
        if (rule.flags & flags::RIGHT_ANCHOR) != 0 {
            uf.push('|');
        }
        // Chrome DNR urlFilter must be pure ASCII
        if !uf.is_ascii() {
            return None;
        }
        (Some(uf), None)
    };

    let resource_types = extract_dnr_resource_types(rule.flags).or_else(|| {
        if (rule.flags & flags::HAS_REMOVEPARAM) != 0 {
            Some(vec!["main_frame", "sub_frame", "xmlhttprequest"])
        } else {
            None
        }
    });
    let domain_type = if (rule.flags & flags::THIRD_PARTY) != 0 {
        Some("thirdParty")
    } else if (rule.flags & flags::FIRST_PARTY) != 0 {
        Some("firstParty")
    } else {
        None
    };

    let is_url_filter_case_sensitive = if url_filter.is_some() {
        Some(rule.match_case())
    } else {
        None
    };

    Some(DnrRule {
        id,
        priority,
        action,
        condition: DnrCondition {
            url_filter,
            regex_filter,
            resource_types,
            domain_type,
            initiator_domains,
            excluded_initiator_domains,
            is_url_filter_case_sensitive,
        },
    })
}

fn extract_dnr_resource_types(f: u64) -> Option<Vec<&'static str>> {
    if (f & flags::HAS_TYPE_INCLUDE) == 0 {
        return None;
    }
    let mut out = Vec::new();
    let pairs = [
        (flags::TYPE_SCRIPT, "script"),
        (flags::TYPE_IMAGE, "image"),
        (flags::TYPE_STYLESHEET, "stylesheet"),
        (flags::TYPE_OBJECT, "object"),
        (flags::TYPE_XMLHTTPREQUEST, "xmlhttprequest"),
        (flags::TYPE_SUBDOCUMENT, "sub_frame"),
        (flags::TYPE_PING, "ping"),
        (flags::TYPE_WEBSOCKET, "websocket"),
        (flags::TYPE_MEDIA, "media"),
        (flags::TYPE_FONT, "font"),
        (flags::TYPE_DOCUMENT, "main_frame"),
        (flags::TYPE_OTHER, "other"),
    ];
    for (bit, name) in pairs {
        if (f & bit) != 0 {
            out.push(name);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn verdict_str(v: Verdict) -> &'static str {
    match v {
        Verdict::Blocked => "BLOCKED",
        Verdict::AllowedByException => "ALLOWED_BY_EXCEPTION",
        Verdict::Redirected => "REDIRECTED",
        Verdict::ParamStripped => "PARAM_STRIPPED",
        Verdict::Unmodified => "UNMODIFIED",
    }
}

#[derive(Debug, Serialize)]
struct SafariRule {
    trigger: SafariTrigger,
    action: SafariAction,
}

#[derive(Debug, Serialize)]
struct SafariTrigger {
    #[serde(rename = "url-filter")]
    url_filter: String,
    #[serde(rename = "url-filter-is-case-sensitive", skip_serializing_if = "Option::is_none")]
    case_sensitive: Option<bool>,
    #[serde(rename = "resource-type", skip_serializing_if = "Option::is_none")]
    resource_type: Option<Vec<&'static str>>,
    #[serde(rename = "load-type", skip_serializing_if = "Option::is_none")]
    load_type: Option<Vec<&'static str>>,
    #[serde(rename = "if-domain", skip_serializing_if = "Option::is_none")]
    if_domain: Option<Vec<String>>,
    #[serde(rename = "unless-domain", skip_serializing_if = "Option::is_none")]
    unless_domain: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
struct SafariAction {
    #[serde(rename = "type")]
    action_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    selector: Option<String>,
}

fn cmd_safari_export(inputs: &[PathBuf], output: &Path, max_rules: usize) -> Result<(), String> {
    let loaded = read_inputs(inputs)?;
    let mut blocking_rules = Vec::new();
    let mut exception_rules = Vec::new();
    let mut cosmetic_rules = Vec::new();

    for (list_id, text) in &loaded {
        let report = parse_filter_list(text, *list_id);

        for rule in &report.network_rules {
            if let Some(sr) = network_rule_to_safari(rule) {
                if rule.is_exception() {
                    exception_rules.push(sr);
                } else {
                    blocking_rules.push(sr);
                }
            }
        }

        for cos in &report.cosmetic_rules {
            if cos.is_exception || cos.is_procedural() || !cos.base_selector.is_ascii() {
                continue;
            }
            // WebKit Content Blocker allows at most one of if-domain / unless-domain per rule
            let if_domain = if !cos.include_domain_names.is_empty() {
                let valid: Vec<String> = cos
                    .include_domain_names
                    .iter()
                    .filter(|d| is_valid_dnr_domain(d))
                    .map(|d| format!("*{d}"))
                    .collect();
                if valid.is_empty() {
                    continue;
                }
                Some(valid)
            } else {
                None
            };
            cosmetic_rules.push(SafariRule {
                trigger: SafariTrigger {
                    url_filter: ".*".to_string(),
                    case_sensitive: None,
                    resource_type: None,
                    load_type: None,
                    if_domain,
                    unless_domain: None,
                },
                action: SafariAction {
                    action_type: "css-display-none",
                    selector: Some(cos.base_selector.clone()),
                },
            });
        }
    }

    // Safari evaluates rules in order: blocking rules first, then exceptions (`ignore-previous-rules`),
    // then cosmetic `css-display-none` rules.
    let mut out = Vec::with_capacity(max_rules.min(
        blocking_rules.len() + exception_rules.len() + cosmetic_rules.len(),
    ));
    let block_budget = max_rules.saturating_sub(exception_rules.len().min(10_000) + cosmetic_rules.len().min(30_000));
    out.extend(blocking_rules.into_iter().take(block_budget));
    out.extend(exception_rules.into_iter().take(max_rules.saturating_sub(out.len())));
    out.extend(cosmetic_rules.into_iter().take(max_rules.saturating_sub(out.len())));

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    let json = serde_json::to_string(&out)
        .map_err(|e| format!("failed to serialize Safari ruleset: {e}"))?;
    fs::write(output, json).map_err(|e| format!("failed to write '{}': {e}", output.display()))?;

    println!(
        "Exported {} Safari Content Blocker rules -> {}",
        out.len(),
        output.display()
    );
    Ok(())
}

fn network_rule_to_safari(rule: &NetworkRule) -> Option<SafariRule> {
    if (rule.flags & (flags::HAS_CSP | flags::HAS_REMOVEPARAM | flags::IS_REGEX)) != 0 {
        return None;
    }
    if rule.pattern.is_empty() || !rule.pattern.is_ascii() {
        return None;
    }

    // Safari Content Blocker forbids specifying BOTH `if-domain` and `unless-domain` on one rule
    let (if_domain, unless_domain) = if !rule.include_domain_names.is_empty() {
        if !rule.exclude_domain_names.is_empty() {
            return None;
        }
        let valid: Vec<String> = rule
            .include_domain_names
            .iter()
            .filter(|d| is_valid_dnr_domain(d))
            .map(|d| format!("*{d}"))
            .collect();
        if valid.is_empty() {
            return None;
        }
        (Some(valid), None)
    } else if !rule.exclude_domain_names.is_empty() {
        let valid: Vec<String> = rule
            .exclude_domain_names
            .iter()
            .filter(|d| is_valid_dnr_domain(d))
            .map(|d| format!("*{d}"))
            .collect();
        if valid.is_empty() {
            (None, None)
        } else {
            (None, Some(valid))
        }
    } else {
        (None, None)
    };

    let url_filter = pattern_to_safari_regex(rule);
    if !url_filter.is_ascii() {
        return None;
    }

    let load_type = if (rule.flags & flags::THIRD_PARTY) != 0 {
        Some(vec!["third-party"])
    } else if (rule.flags & flags::FIRST_PARTY) != 0 {
        Some(vec!["first-party"])
    } else {
        None
    };

    let resource_type = extract_safari_resource_types(rule.flags);

    Some(SafariRule {
        trigger: SafariTrigger {
            url_filter,
            case_sensitive: if rule.match_case() { Some(true) } else { None },
            resource_type,
            load_type,
            if_domain,
            unless_domain,
        },
        action: SafariAction {
            action_type: if rule.is_exception() {
                "ignore-previous-rules"
            } else {
                "block"
            },
            selector: None,
        },
    })
}

fn pattern_to_safari_regex(rule: &NetworkRule) -> String {
    let mut regex = String::with_capacity(rule.pattern.len() + 32);
    if (rule.flags & flags::DOMAIN_ANCHOR) != 0 {
        regex.push_str("^https?://([^/]+\\.)?");
    } else if (rule.flags & flags::LEFT_ANCHOR) != 0 {
        regex.push('^');
    }

    for ch in rule.pattern.chars() {
        match ch {
            '*' => regex.push_str(".*"),
            '^' => regex.push_str("([/:?#]|$)"),
            '.' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '\\' | '|' | '$' => {
                regex.push('\\');
                regex.push(ch);
            }
            c => regex.push(c),
        }
    }

    if (rule.flags & flags::RIGHT_ANCHOR) != 0 {
        regex.push('$');
    }
    regex
}

fn extract_safari_resource_types(f: u64) -> Option<Vec<&'static str>> {
    if (f & flags::HAS_TYPE_INCLUDE) == 0 {
        return None;
    }
    let mut out = Vec::new();
    let pairs = [
        (flags::TYPE_DOCUMENT, "document"),
        (flags::TYPE_IMAGE, "image"),
        (flags::TYPE_STYLESHEET, "style-sheet"),
        (flags::TYPE_SCRIPT, "script"),
        (flags::TYPE_FONT, "font"),
        (flags::TYPE_XMLHTTPREQUEST, "raw"),
        (flags::TYPE_WEBSOCKET, "raw"),
        (flags::TYPE_PING, "raw"),
        (flags::TYPE_MEDIA, "media"),
        (flags::TYPE_SUBDOCUMENT, "document"),
    ];
    for (bit, name) in pairs {
        if (f & bit) != 0 && !out.contains(&name) {
            out.push(name);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

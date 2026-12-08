pub mod index;
pub mod ir;
pub mod matcher;
pub mod parser;
pub mod scriptlets;
pub mod snapshot;

pub use index::{
    CosmeticIndex, CosmeticLookupResult, DomainTrie, ScriptletMatch, TokenBucket, TokenIndex,
    TrieNode,
};
pub use ir::{
    CosmeticRule, NetworkRule, ParsedRule, ProceduralOp, RemoveParamSpec, ResourceType, RuleId,
    ScriptletRule, flags,
};
pub use matcher::{
    CandidateOutcome, CandidateStage, CandidateTrace, Engine, EngineStats, FlatNetworkRule,
    MatchResult, MatchedRuleInfo, RequestContext, TracedMatchResult, Verdict,
};
pub use parser::{ParseReport, ParseWarning, parse_filter_list, parse_rule};
pub use scriptlets::{ScriptletDescriptor, ScriptletError, ValidatedScriptlet, validate_scriptlet};
pub use snapshot::{SNAPSHOT_MAGIC, SNAPSHOT_SCHEMA_VERSION, SnapshotError, SnapshotHeader};

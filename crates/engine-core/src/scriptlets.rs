use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Metadata describing an audited, pre-approved scriptlet template.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScriptletDescriptor {
    pub canonical_name: &'static str,
    pub aliases: &'static [&'static str],
    pub min_args: usize,
    pub max_args: usize,
    pub description: &'static str,
}

/// Registry of audited MAIN-world scriptlets. No dynamic `eval` or arbitrary JS is permitted.
pub const SCRIPTLET_REGISTRY: &[ScriptletDescriptor] = &[
    ScriptletDescriptor {
        canonical_name: "abort-on-property-read",
        aliases: &["aopr", "abort-on-property-read.js"],
        min_args: 1,
        max_args: 1,
        description: "Installs a getter trap on a property path that aborts execution when read.",
    },
    ScriptletDescriptor {
        canonical_name: "abort-on-property-write",
        aliases: &["aopw", "abort-on-property-write.js"],
        min_args: 1,
        max_args: 1,
        description: "Installs a setter trap on a property path to prevent anti-adblock initialization.",
    },
    ScriptletDescriptor {
        canonical_name: "abort-current-inline-script",
        aliases: &["acis", "abort-current-inline-script.js"],
        min_args: 1,
        max_args: 2,
        description: "Aborts inline scripts matching a property access and optional text needle.",
    },
    ScriptletDescriptor {
        canonical_name: "set-constant",
        aliases: &["set", "set-constant.js"],
        min_args: 2,
        max_args: 2,
        description: "Stubs a global or nested property to an audited constant primitive or noop.",
    },
    ScriptletDescriptor {
        canonical_name: "no-setTimeout-if",
        aliases: &["nostif", "nano-setTimeout-booster", "no-setTimeout-if.js"],
        min_args: 1,
        max_args: 2,
        description: "Neutralizes setTimeout timers whose callback matches a target pattern.",
    },
    ScriptletDescriptor {
        canonical_name: "no-setInterval-if",
        aliases: &["nosiif", "nano-sib", "no-setInterval-if.js"],
        min_args: 1,
        max_args: 2,
        description: "Neutralizes setInterval timers whose callback matches a target pattern.",
    },
    ScriptletDescriptor {
        canonical_name: "json-prune",
        aliases: &["json-prune.js"],
        min_args: 1,
        max_args: 3,
        description: "Strips specified nested telemetry/ad paths from JSON.parse / Response.json payloads.",
    },
    ScriptletDescriptor {
        canonical_name: "prevent-fetch",
        aliases: &["no-fetch-if", "prevent-fetch.js"],
        min_args: 1,
        max_args: 2,
        description: "Mocks and neutralizes window.fetch calls matching a URL/method signature.",
    },
    ScriptletDescriptor {
        canonical_name: "prevent-xhr",
        aliases: &["no-xhr-if", "prevent-xhr.js"],
        min_args: 1,
        max_args: 2,
        description: "Mocks and neutralizes XMLHttpRequest calls matching a URL signature.",
    },
];

/// Allowed constant tokens for `set-constant` to prevent arbitrary code injection.
const ALLOWED_SET_CONSTANTS: &[&str] = &[
    "true",
    "false",
    "null",
    "undefined",
    "noopFunc",
    "trueFunc",
    "falseFunc",
    "emptyObj",
    "emptyArr",
    "emptyStr",
    "''",
    "\"\"",
    "NaN",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScriptletError {
    #[error("unknown or unaudited scriptlet: '{0}'")]
    UnknownScriptlet(String),
    #[error("invalid argument count for '{name}': got {got}, expected {min}..={max}")]
    InvalidArgCount {
        name: String,
        got: usize,
        min: usize,
        max: usize,
    },
    #[error("unsafe or malformed property path argument: '{0}'")]
    InvalidPropertyPath(String),
    #[error("disallowed constant value for set-constant: '{0}'")]
    InvalidConstantValue(String),
    #[error("argument exceeds maximum safe length ({max} bytes) or contains control chars")]
    UnsafeArgument { max: usize },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedScriptlet {
    pub canonical_name: String,
    pub args: Vec<String>,
}

/// Resolves a canonical name or alias against the audited scriptlet registry.
pub fn lookup_scriptlet(name: &str) -> Option<&'static ScriptletDescriptor> {
    let trimmed = name.trim();
    SCRIPTLET_REGISTRY.iter().find(|desc| {
        desc.canonical_name.eq_ignore_ascii_case(trimmed)
            || desc.aliases.iter().any(|a| a.eq_ignore_ascii_case(trimmed))
    })
}

/// Validates a scriptlet invocation and its arguments against strict security rules.
pub fn validate_scriptlet(
    name: &str,
    raw_args: &[String],
) -> Result<ValidatedScriptlet, ScriptletError> {
    const MAX_ARG_LEN: usize = 256;

    let desc = lookup_scriptlet(name)
        .ok_or_else(|| ScriptletError::UnknownScriptlet(name.trim().to_string()))?;

    if raw_args.len() < desc.min_args || raw_args.len() > desc.max_args {
        return Err(ScriptletError::InvalidArgCount {
            name: desc.canonical_name.to_string(),
            got: raw_args.len(),
            min: desc.min_args,
            max: desc.max_args,
        });
    }

    let mut clean_args = Vec::with_capacity(raw_args.len());
    for arg in raw_args {
        let trimmed = arg.trim();
        if trimmed.len() > MAX_ARG_LEN
            || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(ScriptletError::UnsafeArgument { max: MAX_ARG_LEN });
        }
        clean_args.push(trimmed.to_string());
    }

    match desc.canonical_name {
        "abort-on-property-read" | "abort-on-property-write" | "abort-current-inline-script" => {
            if !is_valid_property_path(&clean_args[0]) {
                return Err(ScriptletError::InvalidPropertyPath(clean_args[0].clone()));
            }
        }
        "set-constant" => {
            if !is_valid_property_path(&clean_args[0]) {
                return Err(ScriptletError::InvalidPropertyPath(clean_args[0].clone()));
            }
            if !is_allowed_constant(&clean_args[1]) {
                return Err(ScriptletError::InvalidConstantValue(clean_args[1].clone()));
            }
        }
        _ => {}
    }

    Ok(ValidatedScriptlet {
        canonical_name: desc.canonical_name.to_string(),
        args: clean_args,
    })
}

fn is_valid_property_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    path.split('.').all(|segment| {
        let mut chars = segment.chars();
        match chars.next() {
            Some(first) if first.is_ascii_alphabetic() || first == '_' || first == '$' => {
                chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
            }
            _ => false,
        }
    })
}

fn is_allowed_constant(val: &str) -> bool {
    if ALLOWED_SET_CONSTANTS.contains(&val) {
        return true;
    }
    // Allow bounded integer constants (-32768..=32767)
    val.parse::<i16>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_aliases_and_validates_set_constant() {
        let v = validate_scriptlet("set", &["window.canRunAds".into(), "true".into()]).unwrap();
        assert_eq!(v.canonical_name, "set-constant");
        assert_eq!(v.args, vec!["window.canRunAds", "true"]);

        let v2 = validate_scriptlet("aopr", &["google_ad_status".into()]).unwrap();
        assert_eq!(v2.canonical_name, "abort-on-property-read");
    }

    #[test]
    fn rejects_arbitrary_code_in_scriptlet_args() {
        assert!(matches!(
            validate_scriptlet("set", &["foo".into(), "alert(1)".into()]),
            Err(ScriptletError::InvalidConstantValue(_))
        ));
        assert!(matches!(
            validate_scriptlet("aopr", &["window;alert(1)".into()]),
            Err(ScriptletError::InvalidPropertyPath(_))
        ));
        assert!(matches!(
            validate_scriptlet("eval-evil", &["1".into()]),
            Err(ScriptletError::UnknownScriptlet(_))
        ));
    }
}

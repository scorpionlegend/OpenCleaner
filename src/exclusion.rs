//! Exclusion rules for scanning and cleaning.
//!
//! An [`ExclusionSet`] decides whether a path is excluded from an operation.
//! Rules come in four flavors: substring, path component, extension and
//! wildcard glob. All matching is case-insensitive and treats `\` and `/`
//! as equivalent separators.

use std::path::Path;

/// A single exclusion rule.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExclusionRule {
    /// Case-insensitive substring of the normalized path.
    Contains(String),
    /// Exact path component (case-insensitive), e.g. `node_modules`.
    Component(String),
    /// File extension (case-insensitive, leading dot optional).
    Extension(String),
    /// Wildcard pattern over the normalized path (`*` any run, `?` one char).
    Glob(String),
}

impl ExclusionRule {
    /// Parse a pattern.
    ///
    /// Patterns containing `*` or `?` become [`ExclusionRule::Glob`];
    /// everything else becomes [`ExclusionRule::Contains`].
    pub fn parse(pattern: &str) -> Self {
        if pattern.contains('*') || pattern.contains('?') {
            ExclusionRule::Glob(pattern.to_string())
        } else {
            ExclusionRule::Contains(pattern.to_string())
        }
    }

    /// Whether this rule matches `path`.
    pub fn matches(&self, path: &Path) -> bool {
        match self {
            ExclusionRule::Contains(needle) => normalized_path(path).contains(&normalize(needle)),
            ExclusionRule::Component(name) => path.components().any(|component| match component {
                std::path::Component::Normal(part) => part
                    .to_string_lossy()
                    .eq_ignore_ascii_case(name.trim_matches(['/', '\\'])),
                _ => false,
            }),
            ExclusionRule::Extension(extension) => path.extension().is_some_and(|actual| {
                actual.eq_ignore_ascii_case(extension.trim_start_matches('.'))
            }),
            ExclusionRule::Glob(pattern) => {
                wildcard_match(&normalized_path(path), &normalize(pattern))
            }
        }
    }
}

/// Normalize a path for matching: lowercase, `/` separators.
fn normalized_path(path: &Path) -> String {
    normalize(&path.to_string_lossy())
}

/// Normalize a string for matching: lowercase, `/` separators.
fn normalize(value: &str) -> String {
    value.replace('\\', "/").to_lowercase()
}

/// Simple `*`/`?` wildcard matcher.
///
/// `*` matches any run of characters (including `/`), `?` matches exactly one
/// character.
fn wildcard_match(text: &str, pattern: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();

    let (mut t, mut p) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_text = 0usize;

    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            t += 1;
            p += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            star_text = t;
            p += 1;
        } else if let Some(star_position) = star {
            p = star_position + 1;
            star_text += 1;
            t = star_text;
        } else {
            return false;
        }
    }

    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }

    p == pattern.len()
}

/// A set of exclusion rules.
///
/// Empty by default; an empty set excludes nothing.
#[derive(Debug, Clone, Default)]
pub struct ExclusionSet {
    rules: Vec<ExclusionRule>,
}

impl ExclusionSet {
    /// Create an empty set.
    pub fn new() -> Self {
        ExclusionSet::default()
    }

    /// Create a set by parsing patterns (see [`ExclusionRule::parse`]).
    pub fn from_patterns(patterns: impl IntoIterator<Item = String>) -> Self {
        ExclusionSet {
            rules: patterns
                .into_iter()
                .map(|pattern| ExclusionRule::parse(&pattern))
                .collect(),
        }
    }

    /// Add a rule.
    pub fn add(&mut self, rule: ExclusionRule) {
        self.rules.push(rule);
    }

    /// Parse and add a pattern.
    pub fn add_pattern(&mut self, pattern: &str) {
        self.rules.push(ExclusionRule::parse(pattern));
    }

    /// The rules in this set.
    pub fn rules(&self) -> &[ExclusionRule] {
        &self.rules
    }

    /// Whether `path` is excluded by any rule.
    pub fn is_excluded(&self, path: &Path) -> bool {
        if self.rules.is_empty() {
            return false;
        }

        self.rules.iter().any(|rule| rule.matches(path))
    }

    /// Whether the set contains no rules.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_chooses_glob_for_wildcards() {
        assert_eq!(
            ExclusionRule::parse("*.log"),
            ExclusionRule::Glob("*.log".to_string())
        );
        assert_eq!(
            ExclusionRule::parse("target"),
            ExclusionRule::Contains("target".to_string())
        );
    }

    #[test]
    fn contains_is_case_insensitive_and_separator_agnostic() {
        let rule = ExclusionRule::Contains("Temp".to_string());

        assert!(rule.matches(Path::new("C:\\Users\\x\\TEMP\\file")));
        assert!(rule.matches(Path::new("/home/x/temp/file")));
        assert!(!rule.matches(Path::new("/home/x/projects/file")));
    }

    #[test]
    fn component_matches_exactly_one_component() {
        let rule = ExclusionRule::Component("target".to_string());

        assert!(rule.matches(Path::new("project/target/debug/x")));
        assert!(rule.matches(Path::new("project/TARGET")));
        assert!(!rule.matches(Path::new("project/target-other/x")));
        assert!(!rule.matches(Path::new("project/targeted/x")));
    }

    #[test]
    fn extension_matches_files_only() {
        let rule = ExclusionRule::Extension(".LOG".to_string());

        assert!(rule.matches(Path::new("app.log")));
        assert!(rule.matches(Path::new("app.LOG")));
        assert!(!rule.matches(Path::new("app.txt")));
        assert!(!rule.matches(Path::new("log")));
    }

    #[test]
    fn glob_matches_wildcards() {
        let rule = ExclusionRule::Glob("*.log".to_string());
        assert!(rule.matches(Path::new("/tmp/app.log")));
        assert!(rule.matches(Path::new("C:\\temp\\APP.LOG")));
        assert!(!rule.matches(Path::new("/tmp/app.txt")));

        let nested = ExclusionRule::Glob("target/*".to_string());
        assert!(nested.matches(Path::new("target/debug/x")));
        assert!(!nested.matches(Path::new("other/target/x")));

        let single = ExclusionRule::Glob("file?.tmp".to_string());
        assert!(single.matches(Path::new("file1.tmp")));
        assert!(!single.matches(Path::new("file10.tmp")));
    }

    #[test]
    fn wildcard_matcher_edge_cases() {
        assert!(wildcard_match("abc", "*"));
        assert!(wildcard_match("abc", "a*c"));
        assert!(wildcard_match("abc", "a?c"));
        assert!(wildcard_match("", "*"));
        assert!(wildcard_match("", ""));
        assert!(!wildcard_match("abc", "a?"));
        assert!(!wildcard_match("", "?"));
        assert!(wildcard_match("a/b/c", "a/*"));
    }

    #[test]
    fn empty_set_excludes_nothing() {
        let set = ExclusionSet::new();

        assert!(set.is_empty());
        assert!(!set.is_excluded(Path::new("anything")));
    }

    #[test]
    fn set_combines_rules() {
        let mut set = ExclusionSet::from_patterns(vec!["*.log".to_string()]);
        set.add(ExclusionRule::Component("node_modules".to_string()));
        set.add_pattern("cache");

        assert_eq!(set.rules().len(), 3);
        assert!(set.is_excluded(Path::new("app.log")));
        assert!(set.is_excluded(Path::new("project/node_modules/pkg")));
        assert!(set.is_excluded(Path::new("project/cache/data")));
        assert!(!set.is_excluded(Path::new("project/src/main.rs")));
    }
}

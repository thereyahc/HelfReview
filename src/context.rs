//! Cross-file context: where the names touched by a change are defined or used in other files.
use anyhow::Result;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::sync::LazyLock;

/// path -> text content
pub type Repository = BTreeMap<String, String>;

const MAX_FILE: u64 = 400_000;
const MAX_TOTAL: u64 = 30_000_000;
const MAX_FILES: usize = 5_000;

static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z_][A-Za-z0-9_]{2,}").expect("pattern"));
static DEFINITION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:export\s+|public\s+|private\s+|protected\s+|static\s+|async\s+|pub(?:\([a-z]+\))?\s+)*(?:def|class|function|fn|func|struct|interface|trait|enum)\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)").expect("pattern")
});

const COMMON: &str = "abstract and args assert async await bool boolean break case catch char class const continue data debug \
def default del delete dict elif else enum error except export extends false final finally float for from func function \
global id if impl implements import in include int interface is item key lambda len let list log main map match method mod \
mut name new nil none not null object of on open or package pass path print private protected pub public raise range read \
request response result return self set static str string struct super switch test the this throw throws trait true try tuple \
type typeof undefined use user value var void while with write yield";

/// Text files of a `.tar.gz` repository archive. Nothing is written to disk.
pub fn unpack(archive: &[u8]) -> Result<Repository> {
    let mut out = Repository::new();
    let mut total = 0;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    for entry in tar.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() || entry.size() > MAX_FILE {
            continue;
        }
        let path = entry.path()?.to_string_lossy().into_owned();
        // Archives have one top folder named after the repository.
        let Some((_, path)) = path.split_once('/') else {
            continue;
        };
        total += entry.size();
        if total > MAX_TOTAL || out.len() >= MAX_FILES {
            break;
        }
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        if !bytes.contains(&0) {
            out.insert(
                path.to_string(),
                String::from_utf8_lossy(&bytes).into_owned(),
            );
        }
    }
    Ok(out)
}

/// Names on the changed lines, plus the functions or classes those lines sit in.
pub fn symbols(
    changed_lines: &[String],
    content: Option<&str>,
    added: &BTreeSet<u32>,
) -> BTreeSet<String> {
    let common: HashSet<&str> = COMMON.split_whitespace().collect();
    let mut found: BTreeSet<String> = changed_lines
        .iter()
        .flat_map(|l| NAME.find_iter(l))
        .map(|m| m.as_str().to_string())
        .filter(|n| !common.contains(n.to_ascii_lowercase().as_str()))
        .collect();
    let lines: Vec<&str> = content.unwrap_or("").lines().collect();
    for &n in added {
        let end = (n as usize).min(lines.len());
        if let Some(c) = lines[..end]
            .iter()
            .rev()
            .find_map(|l| DEFINITION.captures(l))
        {
            if !common.contains(&c[1]) {
                found.insert(c[1].to_string());
            }
        }
    }
    found
}

#[derive(Clone, Debug)]
pub struct Snippet {
    pub path: String,
    /// 1-based, inclusive.
    pub start: u32,
    pub end: u32,
    pub names: BTreeSet<String>,
}

/// Snippets from files outside `skip` that define or use any of `names`. Definitions come first.
pub fn related(
    repo: &Repository,
    skip: &HashSet<&str>,
    names: &BTreeSet<String>,
    budget: usize,
) -> Vec<Snippet> {
    // name -> [(is_definition, path, line)]
    let mut hits: HashMap<&str, Vec<(bool, &str, usize)>> = HashMap::new();
    for (path, content) in repo {
        if skip.contains(path.as_str()) {
            continue;
        }
        for (i, line) in content.lines().enumerate() {
            let definition = DEFINITION
                .captures(line)
                .map(|c| c.get(1).map_or("", |m| m.as_str()));
            for m in NAME.find_iter(line) {
                if let Some(name) = names.get(m.as_str()) {
                    let is_definition = definition == Some(name.as_str())
                        || line.trim_start().starts_with(&format!("{name} ="));
                    hits.entry(name).or_default().push((is_definition, path, i));
                }
            }
        }
    }
    let mut wanted: Vec<(bool, &str, usize, &str)> = Vec::new();
    for (name, list) in &hits {
        let files: HashSet<&str> = list.iter().map(|h| h.1).collect();
        let defined = list.iter().any(|h| h.0);
        // A name used all over the project says nothing about this change.
        if files.len() > 25 && !defined {
            continue;
        }
        let mut uses = 0;
        for &(is_definition, path, line) in list {
            if !is_definition {
                uses += 1;
                if uses > 8 {
                    continue;
                }
            }
            wanted.push((is_definition, path, line, name));
        }
    }
    wanted.sort_by(|a, b| (!a.0, a.1, a.2).cmp(&(!b.0, b.1, b.2)));

    let mut out: Vec<Snippet> = Vec::new();
    let mut used = 0;
    for (is_definition, path, line, name) in wanted {
        let lines: Vec<&str> = repo[path].lines().collect();
        let start = line.saturating_sub(3) + 1;
        let end = (line + if is_definition { 25 } else { 4 }).min(lines.len());
        if let Some(s) = out
            .iter_mut()
            .find(|s| s.path == path && start as u32 <= s.end + 1 && end as u32 + 1 >= s.start)
        {
            s.start = s.start.min(start as u32);
            s.end = s.end.max(end as u32);
            s.names.insert(name.to_string());
            continue;
        }
        let size: usize = lines[start - 1..end]
            .iter()
            .map(|l| l.len().min(400) + 8)
            .sum();
        if used + size > budget {
            continue;
        }
        used += size;
        out.push(Snippet {
            path: path.to_string(),
            start: start as u32,
            end: end as u32,
            names: BTreeSet::from([name.to_string()]),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_definitions_and_callers_in_other_files() {
        let repo = Repository::from([
            (
                "app.py".into(),
                "from db import aaaa\n\ndef show(i):\n    return aaaa(i)\n".into(),
            ),
            (
                "db.py".into(),
                "def aaaa(i):\n    return query('x' + i)\n".into(),
            ),
            (
                "routes.py".into(),
                "from app import show\nshow(request.args['i'])\n".into(),
            ),
            ("other.py".into(), "print('nothing')\n".into()),
        ]);
        let names = symbols(
            &["    return aaaa(i)".into()],
            Some(&repo["app.py"]),
            &BTreeSet::from([4]),
        );
        assert!(names.contains("aaaa") && names.contains("show") && !names.contains("return"));
        let found = related(&repo, &HashSet::from(["app.py"]), &names, 10_000);
        let paths: Vec<_> = found.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(paths, ["db.py", "routes.py"]);
    }
}

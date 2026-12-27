//! Unified diff parsing.
#[derive(Clone, Debug, Default)]
pub struct FileDiff {
    pub path: String,
    pub old_path: String,
    pub patch: String,
    /// The host has changes for this file but did not give us their text.
    pub incomplete: bool,
    pub deleted: bool,
}

#[derive(Debug, PartialEq)]
pub struct Line {
    /// Line number in the new file; None for removed lines.
    pub new: Option<u32>,
    pub added: bool,
    pub text: String,
}

fn hunk(line: &str) -> Option<(u32, u32, u32)> {
    let rest = line.strip_prefix("@@ -")?;
    let (ranges, _) = rest.split_once(" @@")?;
    let (old, new) = ranges.split_once(" +")?;
    let range = |s: &str| -> Option<(u32, u32)> {
        let (start, len) = s.split_once(',').unwrap_or((s, "1"));
        Some((start.parse().ok()?, len.parse().ok()?))
    };
    let (_, old_len) = range(old)?;
    let (new_start, new_len) = range(new)?;
    Some((old_len, new_start, new_len))
}

/// Uses hunk lengths, so content that looks like a diff header stays content.
pub fn lines(patch: &str) -> Vec<Line> {
    let (mut out, mut new, mut old_left, mut new_left) = (Vec::new(), 0u32, 0u32, 0u32);
    for raw in patch.lines() {
        if old_left == 0 && new_left == 0 {
            if let Some((o, start, n)) = hunk(raw) {
                (old_left, new, new_left) = (o, start, n);
            }
            continue;
        }
        if raw.starts_with('\\') {
            continue;
        }
        let text = raw.get(1..).unwrap_or("").to_string();
        if raw.starts_with('-') {
            old_left = old_left.saturating_sub(1);
            out.push(Line {
                new: None,
                added: false,
                text,
            });
            continue;
        }
        let added = raw.starts_with('+');
        if !added {
            old_left = old_left.saturating_sub(1);
        }
        new_left = new_left.saturating_sub(1);
        out.push(Line {
            new: Some(new),
            added,
            text,
        });
        new += 1;
    }
    out
}

/// Split a full `git diff` (Bitbucket) into files.
pub fn parse_unified(diff: &str) -> Vec<FileDiff> {
    let marked = format!("\n{diff}");
    marked
        .split("\ndiff --git ")
        .skip(1)
        .map(|chunk| {
            let (mut old, mut new, mut patch) = (String::new(), String::new(), String::new());
            let mut in_patch = false;
            for line in chunk.lines() {
                in_patch |= line.starts_with("@@");
                if in_patch {
                    patch.push_str(line);
                    patch.push('\n');
                } else if let Some(p) = line.strip_prefix("--- ") {
                    old = clean(p);
                } else if let Some(p) = line.strip_prefix("+++ ") {
                    new = clean(p);
                } else if let Some(p) = line.strip_prefix("rename from ") {
                    old = p.to_string();
                } else if let Some(p) = line.strip_prefix("rename to ") {
                    new = p.to_string();
                }
            }
            let deleted = chunk
                .lines()
                .take_while(|l| !l.starts_with("@@"))
                .any(|l| l.starts_with("deleted file mode") || l == "+++ /dev/null");
            if new.is_empty() {
                new = if old.is_empty() {
                    chunk
                        .lines()
                        .next()
                        .and_then(|h| h.split(" b/").nth(1))
                        .unwrap_or("?")
                        .to_string()
                } else {
                    old.clone()
                };
            }
            if old.is_empty() {
                old = new.clone();
            }
            FileDiff {
                path: new,
                old_path: old,
                patch,
                incomplete: false,
                deleted,
            }
        })
        .collect()
}

fn clean(raw: &str) -> String {
    let p = raw
        .split('\t')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"');
    if p == "/dev/null" {
        return String::new();
    }
    p.strip_prefix("a/")
        .or_else(|| p.strip_prefix("b/"))
        .unwrap_or(p)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_lookalikes_stay_content() {
        let l = lines("@@ -0,0 +1,2 @@\n+++ b/fake\n+y");
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].new, l[0].text.as_str()), (Some(1), "++ b/fake"));
    }

    #[test]
    fn splits_files() {
        let d = "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -1 +1 @@\n-x\n+y\ndiff --git a/i.png b/i.png\nBinary files differ\n";
        let f = parse_unified(d);
        assert_eq!(
            f.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(),
            ["a.rs", "i.png"]
        );
    }
}

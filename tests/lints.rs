//! `unsafe` lives in `src/sys.rs` and nowhere else.
//!
//! The package denies `unsafe_code` (a `forbid` could not be lifted for one
//! module) and `src/sys.rs` alone allows it. These tests read every Rust file
//! of the package as code, comments and literals aside, and fail on an
//! `unsafe`, or on a lint attribute that loosens the policy, anywhere else,
//! on an `unsafe` in `src/sys.rs` without a `// SAFETY:` comment, and on any
//! file they cannot read.
//!
//! The files come from two places that must agree: every `.rs` file under
//! the package folder, and every target `cargo metadata` resolves. A
//! `#[path]` attribute or an `include!` macro (which could pull in a file the
//! scan never lists), a symbolic link, a build script, and any Cargo table or
//! key beyond the few this package uses all fail a test.
#![forbid(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "a source scanner over a file's characters: an unreadable file or a miss aborts the test with a message"
)]

use std::fs;
use std::path::{Path, PathBuf};

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

/// Every `.rs` file of the package, as paths relative to the package root:
/// all of them under the root (except the root's own `target/` and `.git/`),
/// plus every target `cargo metadata` resolves (which may sit elsewhere).
/// A symbolic link anywhere in the walk is an error: it could point at a file
/// that the scan never lists.
fn rust_files() -> Vec<String> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) {
        let entries =
            fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()));
        for entry in entries {
            let entry = entry.unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()));
            let path = entry.path();
            if dir == root && (entry.file_name() == "target" || entry.file_name() == ".git") {
                continue;
            }
            let kind = entry
                .file_type()
                .unwrap_or_else(|e| panic!("cannot stat {}: {e}", path.display()));
            assert!(!kind.is_symlink(), "{} is a symbolic link", path.display());
            if kind.is_dir() {
                walk(&path, root, out);
            } else if path.extension().is_some_and(|x| x == "rs") {
                out.push(path);
            }
        }
    }
    let root = Path::new(ROOT);
    let mut found = Vec::new();
    walk(root, root, &mut found);
    found.extend(metadata_sources());
    let mut names: Vec<String> = found
        .iter()
        .map(|p| {
            p.strip_prefix(root)
                .unwrap_or(p)
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The `cargo metadata` of this package (no dependencies, no network).
fn metadata() -> String {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = std::process::Command::new(cargo)
        .args([
            "metadata",
            "--offline",
            "--locked",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(Path::new(ROOT).join("Cargo.toml"))
        .output()
        .expect("cannot run cargo metadata");
    assert!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("cargo metadata is not UTF-8")
}

/// Every string value of `"key":"..."` in a JSON text, unescaped. Enough for
/// cargo's own output, where a key that appears inside a string value is
/// escaped and so cannot be mistaken for one.
fn json_strings(json: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\":\"");
    let mut out = Vec::new();
    for (at, hit) in json.match_indices(&needle) {
        let mut value = String::new();
        let mut chars = json[at + hit.len()..].chars();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => value.push('\n'),
                    Some('t') => value.push('\t'),
                    Some('u') => {
                        let hex: String = chars.by_ref().take(4).collect();
                        let code = u32::from_str_radix(&hex, 16).expect("a \\u escape");
                        value.push(char::from_u32(code).expect("a scalar value"));
                    }
                    Some(other) => value.push(other),
                    None => panic!("unterminated string in cargo metadata"),
                },
                other => value.push(other),
            }
        }
        out.push(value);
    }
    out
}

/// The source file of every target of the package, as absolute paths.
fn metadata_sources() -> Vec<PathBuf> {
    let json = metadata();
    assert_eq!(
        json_strings(&json, "manifest_path").len(),
        1,
        "the workspace must hold this one package"
    );
    assert!(
        !json.contains("\"custom-build\""),
        "the package has a build script"
    );
    let sources: Vec<PathBuf> = json_strings(&json, "src_path")
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let root = fs::canonicalize(ROOT).expect("package root");
    for src in &sources {
        let real = fs::canonicalize(src)
            .unwrap_or_else(|e| panic!("target {} is unreadable: {e}", src.display()));
        assert!(
            real.starts_with(&root),
            "target {} is outside the package",
            src.display()
        );
    }
    sources
}

fn read(rel: &str) -> String {
    fs::read_to_string(Path::new(ROOT).join(rel))
        .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// The source with comments, string literals and character literals blanked
/// out (newlines kept), so a search sees code only.
fn code_only(src: &str) -> String {
    let c: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let blank = |ch: char| if ch == '\n' { '\n' } else { ' ' };
    while i < c.len() {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        if ch == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if ch == '/' && next == Some('*') {
            let mut depth = 0;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(blank(c[i]));
                    i += 1;
                }
            }
        } else if let Some(end) = raw_string_end(&c, i) {
            // r"..", r#".."#, and the byte and C forms br#".."#, cr#".."#.
            out.extend(c[i..end].iter().map(|&x| blank(x)));
            i = end;
        } else if ch == '"' {
            out.push(' ');
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' && i + 1 < c.len() {
                    out.push(blank(c[i]));
                    i += 1;
                }
                out.push(blank(c[i]));
                i += 1;
            }
            out.push(' ');
            i += 1;
        } else if ch == '\'' {
            // A character literal ('x', '\n', '\u{..}') or a lifetime ('a).
            let literal_end = if next == Some('\\') {
                (i + 3..c.len().min(i + 14)).find(|&j| c[j] == '\'')
            } else if c.get(i + 2) == Some(&'\'') {
                Some(i + 2)
            } else {
                None
            };
            if let Some(end) = literal_end {
                out.extend(std::iter::repeat_n(' ', end + 1 - i));
                i = end + 1;
            } else {
                out.push(ch);
                i += 1;
            }
        } else {
            out.push(ch);
            i += 1;
        }
    }
    out
}

/// At `i`: if a raw string literal (`r".."`, `r#".."#`, or with a `b` or `c`
/// prefix) starts there, the index just past its closing quote and hashes.
/// An unterminated one runs to the end of the file, as the compiler reads it.
fn raw_string_end(c: &[char], i: usize) -> Option<usize> {
    if i > 0 && (c[i - 1].is_alphanumeric() || c[i - 1] == '_') {
        return None; // the tail of a longer word, not a prefix
    }
    let r = match c.get(i)? {
        'r' => i,
        'b' | 'c' if c.get(i + 1) == Some(&'r') => i + 1,
        _ => return None,
    };
    let mut quote = r + 1;
    while c.get(quote) == Some(&'#') {
        quote += 1;
    }
    if c.get(quote) != Some(&'"') {
        return None; // a raw identifier (`r#type`) or a plain word
    }
    let hashes = quote - r - 1;
    let mut j = quote + 1;
    while j < c.len() && !(c[j] == '"' && (0..hashes).all(|k| c.get(j + 1 + k) == Some(&'#'))) {
        j += 1;
    }
    Some((j + 1 + hashes).min(c.len()))
}

/// The identifier-like words of `code` with the 1-based line each is on.
fn words(code: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (n, line) in code.lines().enumerate() {
        let mut word = String::new();
        for ch in line.chars().chain(std::iter::once(' ')) {
            if ch.is_alphanumeric() || ch == '_' {
                word.push(ch);
            } else if !word.is_empty() {
                out.push((n + 1, std::mem::take(&mut word)));
            }
        }
    }
    out
}

fn squeeze(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace()).collect()
}

#[test]
fn sys_rs_is_the_only_file_that_says_unsafe() {
    let files = rust_files();
    assert!(
        files.iter().any(|f| f == "src/sys.rs"),
        "src/sys.rs went missing: {files:?}"
    );
    assert!(
        files.len() >= 8,
        "suspiciously few files scanned: {files:?}"
    );
    for file in files.iter().filter(|f| *f != "src/sys.rs") {
        let code = code_only(&read(file));
        for (line, word) in words(&code) {
            assert_ne!(word, "unsafe", "{file}:{line}: `unsafe` outside src/sys.rs");
        }
        // `unsafe_code` as a word may appear only inside forbid(...) or deny(...).
        let squeezed = squeeze(&code);
        let is_word_char = |c: char| c.is_alphanumeric() || c == '_';
        for (at, hit) in squeezed.match_indices("unsafe_code") {
            let before = squeezed.get(..at).unwrap_or("");
            let after = squeezed.get(at + hit.len()..).unwrap_or("");
            if before.chars().next_back().is_some_and(is_word_char)
                || after.chars().next().is_some_and(is_word_char)
            {
                continue;
            }
            assert!(
                before.ends_with("forbid(") || before.ends_with("deny("),
                "{file}: `unsafe_code` is loosened outside src/sys.rs: ...{}",
                before.get(before.len().saturating_sub(40)..).unwrap_or("")
            );
        }
    }
}

#[test]
fn every_unsafe_in_sys_rs_has_a_safety_comment() {
    let src = read("src/sys.rs");
    let code = code_only(&src);
    let lines: Vec<&str> = src.lines().collect();
    let mut seen = 0;
    for (line, word) in words(&code) {
        if word != "unsafe" {
            continue;
        }
        seen += 1;
        // The comment lines directly above (or the statement's own line
        // for `let x = unsafe { .. }` one above it) must say SAFETY:.
        let mut documented = false;
        let mut k = line - 1;
        while k > 0 {
            let above = lines[k - 1].trim();
            if above.starts_with("//") {
                documented |= above.contains("SAFETY:");
                k -= 1;
            } else {
                break;
            }
        }
        assert!(
            documented,
            "src/sys.rs:{line}: `unsafe` without a // SAFETY: comment above it"
        );
    }
    assert!(
        seen >= 8,
        "expected the FFI block and its call sites, found {seen}"
    );
}

#[test]
fn only_sys_rs_allows_unsafe_code() {
    let sys = squeeze(&read("src/sys.rs"));
    assert!(
        sys.contains("#![allow(unsafe_code,reason="),
        "src/sys.rs lost its allow"
    );
    let main = squeeze(&code_only(&read("src/main.rs")));
    assert!(
        main.contains("modsys;"),
        "src/main.rs no longer declares sys"
    );
    for file in rust_files().iter().filter(|f| *f != "src/sys.rs") {
        let code = squeeze(&code_only(&read(file)));
        assert!(
            !code.contains("allow(unsafe_code"),
            "{file} allows unsafe_code"
        );
        assert!(
            !code.contains("expect(unsafe_code"),
            "{file} expects unsafe_code"
        );
    }
}

/// One table of a manifest: its header with the whitespace removed (`""` for
/// the keys before the first header) and its lines, trimmed, without blank
/// lines and comments. Every line that starts with `[` is read as a header, so
/// a doubtful manifest is refused rather than misread.
struct Table {
    name: String,
    array: bool,
    lines: Vec<String>,
}

fn tables(manifest: &str) -> Vec<Table> {
    let mut out = vec![Table {
        name: String::new(),
        array: false,
        lines: Vec::new(),
    }];
    for raw in manifest.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let head = line.split('#').next().unwrap_or("").trim();
            let array = head.starts_with("[[");
            let name: String = head
                .trim_start_matches('[')
                .trim_end_matches(']')
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            out.push(Table {
                name,
                array,
                lines: Vec::new(),
            });
        } else if let Some(table) = out.last_mut() {
            table.lines.push(line.to_owned());
        }
    }
    out
}

/// The key of a `key = value` line, or `None` for a continuation line.
fn key_of(line: &str) -> Option<&str> {
    line.split_once('=').map(|(k, _)| k.trim())
}

fn table<'a>(all: &'a [Table], name: &str) -> &'a Table {
    let mut found = all.iter().filter(|t| t.name == name);
    let first = found.next().unwrap_or_else(|| panic!("no [{name}]"));
    assert!(found.next().is_none(), "[{name}] twice");
    first
}

/// The only tables this manifest may hold. Anything else, however spelled
/// (a quoted or escaped key, `[dependencies.x]`, `[target.*.dependencies]`,
/// `[[bin]]`, `[patch]`, `[workspace.dependencies]`), is refused.
const ALLOWED_TABLES: [&str; 11] = [
    "",
    "workspace",
    "workspace.lints.rust",
    "workspace.lints.clippy",
    "profile.release",
    "profile.dev",
    "profile.test",
    "package",
    "package.metadata.binstall",
    "lints.rust",
    "lints.clippy",
];
/// Package keys that may appear: metadata, and nothing that adds a target, a
/// build script or a file of the build (`build`, `links`, `include`, ...).
const ALLOWED_PACKAGE_KEYS: [&str; 12] = [
    "name",
    "version",
    "edition",
    "rust-version",
    "license",
    "authors",
    "repository",
    "description",
    "readme",
    "keywords",
    "categories",
    "exclude",
];

/// What is wrong with `manifest`, if anything.
fn manifest_problem(manifest: &str) -> Option<String> {
    let all = tables(manifest);
    for t in &all {
        if t.array {
            return Some(format!("[[{}]] adds a target or a patch", t.name));
        }
        if t.name == "dependencies" {
            if let Some(line) = t.lines.first() {
                return Some(format!("[dependencies] lists: {line}"));
            }
        } else if !ALLOWED_TABLES.contains(&t.name.as_str()) {
            return Some(format!("[{}] is not a table this package may use", t.name));
        }
        match t.name.as_str() {
            "" | "dependencies" => {
                if let Some(line) = t.lines.first() {
                    return Some(format!("a key outside any table: {line}"));
                }
            }
            "workspace" => {
                for line in &t.lines {
                    let key = key_of(line);
                    if !matches!(key, Some("resolver" | "members" | "lints")) && key.is_some() {
                        return Some(format!("[workspace] key {line}"));
                    }
                }
                if !t.lines.iter().any(|l| squeeze(l) == "members=[\".\"]") {
                    return Some(String::from("[workspace] members must be exactly the root"));
                }
            }
            "package" => {
                for line in &t.lines {
                    if let Some(key) = key_of(line)
                        && !ALLOWED_PACKAGE_KEYS.contains(&key)
                    {
                        return Some(format!("[package] key `{key}` is not allowed"));
                    }
                }
            }
            // Where `cargo binstall` finds the release archives; cargo ignores it.
            "package.metadata.binstall" => {
                for line in &t.lines {
                    if !matches!(key_of(line), Some("pkg-url" | "bin-dir" | "pkg-fmt")) {
                        return Some(format!("[package.metadata.binstall] key {line}"));
                    }
                }
            }
            _ => {}
        }
    }
    None
}

// Cargo flattens workspace policy into a generated manifest. Check its
// effective settings as well as the author's policy in the original file.
fn source_manifest() -> String {
    let effective = read("Cargo.toml");
    if !effective.starts_with("# THIS FILE IS AUTOMATICALLY GENERATED BY CARGO")
        || !Path::new(ROOT).join(".cargo_vcs_info.json").is_file()
    {
        return effective;
    }
    let all = tables(&effective);
    assert!(
        table(&all, "package")
            .lines
            .iter()
            .any(|s| s == "build = false")
    );
    assert!(
        table(&all, "lints.rust")
            .lines
            .iter()
            .any(|s| s == "unsafe_code = \"deny\"")
    );
    assert!(!metadata().contains("\"custom-build\""));
    read("Cargo.toml.orig")
}

#[test]
fn the_package_lints_are_the_workspace_lints_with_deny() {
    let manifest = source_manifest();
    let all = tables(&manifest);
    let lines = |t: &Table| t.lines.clone();
    let deny = |ls: Vec<String>| {
        ls.into_iter()
            .map(|l| l.replace("unsafe_code = \"forbid\"", "unsafe_code = \"deny\""))
            .collect::<Vec<_>>()
    };
    for kind in ["rust", "clippy"] {
        let workspace = lines(table(&all, &format!("workspace.lints.{kind}")));
        let package = lines(table(&all, &format!("lints.{kind}")));
        assert!(!package.is_empty(), "[lints.{kind}] is empty");
        assert_eq!(package, deny(workspace), "[lints.{kind}] drifted");
    }
    let rust = |name: &str| lines(table(&all, name));
    assert!(
        rust("workspace.lints.rust")
            .iter()
            .any(|l| l == "unsafe_code = \"forbid\"")
    );
    assert!(
        rust("lints.rust")
            .iter()
            .any(|l| l == "unsafe_code = \"deny\"")
    );
}

#[test]
fn the_manifest_has_no_dependencies_targets_or_build_script() {
    let manifest = source_manifest();
    assert_eq!(manifest_problem(&manifest), None);
    assert!(!Path::new(ROOT).join("build.rs").exists());
    // And the manifest as cargo reads it: one package, no dependency at all.
    let json = metadata();
    assert!(
        json.contains("\"dependencies\":[]"),
        "cargo sees a dependency: {json}"
    );
}

#[test]
fn the_manifest_check_refuses_every_way_in() {
    let base = "[workspace]\nresolver = \"3\"\nmembers = [\".\"]\n\n[package]\nname = \"x\"\n\n[dependencies]\n";
    assert_eq!(manifest_problem(base), None);
    let binstall = format!("{base}\n[package.metadata.binstall]\npkg-fmt = \"tgz\"\n");
    assert_eq!(manifest_problem(&binstall), None);
    for (what, extra) in [
        ("a dependency", "serde = \"1\"\n"),
        ("an inline table", "serde = { version = \"1\" }\n"),
        ("a dotted key", "serde.version = \"1\"\n"),
        ("a sub-table", "\n[dependencies.serde]\nversion = \"1\"\n"),
        ("a dev table", "\n[dev-dependencies]\nserde = \"1\"\n"),
        (
            "a dev sub-table",
            "\n[dev-dependencies.serde]\nversion = \"1\"\n",
        ),
        ("a build table", "\n[build-dependencies]\ncc = \"1\"\n"),
        (
            "a build sub-table",
            "\n[build-dependencies.cc]\nversion = \"1\"\n",
        ),
        (
            "a workspace table",
            "\n[workspace.dependencies]\nserde = \"1\"\n",
        ),
        (
            "a workspace sub-table",
            "\n[workspace.dependencies.serde]\nversion = \"1\"\n",
        ),
        (
            "a target table",
            "\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
        ),
        (
            "a target sub-table",
            "\n[target.x86_64-unknown-linux-gnu.dependencies.libc]\nversion = \"0.2\"\n",
        ),
        (
            "a quoted header",
            "\n[\"dependencies\".serde]\nversion = \"1\"\n",
        ),
        (
            "an escaped header",
            "\n[\"depend\\u0065ncies\".serde]\nversion = \"1\"\n",
        ),
        (
            "a spaced header",
            "\n[ dev-dependencies . serde ]\nversion = \"1\"\n",
        ),
        ("a patch", "\n[patch.crates-io]\nserde = { path = \"x\" }\n"),
        (
            "a replace",
            "\n[replace]\n\"serde:1.0.0\" = { path = \"x\" }\n",
        ),
        (
            "other metadata",
            "\n[package.metadata.other]\npkg-fmt = \"tgz\"\n",
        ),
        (
            "another binstall key",
            "\n[package.metadata.binstall]\nserde = \"1\"\n",
        ),
        ("a bin target", "\n[[bin]]\nname = \"y\"\npath = \"y.rs\"\n"),
        ("a lib target", "\n[lib]\npath = \"y.rs\"\n"),
        (
            "a test target",
            "\n[[test]]\nname = \"y\"\npath = \"y.rs\"\n",
        ),
    ] {
        let manifest = format!("{base}{extra}");
        assert!(manifest_problem(&manifest).is_some(), "missed {what}");
    }
    for (what, key) in [
        ("a build script", "build = \"custom.rs\""),
        ("a build script, no spaces", "build=\"custom.rs\""),
        ("a quoted key", "\"build\" = \"custom.rs\""),
        ("links", "links = \"z\""),
        ("autobins", "autobins = true"),
        ("include", "include = [\"x\"]"),
        ("a dotted key", "metadata.x = 1"),
    ] {
        let manifest = base.replace("name = \"x\"\n", &format!("name = \"x\"\n{key}\n"));
        assert!(manifest_problem(&manifest).is_some(), "missed {what}");
    }
    let before_any_table = format!("serde = \"1\"\n{base}");
    assert!(manifest_problem(&before_any_table).is_some());
    let dotted_in_workspace = base.replace("resolver", "dependencies.serde = \"1\"\nresolver");
    assert!(manifest_problem(&dotted_in_workspace).is_some());
    let other_member = base.replace("members = [\".\"]", "members = [\".\", \"other\"]");
    assert!(manifest_problem(&other_member).is_some());
}

/// Why `code` (already stripped of comments and literals) pulls in a file by
/// a route the scan could not follow, if it does.
fn smuggling(code: &str) -> Option<String> {
    let squeezed = squeeze(code);
    let word = |c: char| c.is_alphanumeric() || c == '_';
    for (at, _) in squeezed.match_indices("path=") {
        let before = squeezed.get(..at).unwrap_or("");
        if before.ends_with("#[") || before.ends_with("#![") || before.ends_with([',', '(']) {
            return Some(String::from("a `path` attribute"));
        }
    }
    for name in ["include", "include_str", "include_bytes"] {
        for (at, _) in squeezed.match_indices(&format!("{name}!")) {
            let before = squeezed.get(..at).unwrap_or("");
            if !before.chars().next_back().is_some_and(word) {
                return Some(format!("`{name}!`"));
            }
        }
    }
    None
}

#[test]
fn no_file_pulls_in_another_by_path_or_include() {
    for file in rust_files() {
        let code = code_only(&read(&file));
        assert_eq!(smuggling(&code), None, "{file}");
    }
}

#[test]
fn the_smuggling_check_sees_what_it_should() {
    for src in [
        "#[path = \"../elsewhere.rs\"]\nmod x;",
        "#[path=\"a.rs\"] mod x;",
        "#[cfg_attr(all(), path = \"a.rs\")]\nmod x;",
        "#![path = \"a.rs\"]",
        "const A: &str = include_str!(\"a.txt\");",
        "static B: &[u8] = include_bytes ! (\"a.bin\");",
        "include!(concat!(env!(\"OUT_DIR\"), \"/x.rs\"));",
    ] {
        assert!(smuggling(&code_only(src)).is_some(), "missed: {src}");
    }
    for src in [
        "let path = dir.join(\"x\");\nlet mut path_buf = path;",
        "// #[path = \"a.rs\"]\nlet s = \"include!(x)\";",
        "let s = r#\"#[path = \"a.rs\"]\"#;",
        "fn mypath() { reinclude!(); }",
    ] {
        assert_eq!(smuggling(&code_only(src)), None, "false alarm: {src}");
    }
}

#[test]
fn the_scanner_itself_sees_what_it_should() {
    let sample = "// unsafe in a comment\nlet s = \"unsafe in a string\";\nlet r = r#\"unsafe \" raw\"#;\nlet c = 'u'; let l: &'static str = \"\";\n/* unsafe /* nested */ unsafe */\nunsafe { go() }\n";
    let found: Vec<_> = words(&code_only(sample))
        .into_iter()
        .filter(|(_, w)| w == "unsafe")
        .collect();
    assert_eq!(found, [(6, String::from("unsafe"))]);
    assert!(
        words(&code_only("let x = '\\'';\nunsafe {}"))
            .iter()
            .any(|(l, w)| *l == 2 && w == "unsafe")
    );
}

fn unsafe_lines(src: &str) -> Vec<usize> {
    words(&code_only(src))
        .into_iter()
        .filter(|(_, w)| w == "unsafe")
        .map(|(l, _)| l)
        .collect()
}

#[test]
fn raw_byte_and_c_strings_do_not_blind_the_scanner() {
    // A backslash before the closing quote used to swallow the rest of the
    // file when the prefix was not recognised: the quote then read as escaped.
    for (what, literal) in [
        ("raw byte string", "const X: &[u8] = br#\"\\\"#;"),
        ("raw C string", "const Y: &CStr = cr#\"\\\"#;"),
        ("raw string", "const Z: &str = r#\"\\\"#;"),
        ("plain raw byte string", "const X: &[u8] = br\"\\\";"),
        ("plain raw C string", "const Y: &CStr = cr\"\\\";"),
        ("two hashes", "const X: &[u8] = br##\"\\\"#\"##;"),
        ("byte string", "const X: &[u8] = b\"\\\\\";"),
        ("C string", "const Y: &CStr = c\"\\\\\";"),
        ("byte char", "const X: u8 = b'\\\\';"),
        ("quote char", "const Q: char = '\"';"),
    ] {
        let src = format!("{literal}\n#[allow(unsafe_code)]\nfn sneak() {{ unsafe {{}} }}\n");
        assert_eq!(unsafe_lines(&src), [3], "{what}: {src}");
        assert!(
            squeeze(&code_only(&src)).contains("allow(unsafe_code)"),
            "{what} hid the attribute"
        );
    }
    // The one-line forms from the report.
    assert_eq!(unsafe_lines("const X: &[u8] = br#\"\\\"#; unsafe {}"), [1]);
    assert_eq!(unsafe_lines("const Y: &CStr = cr#\"\\\"#; unsafe {}"), [1]);
}

#[test]
fn raw_literals_still_hide_what_they_hold() {
    for src in [
        "let a = br#\"unsafe \" still inside\"#;",
        "let a = cr#\"unsafe \" unsafe\"#;",
        "let a = br\"unsafe\";",
        "let a = cr\"unsafe\";",
        "let a = r##\"unsafe \"# \"##;",
        "let a = b\"unsafe\";",
        "let a = c\"unsafe\";",
        "let a = b'u'; let b = r#type; // unsafe",
        "/* unsafe /* unsafe */ unsafe */",
    ] {
        assert_eq!(unsafe_lines(src), Vec::<usize>::new(), "{src}");
    }
    // A raw identifier, a word that merely ends in r, and the code after a
    // literal are all still code.
    assert_eq!(unsafe_lines("let r#type = 1; unsafe {}"), [1]);
    assert_eq!(unsafe_lines("let bar = 1;\nlet car = br;\nunsafe {}"), [3]);
    assert_eq!(unsafe_lines("let a = cr#\"x\"#;\nunsafe {}"), [2]);
    // An unterminated raw literal runs to the end, like the compiler's.
    assert_eq!(
        unsafe_lines("let a = br#\"unsafe\nunsafe"),
        Vec::<usize>::new()
    );
}

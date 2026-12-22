//! Just enough JSON to write reports and evidence envelopes: string escaping
//! and small array/optional helpers.

use std::fmt::Write as _;

/// Control characters, line separators, and characters that hide or reorder
/// text. JSON strings and terminal output both escape them.
pub(crate) fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

/// True if `rest` starts a command that a CI runner obeys anywhere in a log
/// line, such as `##[error]` or `##vso[`. Characters that are not ASCII do not
/// count, since a runner may skip invisible ones.
pub(crate) fn starts_log_command(rest: &str) -> bool {
    rest.strip_prefix('#').is_some_and(|rest| {
        let mut chars = rest.chars().filter(char::is_ascii);
        chars.next() == Some('#') && chars.find(|c| !c.is_ascii_alphabetic()) == Some('[')
    })
}

/// Appends `text` to `out` as a JSON string literal, quotes included.
///
/// Escapes quotes, backslashes, what [`is_unsafe`] names, and the start of a CI
/// log command.
pub(crate) fn push_string(out: &mut String, text: &str) {
    out.push('"');
    for (at, c) in text.char_indices() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_unsafe(c) => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    write!(out, "\\u{unit:04x}").ok();
                }
            }
            '#' if starts_log_command(&text[at..]) => out.push_str("\\u0023"),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Appends `Some(text)` as a JSON string literal or `None` as `null`.
pub(crate) fn push_opt_string(out: &mut String, text: Option<&str>) {
    match text {
        Some(s) => push_string(out, s),
        None => out.push_str("null"),
    }
}

/// Appends a JSON array of strings.
pub(crate) fn push_string_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_string(out, item);
    }
    out.push(']');
}

/// Appends a JSON array of `u64` numbers.
pub(crate) fn push_u64_array(out: &mut String, items: &[u64]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write!(out, "{item}").ok();
    }
    out.push(']');
}

#[cfg(test)]
mod tests {
    use super::push_string;

    fn quoted(text: &str) -> String {
        let mut out = String::new();
        push_string(&mut out, text);
        out
    }

    #[test]
    fn escapes_quotes_backslashes_controls_and_bidi() {
        assert_eq!(quoted("plain"), "\"plain\"");
        assert_eq!(quoted("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(quoted("x\ny\tz\r"), "\"x\\ny\\tz\\r\"");
        assert_eq!(quoted("\u{1}\u{7f}"), "\"\\u0001\\u007f\"");
        assert_eq!(
            quoted("\u{1b}\u{9b}\u{202e}\u{2066}\u{2028}"),
            "\"\\u001b\\u009b\\u202e\\u2066\\u2028\""
        );
        assert_eq!(
            quoted("\u{ad}\u{180e}\u{200b}\u{2060}\u{feff}\u{fff9}\u{e0041}"),
            "\"\\u00ad\\u180e\\u200b\\u2060\\ufeff\\ufff9\\udb40\\udc41\""
        );
        assert_eq!(quoted("é"), "\"é\"");
        assert_eq!(
            quoted("##[a]b #é#[c] ##vso[d] #[e] ## f[g]"),
            "\"\\u0023#[a]b \\u0023é#[c] \\u0023#vso[d] #[e] ## f[g]\""
        );
    }
}

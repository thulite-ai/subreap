//! Just enough JSON to write reports and evidence envelopes: string escaping
//! and small array/optional helpers.

use std::fmt::Write as _;

/// True if `c` is a Unicode bidirectional control or line/paragraph separator
/// that should be escaped in both JSON strings and human terminal output.
pub(crate) fn is_bidi_or_line_sep(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Appends `text` to `out` as a JSON string literal, quotes included.
///
/// Escapes quotes, backslashes, all C0/DEL/C1 control characters, Unicode
/// line/paragraph separators, and bidirectional override/isolate controls.
pub(crate) fn push_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || is_bidi_or_line_sep(c) => {
                write!(out, "\\u{:04x}", u32::from(c)).ok();
            }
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
        assert_eq!(quoted("é"), "\"é\"");
    }
}

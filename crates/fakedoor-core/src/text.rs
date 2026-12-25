//! Text that a limit bounds.

/// At most the first `longest` bytes of `text`, which end in `...` if it was
/// longer.
pub(crate) fn shortened(text: &str, longest: usize) -> String {
    if text.len() <= longest {
        return text.to_owned();
    }
    let end = text.floor_char_boundary(longest);
    format!("{}...", text.get(..end).unwrap_or_default())
}

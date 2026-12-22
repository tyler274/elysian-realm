//! Bounded, acyclic AT-SPI2 focus-tree sanitization (`DAB-721`).

/// Maximum allowed nesting depth of a focus-tree snapshot.
pub const MAX_FOCUS_DEPTH: usize = 16;

/// Maximum number of nodes retained in a single focus-tree snapshot.
pub const MAX_FOCUS_NODES: usize = 64;

/// Maximum UTF-8 byte length of a sanitized node label.
pub const MAX_LABEL_BYTES: usize = 256;

/// Normalized accessible role exposed to screen readers and prompt builders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum A11yRole {
    /// Top-level window container.
    Window,
    /// Modal or alert dialog.
    Dialog,
    /// Interactive push button.
    Button,
    /// Single-line or multi-line text input.
    TextInput,
    /// Live status region for voice/overlay announcements.
    StatusLive,
    /// Ordered or unordered list container.
    List,
    /// Item within a list container.
    ListItem,
    /// Menu container.
    Menu,
    /// Fallback role for unrecognized widgets.
    Unknown,
}

/// Errors emitted while adding nodes to a [`FocusTreeSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusTreeError {
    /// Snapshot already holds [`MAX_FOCUS_NODES`] entries.
    NodeLimitExceeded,
    /// Node depth exceeds [`MAX_FOCUS_DEPTH`].
    DepthLimitExceeded,
    /// Parent index is out of range (must refer to an earlier node).
    InvalidParent,
}

/// Single sanitized node in a focus-tree snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FocusNode {
    /// Parent node index, strictly smaller than this node's index.
    pub parent: Option<usize>,
    /// Depth relative to the root (`0` for roots).
    pub depth: usize,
    /// Accessibility role.
    pub role: A11yRole,
    /// Sanitized single-line label (no control, ANSI, or bidi spoof bytes).
    pub label: String,
    /// Whether this node currently holds keyboard focus.
    pub focused: bool,
}

/// Pure bounds predicate extracted for exhaustive zero-`kani::assume` proofs.
#[must_use]
pub const fn is_valid_node_depth_and_count(depth: usize, existing_nodes: usize) -> bool {
    depth <= MAX_FOCUS_DEPTH && existing_nodes < MAX_FOCUS_NODES
}

/// Returns `true` for Unicode bidi override/isolate formatting controls.
#[must_use]
pub const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch as u32,
        0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    )
}

/// Sanitize a screen-reader label: strips ANSI escape sequences, C0/DEL
/// controls, and Unicode bidi controls, collapses whitespace to single spaces,
/// and truncates cleanly on a UTF-8 character boundary within `max_bytes`.
#[must_use]
pub fn sanitize_label(input: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut in_csi = false;
    let mut in_osc = false;
    let mut prev_space = true;

    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_osc {
            if ch == '\x07' {
                in_osc = false;
            } else if ch == '\x1B' && chars.peek() == Some(&'\\') {
                let _ = chars.next();
                in_osc = false;
            }
            continue;
        }
        if in_csi {
            if ('@'..='~').contains(&ch) {
                in_csi = false;
            }
            continue;
        }
        if ch == '\x1B' {
            match chars.peek() {
                Some(&'[') => {
                    let _ = chars.next();
                    in_csi = true;
                }
                Some(&']') => {
                    let _ = chars.next();
                    in_osc = true;
                }
                _ => {}
            }
            continue;
        }
        let code = ch as u32;
        if code == 0x7F || is_bidi_control(ch) {
            continue;
        }
        let normalized = if ch == '\n' || ch == '\r' || ch == '\t' || ch == ' ' {
            ' '
        } else if code < 0x20 {
            continue;
        } else {
            ch
        };
        if normalized == ' ' {
            if prev_space {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if out.len().saturating_add(normalized.len_utf8()) > max_bytes {
            break;
        }
        out.push(normalized);
    }

    while out.ends_with(' ') {
        let _ = out.pop();
    }
    out
}

/// Acyclic, bounded snapshot of the active window's AT-SPI2 focus tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FocusTreeSnapshot {
    nodes: Vec<FocusNode>,
}

impl FocusTreeSnapshot {
    /// Construct an empty snapshot.
    #[must_use]
    pub const fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    /// Number of sanitized nodes stored in the snapshot.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` when no nodes are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Borrow all stored nodes in insertion order.
    #[must_use]
    pub fn nodes(&self) -> &[FocusNode] {
        &self.nodes
    }

    /// Insert a node whose parent (if any) must already exist in this snapshot,
    /// guaranteeing acyclicity and enforcing depth and capacity bounds.
    pub fn add_node(
        &mut self,
        parent: Option<usize>,
        role: A11yRole,
        raw_label: &str,
        focused: bool,
    ) -> Result<usize, FocusTreeError> {
        if self.nodes.len() >= MAX_FOCUS_NODES {
            return Err(FocusTreeError::NodeLimitExceeded);
        }
        let depth = match parent {
            None => 0,
            Some(idx) => {
                let p = self.nodes.get(idx).ok_or(FocusTreeError::InvalidParent)?;
                p.depth
                    .checked_add(1)
                    .ok_or(FocusTreeError::DepthLimitExceeded)?
            }
        };
        if !is_valid_node_depth_and_count(depth, self.nodes.len()) {
            return Err(FocusTreeError::DepthLimitExceeded);
        }
        let idx = self.nodes.len();
        self.nodes.push(FocusNode {
            parent,
            depth,
            role,
            label: sanitize_label(raw_label, MAX_LABEL_BYTES),
            focused,
        });
        Ok(idx)
    }

    /// Return the most recently inserted focused node, if any.
    #[must_use]
    pub fn focused_node(&self) -> Option<&FocusNode> {
        self.nodes.iter().rev().find(|n| n.focused)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_ansi_osc_controls_and_bidi() {
        let dirty = "\x1B[31mSave\x1B[0m\t\n\x1B]0;spoof\x07\u{202E}file\x7F  now\x00!";
        assert_eq!(sanitize_label(dirty, 64), "Save file now!");
    }

    #[test]
    fn focus_tree_enforces_acyclicity_depth_and_node_bounds() {
        let mut tree = FocusTreeSnapshot::new();
        assert_eq!(
            tree.add_node(Some(0), A11yRole::Button, "bad", false),
            Err(FocusTreeError::InvalidParent)
        );
        let root = tree
            .add_node(None, A11yRole::Window, "Overlay", false)
            .unwrap();
        let mut parent = root;
        for d in 1..=MAX_FOCUS_DEPTH {
            parent = tree
                .add_node(Some(parent), A11yRole::ListItem, &format!("n{d}"), false)
                .unwrap();
        }
        assert_eq!(
            tree.add_node(Some(parent), A11yRole::Button, "too deep", true),
            Err(FocusTreeError::DepthLimitExceeded)
        );
    }
}

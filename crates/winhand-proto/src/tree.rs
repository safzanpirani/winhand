//! Element ledger, opaque snapshot tokens (`s{epoch:08x}:{index}`), structural parent-path
//! incremental diffs, `--context` ancestor projection, and one-shot stale-token refind.

use crate::geometry::{Point, Rect};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};

/// Default per-window snapshot history retained in memory.
pub const DEFAULT_LEDGER_CAP: usize = 8;

/// Maximum ancestor levels included by `--context`.
pub const MAX_CONTEXT_DEPTH: u8 = 6;

/// One semantic UI element captured from UIA/MSAA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiNode {
    pub index: usize,
    pub role: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_id: Vec<i32>,
    pub rect: Rect,
    pub depth: u16,
    pub enabled: bool,
    pub focused: bool,
    pub offscreen: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toggle_state: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    /// Text fields only: whether it takes a password. Missing when the app did not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_password: Option<bool>,
}

impl UiNode {
    /// Whether text goes into this control, so that `is_password` has to be known.
    #[must_use]
    pub fn takes_text(role: &str) -> bool {
        matches!(role, "Edit" | "ComboBox")
    }

    /// Hold back the value of a field for passwords, and of one that the app did not judge.
    #[must_use]
    pub fn guarded(mut self) -> Self {
        if Self::takes_text(&self.role) && self.is_password != Some(false) {
            self.value = None;
        }
        self
    }
}

/// Opaque freshness-scoped element token (`s{epoch:08x}:{index}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SnapshotToken {
    pub epoch: u32,
    pub index: usize,
}

impl SnapshotToken {
    #[must_use]
    pub const fn new(epoch: u32, index: usize) -> Self {
        Self { epoch, index }
    }

    #[must_use]
    pub fn format(self) -> String {
        format!("s{:08x}:{}", self.epoch, self.index)
    }

    /// Parse `s{epoch:08x}:{index}`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let rest = raw.strip_prefix('s')?;
        let (hex, idx_str) = rest.split_once(':')?;
        if hex.is_empty() || hex.len() > 8 {
            return None;
        }
        let epoch = u32::from_str_radix(hex, 16).ok()?;
        let index = idx_str.parse::<usize>().ok()?;
        Some(Self { epoch, index })
    }
}

/// Traversal scope metadata recorded with each snapshot so incompatible reads are never diffed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ObserveScope {
    pub max_nodes: usize,
    pub max_depth: u16,
    pub include_offscreen: bool,
    pub traverse_document: bool,
}

/// A retained window snapshot stored inside [`ElementLedger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSnapshot {
    pub epoch: u32,
    pub hwnd: u64,
    pub pid: u32,
    pub title: String,
    pub truncated: bool,
    #[serde(default)]
    pub scope: ObserveScope,
    pub nodes: Vec<UiNode>,
}

/// Outcome of resolving a [`SnapshotToken`] against the ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    WindowNotTracked,
    EpochRetired {
        requested: u32,
        latest: u32,
    },
    EpochUnknown {
        requested: u32,
        latest: u32,
    },
    IndexOutOfRange {
        epoch: u32,
        index: usize,
        len: usize,
    },
}

/// In-memory per-window snapshot ledger supporting incremental diffs and stale-token refind.
#[derive(Debug, Default)]
pub struct ElementLedger {
    next_epoch: u32,
    cap_per_window: usize,
    windows: HashMap<u64, WindowHistory>,
}

#[derive(Debug, Default)]
struct WindowHistory {
    snapshots: VecDeque<WindowSnapshot>,
    retired_epochs: VecDeque<u32>,
}

impl ElementLedger {
    #[must_use]
    pub fn new(cap_per_window: usize) -> Self {
        Self {
            next_epoch: crate::auth::random_nonzero_u32(),
            cap_per_window: cap_per_window.max(1),
            windows: HashMap::new(),
        }
    }

    /// Publish a new snapshot for `hwnd`, returning its allocated epoch and optional prior snapshot
    /// captured with the same [`ObserveScope`].
    pub fn publish(
        &mut self,
        hwnd: u64,
        pid: u32,
        title: String,
        truncated: bool,
        scope: ObserveScope,
        nodes: Vec<UiNode>,
    ) -> (WindowSnapshot, Option<WindowSnapshot>) {
        let epoch = self.next_epoch;
        self.next_epoch = self.next_epoch.wrapping_add(1);
        if self.next_epoch == 0 {
            self.next_epoch = 1;
        }

        let snap = WindowSnapshot {
            epoch,
            hwnd,
            pid,
            title,
            truncated,
            scope,
            nodes,
        };

        let hist = self.windows.entry(hwnd).or_default();
        let prev = hist.snapshots.back().filter(|s| s.scope == scope).cloned();
        hist.snapshots.push_back(snap.clone());
        while hist.snapshots.len() > self.cap_per_window {
            if let Some(evicted) = hist.snapshots.pop_front() {
                hist.retired_epochs.push_back(evicted.epoch);
                while hist.retired_epochs.len() > 64 {
                    hist.retired_epochs.pop_front();
                }
            }
        }

        (snap, prev)
    }

    #[must_use]
    pub fn latest(&self, hwnd: u64) -> Option<&WindowSnapshot> {
        self.windows.get(&hwnd)?.snapshots.back()
    }

    /// Resolve a token strictly within its window and epoch.
    pub fn resolve(&self, hwnd: u64, token: SnapshotToken) -> Result<&UiNode, ResolveError> {
        let hist = self
            .windows
            .get(&hwnd)
            .ok_or(ResolveError::WindowNotTracked)?;
        let latest = hist
            .snapshots
            .back()
            .map(|s| s.epoch)
            .ok_or(ResolveError::WindowNotTracked)?;

        if let Some(snap) = hist.snapshots.iter().find(|s| s.epoch == token.epoch) {
            return snap
                .nodes
                .get(token.index)
                .ok_or(ResolveError::IndexOutOfRange {
                    epoch: token.epoch,
                    index: token.index,
                    len: snap.nodes.len(),
                });
        }

        if hist.retired_epochs.contains(&token.epoch) {
            Err(ResolveError::EpochRetired {
                requested: token.epoch,
                latest,
            })
        } else {
            Err(ResolveError::EpochUnknown {
                requested: token.epoch,
                latest,
            })
        }
    }

    /// One-shot stale-token refind: given an expected `(role, name)` (and optional `automation_id`),
    /// return the unique matching node in the latest snapshot for `hwnd`, failing closed on ambiguity.
    #[must_use]
    pub fn refind_unique(
        &self,
        hwnd: u64,
        role: &str,
        name: &str,
        automation_id: Option<&str>,
    ) -> Option<(SnapshotToken, &UiNode)> {
        let latest = self.latest(hwnd)?;
        let want_role = norm_role(role);
        let mut matches: Vec<&UiNode> = latest
            .nodes
            .iter()
            .filter(|n| {
                norm_role(&n.role) == want_role
                    && n.name == name
                    && (automation_id.is_none() || n.automation_id.as_deref() == automation_id)
            })
            .collect();
        if matches.len() == 1 {
            let node = matches.remove(0);
            Some((SnapshotToken::new(latest.epoch, node.index), node))
        } else {
            None
        }
    }
}

/// Normalize role strings for case/punctuation-insensitive matching (`PushButton` == `push_button`).
#[must_use]
pub fn norm_role(role: &str) -> String {
    role.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Reconstruct parent indices from flat preorder `depth` values.
#[must_use]
pub fn build_depth_parents(nodes: &[UiNode]) -> Vec<Option<usize>> {
    let mut parents = vec![None; nodes.len()];
    let mut stack: Vec<(usize, u16)> = Vec::new();
    for (idx, node) in nodes.iter().enumerate() {
        while let Some(&(_, d)) = stack.last() {
            if d >= node.depth {
                stack.pop();
            } else {
                break;
            }
        }
        parents[idx] = stack.last().map(|&(p, _)| p);
        stack.push((idx, node.depth));
    }
    parents
}

fn len_prefix(s: &str) -> String {
    format!("{}:{s}", s.len())
}

/// Compute structural identity keys incorporating ancestor chain with length-prefixed segments
/// (no delimiter collisions) so sibling insertions do not falsely mark shifted siblings as changed,
/// while structural moves across parents are detected.
#[must_use]
pub fn structural_keys(nodes: &[UiNode]) -> Vec<String> {
    let parents = build_depth_parents(nodes);
    let mut path_cache: Vec<String> = Vec::with_capacity(nodes.len());
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut keys = Vec::with_capacity(nodes.len());

    for (idx, node) in nodes.iter().enumerate() {
        let seg = format!(
            "({},{},{})",
            len_prefix(&norm_role(&node.role)),
            len_prefix(node.automation_id.as_deref().unwrap_or("")),
            len_prefix(&node.name),
        );
        let full_path = match parents[idx] {
            Some(p) => format!("{}/{}", path_cache[p], seg),
            None => seg,
        };
        let occ = counts.entry(full_path.clone()).or_insert(0);
        let key = format!("{full_path}#{}@{}", *occ, node.depth);
        *occ += 1;
        path_cache.push(full_path);
        keys.push(key);
    }
    keys
}

fn node_state_fingerprint(node: &UiNode) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{:?}|({},{},{},{})",
        node.value.as_deref().unwrap_or(""),
        node.enabled,
        node.focused,
        node.offscreen,
        node.selected
            .map(|b| if b { "1" } else { "0" })
            .unwrap_or("-"),
        node.toggle_state.as_deref().unwrap_or(""),
        node.actions,
        node.rect.x,
        node.rect.y,
        node.rect.width,
        node.rect.height,
    )
}

/// Compact representation of a diff between two snapshots of the same window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeDiff {
    pub unchanged: bool,
    pub prev_epoch: u32,
    pub curr_epoch: u32,
    pub added_indices: Vec<usize>,
    pub changed_indices: Vec<usize>,
    pub removed_ranges: Vec<String>,
    pub nodes: Vec<AnnotatedNode>,
}

/// A projected node annotated with its diff status (`added`, `changed`, `context`, or `match`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnotatedNode {
    pub token: String,
    pub mark: String,
    pub node: UiNode,
}

/// Format sorted indices into compact ranges like `["2", "5-7", "10"]`.
#[must_use]
pub fn format_index_ranges(indices: &[usize]) -> Vec<String> {
    if indices.is_empty() {
        return Vec::new();
    }
    let mut sorted = indices.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut out = Vec::new();
    let mut start = sorted[0];
    let mut end = sorted[0];
    for &i in &sorted[1..] {
        if i == end + 1 {
            end = i;
        } else {
            out.push(if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            });
            start = i;
            end = i;
        }
    }
    out.push(if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    });
    out
}

/// Compute a structural diff between `prev` and `curr`, attaching up to `context` ancestor levels
/// around every added or changed node.
#[must_use]
pub fn diff_snapshots(prev: &WindowSnapshot, curr: &WindowSnapshot, context: u8) -> TreeDiff {
    let ctx = context.min(MAX_CONTEXT_DEPTH);
    let prev_keys = structural_keys(&prev.nodes);
    let curr_keys = structural_keys(&curr.nodes);

    let mut prev_map: HashMap<&str, (&UiNode, String)> = HashMap::with_capacity(prev.nodes.len());
    for (idx, key) in prev_keys.iter().enumerate() {
        prev_map.insert(
            key.as_str(),
            (&prev.nodes[idx], node_state_fingerprint(&prev.nodes[idx])),
        );
    }

    let curr_key_set: HashSet<&str> = curr_keys.iter().map(String::as_str).collect();
    let mut added_pos = HashSet::new();
    let mut changed_pos = HashSet::new();
    let mut added_indices = Vec::new();
    let mut changed_indices = Vec::new();

    for (pos, key) in curr_keys.iter().enumerate() {
        match prev_map.get(key.as_str()) {
            None => {
                added_pos.insert(pos);
                added_indices.push(curr.nodes[pos].index);
            }
            Some((_, old_fp)) => {
                if *old_fp != node_state_fingerprint(&curr.nodes[pos]) {
                    changed_pos.insert(pos);
                    changed_indices.push(curr.nodes[pos].index);
                }
            }
        }
    }

    let mut removed_indices = Vec::new();
    for (pos, key) in prev_keys.iter().enumerate() {
        if !curr_key_set.contains(key.as_str()) {
            removed_indices.push(prev.nodes[pos].index);
        }
    }

    let parents = build_depth_parents(&curr.nodes);
    let mut show_pos: HashSet<usize> = added_pos.union(&changed_pos).copied().collect();
    if ctx > 0 {
        let seeds: Vec<usize> = show_pos.iter().copied().collect();
        for seed in seeds {
            let mut cursor = parents[seed];
            let mut steps = 0u8;
            while let Some(anc) = cursor {
                if steps >= ctx {
                    break;
                }
                show_pos.insert(anc);
                cursor = parents[anc];
                steps += 1;
            }
        }
    }

    let mut sorted_pos: Vec<usize> = show_pos.into_iter().collect();
    sorted_pos.sort_unstable();

    let nodes = sorted_pos
        .into_iter()
        .map(|pos| {
            let mark = if added_pos.contains(&pos) {
                "added"
            } else if changed_pos.contains(&pos) {
                "changed"
            } else {
                "context"
            };
            let n = curr.nodes[pos].clone();
            AnnotatedNode {
                token: SnapshotToken::new(curr.epoch, n.index).format(),
                mark: mark.to_string(),
                node: n,
            }
        })
        .collect();

    let unchanged =
        added_indices.is_empty() && changed_indices.is_empty() && removed_indices.is_empty();

    TreeDiff {
        unchanged,
        prev_epoch: prev.epoch,
        curr_epoch: curr.epoch,
        added_indices,
        changed_indices,
        removed_ranges: format_index_ranges(&removed_indices),
        nodes,
    }
}

/// Filter `snap` by optional substring `filter` and/or `role`, retaining up to `context`
/// enclosing ancestor levels around every matched element.
#[must_use]
pub fn project_context(
    snap: &WindowSnapshot,
    filter: Option<&str>,
    role: Option<&str>,
    context: u8,
) -> Vec<AnnotatedNode> {
    let ctx = context.min(MAX_CONTEXT_DEPTH);
    let needle = filter.map(|s| s.to_ascii_lowercase());
    let want_role = role.map(norm_role);
    let parents = build_depth_parents(&snap.nodes);

    let mut matched = HashSet::new();
    for (pos, node) in snap.nodes.iter().enumerate() {
        let role_ok = want_role
            .as_ref()
            .is_none_or(|r| norm_role(&node.role) == *r);
        let text_ok = needle.as_ref().is_none_or(|q| {
            node.name.to_ascii_lowercase().contains(q)
                || node
                    .value
                    .as_deref()
                    .is_some_and(|v| v.to_ascii_lowercase().contains(q))
                || node
                    .automation_id
                    .as_deref()
                    .is_some_and(|a| a.to_ascii_lowercase().contains(q))
        });
        if role_ok && text_ok {
            matched.insert(pos);
        }
    }

    let mut include = matched.clone();
    if ctx > 0 {
        for &seed in &matched {
            let mut cursor = parents[seed];
            let mut steps = 0u8;
            while let Some(anc) = cursor {
                if steps >= ctx {
                    break;
                }
                include.insert(anc);
                cursor = parents[anc];
                steps += 1;
            }
        }
    }

    let mut sorted: Vec<usize> = include.into_iter().collect();
    sorted.sort_unstable();
    sorted
        .into_iter()
        .map(|pos| {
            let n = snap.nodes[pos].clone();
            let mark = if matched.contains(&pos) {
                "match"
            } else {
                "context"
            };
            AnnotatedNode {
                token: SnapshotToken::new(snap.epoch, n.index).format(),
                mark: mark.to_string(),
                node: n,
            }
        })
        .collect()
}

/// What a click at an element does, by role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointRole {
    /// Pressing it through UI Automation does what a click on it does.
    Control,
    /// Decoration inside a control: the click belongs to its parent.
    Inside,
    /// A click means something else here (a caret, a drag, the page).
    Other,
}

#[must_use]
pub fn point_role(role: &str) -> PointRole {
    match role {
        "Button" | "CheckBox" | "RadioButton" | "Hyperlink" | "MenuItem" | "TabItem"
        | "ListItem" | "TreeItem" | "SplitButton" => PointRole::Control,
        "Text" | "Image" | "Group" | "Pane" | "Custom" => PointRole::Inside,
        _ => PointRole::Other,
    }
}

/// The pressable control at `point` when every element there is nested in the one before it.
/// `None` when two separate elements share the point, or when nothing there can be pressed.
#[must_use]
pub fn nested_control_at(nodes: &[UiNode], point: Point) -> Option<&UiNode> {
    let mut chain: Vec<&UiNode> = Vec::new();
    // Shallowest depth seen since the last element of the chain.
    let mut since = u16::MAX;
    for node in nodes {
        since = since.min(node.depth);
        if node.rect.is_empty() || !node.rect.contains(point) {
            continue;
        }
        if chain.last().is_some_and(|last| since <= last.depth) {
            return None;
        }
        chain.push(node);
        since = u16::MAX;
    }
    for node in chain.into_iter().rev() {
        match point_role(&node.role) {
            PointRole::Control => return Some(node),
            PointRole::Inside => {}
            PointRole::Other => return None,
        }
    }
    None
}

/// Whether a Chromium window has not built its page's tree yet: hardly any nodes and an empty
/// Document, or no Document at all in a window that should have one (`expects_page`).
#[must_use]
pub fn is_unbuilt_page(nodes: &[UiNode], expects_page: bool) -> bool {
    let mut documents = nodes.iter().enumerate().filter(|(_, n)| n.role == "Document").peekable();
    nodes.len() <= 32
        && if documents.peek().is_none() {
            expects_page
        } else {
            documents.all(|(i, d)| nodes.get(i + 1).is_none_or(|next| next.depth <= d.depth))
        }
}

/// Longest name or value printed in a listing; the rest stays available through `nodes`.
const MAX_LISTED_CHARS: usize = 200;

fn listed(text: &str) -> String {
    match text.char_indices().nth(MAX_LISTED_CHARS) {
        None => format!("{text:?}"),
        Some((cut, _)) => format!(
            "{:?}… (+{} chars)",
            &text[..cut],
            text[cut..].chars().count()
        ),
    }
}

/// A node can be redundant only when it carries no state, value or distinct action.
fn is_plain(n: &UiNode) -> bool {
    n.enabled
        && n.selected != Some(true)
        && n.value.as_deref().is_none_or(str::is_empty)
        && !n.focused
        && n.actions.iter().all(|a| a == "scroll_into_view")
}

/// Render a token-efficient indented tree listing for LLM consumption.
///
/// A whole tree leaves out unnamed containers, scroll bar parts and text that repeats its
/// parent's name; every node keeps its token and stays in `nodes`. Filtered and diff listings
/// print every node they were given.
#[must_use]
pub fn render_compact_nodes(nodes: &[AnnotatedNode]) -> String {
    let whole = nodes.iter().all(|n| n.mark == "node");
    let base = nodes.iter().map(|n| n.node.depth).min().unwrap_or(0);
    let mut out = String::new();
    // Listed ancestors of the current node: tree depth and name.
    let mut parents: Vec<(u16, &str)> = Vec::new();
    let mut hidden_below: Option<u16> = None;
    for item in nodes {
        let n = &item.node;
        let level = if whole {
            if hidden_below.is_some_and(|d| n.depth > d) {
                continue;
            }
            hidden_below = None;
            while parents.last().is_some_and(|(d, _)| *d >= n.depth) {
                parents.pop();
            }
            if n.role == "ScrollBar" {
                hidden_below = Some(n.depth);
                continue;
            }
            let container = matches!(n.role.as_str(), "Pane" | "Group" | "Custom") && n.name.is_empty();
            let repeats_parent = n.role == "Text"
                && parents
                    .last()
                    .is_some_and(|(_, name)| !name.is_empty() && *name == n.name);
            if (container || repeats_parent) && is_plain(n) {
                continue;
            }
            let level = parents.len();
            parents.push((n.depth, &n.name));
            level
        } else {
            usize::from(n.depth - base)
        };
        let prefix = match item.mark.as_str() {
            "added" => "+ ",
            "changed" => "~ ",
            "context" => "· ",
            _ => "",
        };
        out.push_str(prefix);
        out.push_str(&"  ".repeat(level.min(12)));
        out.push_str(&format!("[{}] {}", item.token, n.role));
        if !n.name.is_empty() {
            out.push(' ');
            out.push_str(&listed(&n.name));
        }
        if let Some(val) = &n.value
            && !val.is_empty()
        {
            out.push_str(" = ");
            out.push_str(&listed(val));
        }
        let can = |action: &str| n.actions.iter().any(|a| a == action);
        let mut states = Vec::new();
        // Providers report a default toggle state for controls that cannot toggle.
        if let Some(state) = &n.toggle_state
            && can("toggle")
        {
            states.push(state.as_str());
        }
        if n.selected == Some(true) {
            states.push("selected");
        }
        if n.focused {
            states.push("focused");
        }
        if !n.enabled {
            states.push("disabled");
        }
        if !states.is_empty() {
            out.push_str(&format!(" ({})", states.join(", ")));
        }
        // Nearly every web node can scroll into view, so listing it tells nothing.
        let actions: Vec<&str> = n
            .actions
            .iter()
            .map(String::as_str)
            .filter(|a| *a != "scroll_into_view")
            .collect();
        if !actions.is_empty() {
            out.push_str(&format!(" [{}]", actions.join(",")));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(index: usize, depth: u16, role: &str, name: &str, value: Option<&str>) -> UiNode {
        UiNode {
            index,
            role: role.into(),
            name: name.into(),
            value: value.map(Into::into),
            automation_id: None,
            class_name: None,
            framework_id: None,
            runtime_id: vec![42, index as i32],
            rect: Rect::new(0, 0, 100, 24),
            depth,
            enabled: true,
            focused: false,
            offscreen: false,
            selected: None,
            toggle_state: None,
            actions: vec!["invoke".into()],
            is_password: None,
        }
    }

    fn at(index: usize, depth: u16, role: &str, rect: (i32, i32, i32, i32)) -> UiNode {
        UiNode {
            rect: Rect::new(rect.0, rect.1, rect.2, rect.3),
            ..node(index, depth, role, "", None)
        }
    }

    #[test]
    fn only_a_field_that_was_judged_and_takes_no_password_gives_its_value() {
        for (role, is_password, shown) in [
            ("Edit", Some(false), true),
            ("Edit", Some(true), false),
            ("Edit", None, false),
            ("ComboBox", None, false),
            ("Slider", None, true),
        ] {
            let field = UiNode { is_password, ..node(1, 1, role, "Code", Some("4711")) }.guarded();
            assert_eq!(field.value.is_some(), shown, "{role} {is_password:?}");
            assert_eq!(listing(vec![field]).contains("4711"), shown);
        }
    }

    #[test]
    fn a_point_presses_the_control_around_it_unless_something_else_is_there() {
        let window = at(0, 0, "Window", (0, 0, 400, 300));
        let button = at(1, 1, "Button", (10, 10, 100, 30));
        let icon = at(2, 2, "Image", (12, 12, 16, 16));
        let field = at(3, 1, "Edit", (10, 60, 100, 30));
        let nodes = vec![window.clone(), button.clone(), icon.clone(), field];
        let hit = |nodes: &[UiNode], x, y| nested_control_at(nodes, Point::new(x, y)).map(|n| n.index);
        assert_eq!(hit(&nodes, 15, 15), Some(1));
        assert_eq!(hit(&nodes, 20, 70), None, "a field needs a caret, not a press");
        assert_eq!(hit(&nodes, 300, 200), None);
        // A panel drawn over the button is a separate element at the same point.
        let covered = vec![window, button, icon, at(3, 1, "Pane", (0, 0, 200, 200))];
        assert_eq!(hit(&covered, 15, 15), None);
        assert_eq!(hit(&covered, 80, 30), None);
    }

    #[test]
    fn an_empty_document_is_an_unbuilt_page_and_a_small_page_is_not() {
        let window = at(0, 0, "Window", (0, 0, 9, 9));
        let document = at(1, 1, "Document", (0, 0, 9, 9));
        let button = at(2, 2, "Button", (0, 0, 9, 9));
        assert!(is_unbuilt_page(&[window.clone(), document.clone()], true));
        assert!(!is_unbuilt_page(&[window.clone(), document, button.clone()], true));
        assert!(is_unbuilt_page(std::slice::from_ref(&window), true));
        assert!(!is_unbuilt_page(&[window, button], false), "a menu has no page");
    }

    fn listing(nodes: Vec<UiNode>) -> String {
        let nodes: Vec<AnnotatedNode> = nodes
            .into_iter()
            .map(|node| AnnotatedNode {
                token: node.index.to_string(),
                mark: "node".into(),
                node,
            })
            .collect();
        render_compact_nodes(&nodes)
    }

    #[test]
    fn a_whole_listing_drops_scaffolding_and_keeps_the_nesting_of_what_is_left() {
        let plain = |index, depth, role: &str, name: &str| UiNode {
            actions: vec!["scroll_into_view".into()],
            ..node(index, depth, role, name, None)
        };
        let text = listing(vec![
            plain(0, 0, "Window", "App"),
            plain(1, 1, "Pane", ""),
            plain(2, 2, "Group", ""),
            node(3, 3, "Button", "Save", None),
            plain(4, 4, "Text", "Save"),
            plain(5, 2, "ScrollBar", "Vertical"),
            node(6, 3, "Button", "Line up", None),
            plain(7, 1, "Text", "Ready"),
        ]);
        assert_eq!(
            text,
            "[0] Window \"App\"\n  [3] Button \"Save\" [invoke]\n  [7] Text \"Ready\"\n"
        );
    }

    #[test]
    fn a_repeated_label_keeps_its_own_action_or_state() {
        let mut focused = node(2, 1, "Text", "Save", None);
        focused.actions.clear();
        focused.focused = true;
        let text = listing(vec![
            node(0, 0, "Group", "Save", None),
            node(1, 1, "Text", "Save", None),
            focused,
        ]);
        assert!(text.contains("[1] Text \"Save\" [invoke]"));
        assert!(text.contains("[2] Text \"Save\" (focused)"));
    }

    #[test]
    fn a_listing_shows_state_and_shortens_long_values() {
        let mut agree = node(0, 0, "CheckBox", "Agree", None);
        agree.actions = vec!["toggle".into()];
        agree.toggle_state = Some("on".into());
        agree.enabled = false;
        // A provider default on a control that cannot toggle is not a state.
        let mut save = node(1, 0, "Button", "Save", None);
        save.toggle_state = Some("indeterminate".into());
        let notes = node(2, 0, "Edit", "Notes", Some(&"é".repeat(250)));
        let text = listing(vec![agree, save, notes]);
        assert!(text.contains("CheckBox \"Agree\" (on, disabled) [toggle]\n"));
        assert!(text.contains("Button \"Save\" [invoke]\n"));
        assert!(text.contains("\"… (+50 chars)"));
    }

    #[test]
    fn parses_and_formats_snapshot_tokens() {
        let tok = SnapshotToken::new(0x1a2b, 17);
        let s = tok.format();
        assert_eq!(s, "s00001a2b:17");
        assert_eq!(SnapshotToken::parse(&s), Some(tok));
        assert_eq!(SnapshotToken::parse("bad:1"), None);
    }

    #[test]
    fn diff_detects_value_change_rect_change_and_structural_move() {
        let mut ledger = ElementLedger::new(DEFAULT_LEDGER_CAP);
        let scope = ObserveScope {
            max_nodes: 250,
            max_depth: 20,
            include_offscreen: false,
            traverse_document: false,
        };
        let (s1, _) = ledger.publish(
            100,
            42,
            "Demo".into(),
            false,
            scope,
            vec![
                node(0, 0, "Window", "Demo", None),
                node(1, 1, "Group", "Panel A", None),
                node(2, 2, "Button", "OK", None),
                node(3, 1, "Group", "Panel B", None),
                node(4, 2, "Edit", "Query", Some("old")),
            ],
        );
        let (s2, prev) = ledger.publish(
            100,
            42,
            "Demo".into(),
            false,
            scope,
            vec![
                node(0, 0, "Window", "Demo", None),
                node(1, 1, "Group", "Panel A", None),
                node(2, 1, "Group", "Panel B", None),
                node(3, 2, "Button", "OK", None),
                node(4, 2, "Edit", "Query", Some("new")),
            ],
        );

        let diff = diff_snapshots(&prev.unwrap(), &s2, 2);
        assert!(!diff.unchanged);
        assert_eq!(diff.added_indices, vec![3]);
        assert_eq!(diff.changed_indices, vec![4]);
        assert_eq!(diff.removed_ranges, vec!["2"]);
        assert!(
            diff.nodes
                .iter()
                .any(|n| n.node.index == 0 && n.mark == "context")
        );
        assert!(
            diff.nodes
                .iter()
                .any(|n| n.node.index == 2 && n.mark == "context")
        );
        assert_ne!(s1.epoch, 0);
        assert_ne!(s1.epoch, s2.epoch);
    }

    #[test]
    fn mismatched_observe_scope_does_not_return_prev_for_diff() {
        let mut ledger = ElementLedger::new(DEFAULT_LEDGER_CAP);
        let s_a = ObserveScope {
            max_nodes: 50,
            max_depth: 10,
            ..Default::default()
        };
        let s_b = ObserveScope {
            max_nodes: 250,
            max_depth: 20,
            ..Default::default()
        };
        ledger.publish(
            5,
            1,
            "W".into(),
            false,
            s_a,
            vec![node(0, 0, "Window", "W", None)],
        );
        let (_, prev) = ledger.publish(
            5,
            1,
            "W".into(),
            false,
            s_b,
            vec![node(0, 0, "Window", "W", None)],
        );
        assert!(prev.is_none());
    }

    #[test]
    fn ledger_retires_old_epochs_and_refinds_unique_target() {
        let mut ledger = ElementLedger::new(2);
        let scope = ObserveScope::default();
        let (first, _) = ledger.publish(
            7,
            1,
            "W".into(),
            false,
            scope,
            vec![node(0, 0, "Button", "Save", None)],
        );
        ledger.publish(
            7,
            1,
            "W".into(),
            false,
            scope,
            vec![node(0, 0, "Button", "Save", None)],
        );
        let (third, _) = ledger.publish(
            7,
            1,
            "W".into(),
            false,
            scope,
            vec![node(0, 0, "Button", "Save", None)],
        );

        assert!(matches!(
            ledger.resolve(7, SnapshotToken::new(first.epoch, 0)),
            Err(ResolveError::EpochRetired { requested, latest })
                if requested == first.epoch && latest == third.epoch
        ));
        let (refound_tok, refound_node) = ledger.refind_unique(7, "button", "Save", None).unwrap();
        assert_eq!(refound_tok, SnapshotToken::new(third.epoch, 0));
        assert_eq!(refound_node.name, "Save");
    }

    #[test]
    fn project_context_keeps_ancestors_without_duplicates() {
        let snap = WindowSnapshot {
            epoch: 4,
            hwnd: 99,
            pid: 1,
            title: "App".into(),
            truncated: false,
            scope: ObserveScope::default(),
            nodes: vec![
                node(0, 0, "Window", "App", None),
                node(1, 1, "Group", "Sidebar", None),
                node(2, 2, "Button", "Deploy", None),
                node(3, 1, "Group", "Footer", None),
                node(4, 2, "Text", "Ready", None),
            ],
        };
        let projected = project_context(&snap, Some("deploy"), None, 2);
        let indices: Vec<usize> = projected.iter().map(|p| p.node.index).collect();
        assert_eq!(indices, vec![0, 1, 2]);
        assert_eq!(projected[2].mark, "match");
        assert_eq!(projected[1].mark, "context");
    }
}

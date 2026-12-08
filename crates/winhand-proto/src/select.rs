//! Window-selector resolution over a z-ordered top-level window list, and the `candidates`
//! lists errors carry so an agent can retry without another round trip.

use crate::protocol::{
    ErrorCode, MAX_CANDIDATES, RpcError, WindowInfo, WindowMatch, WindowSelector,
};
use std::collections::HashSet;

/// Lower-cased image name without a trailing `.exe`.
fn process_stem(name: &str) -> String {
    let lower = name.trim().to_lowercase();
    match lower.strip_suffix(".exe") {
        Some(stem) => stem.to_string(),
        None => lower,
    }
}

fn non_blank(s: Option<&String>) -> Option<&str> {
    s.map(|s| s.trim()).filter(|s| !s.is_empty())
}

impl WindowSelector {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        non_blank(self.title.as_ref()).is_none() && non_blank(self.process.as_ref()).is_none()
    }

    /// Case-insensitive title substring and exact image name (with or without `.exe`).
    #[must_use]
    pub fn matches(&self, w: &WindowInfo) -> bool {
        non_blank(self.title.as_ref())
            .is_none_or(|t| w.title.to_lowercase().contains(&t.to_lowercase()))
            && non_blank(self.process.as_ref())
                .is_none_or(|p| process_stem(&w.process_name) == process_stem(p))
    }

    fn describe(&self) -> String {
        match (
            non_blank(self.title.as_ref()),
            non_blank(self.process.as_ref()),
        ) {
            (Some(t), Some(p)) => format!("title {t:?} in process {p:?}"),
            (Some(t), None) => format!("title {t:?}"),
            (None, Some(p)) => format!("process {p:?}"),
            (None, None) => "an empty selector".into(),
        }
    }
}

/// `"<title> (<process>) hwnd=<n>"`, the form windows take in error `candidates`.
#[must_use]
pub fn window_label(w: &WindowInfo) -> String {
    format!("{} ({}) hwnd={}", w.title, w.process_name, w.hwnd)
}

/// Pick the window `sel` names in `windows` (z-order, topmost first): the foreground match,
/// else the topmost match. Also returns the other matches (at most [`MAX_CANDIDATES`]).
pub fn resolve_window<'a>(
    windows: &'a [WindowInfo],
    sel: &WindowSelector,
) -> Result<(&'a WindowInfo, Vec<WindowMatch>), RpcError> {
    if sel.is_empty() {
        return Err(RpcError::new(
            ErrorCode::InvalidRequest,
            "window selector needs a title or a process",
        ));
    }
    let matches: Vec<&WindowInfo> = windows.iter().filter(|w| sel.matches(w)).collect();
    let Some(pick) = matches
        .iter()
        .copied()
        .find(|w| w.is_foreground)
        .or_else(|| matches.first().copied())
    else {
        return Err(RpcError::new(
            ErrorCode::NotFound,
            format!("no top-level window matches {}", sel.describe()),
        )
        .hint("use a title substring or a process name from candidates")
        .candidates(
            windows
                .iter()
                .take(MAX_CANDIDATES)
                .map(window_label)
                .collect(),
        ));
    };
    let others = matches
        .iter()
        .filter(|w| w.hwnd != pick.hwnd)
        .take(MAX_CANDIDATES)
        .map(|w| WindowMatch {
            hwnd: w.hwnd,
            title: w.title.clone(),
        })
        .collect();
    Ok((pick, others))
}

/// Up to [`MAX_CANDIDATES`] distinct non-empty names: case-insensitive prefix matches of
/// `wanted` first, then substring matches; when nothing matches, the first names in order.
#[must_use]
pub fn name_candidates<'a>(names: impl IntoIterator<Item = &'a str>, wanted: &str) -> Vec<String> {
    let want = wanted.trim().to_lowercase();
    let mut seen = HashSet::new();
    let (mut prefix, mut substring, mut first) = (Vec::new(), Vec::new(), Vec::new());
    for name in names {
        let name = name.trim();
        if name.is_empty() || !seen.insert(name) {
            continue;
        }
        let lower = name.to_lowercase();
        if !want.is_empty() && lower.starts_with(&want) {
            prefix.push(name);
        } else if !want.is_empty() && lower.contains(&want) {
            substring.push(name);
        } else if first.len() < MAX_CANDIDATES {
            first.push(name);
        }
    }
    prefix.extend(substring);
    let pool = if prefix.is_empty() { first } else { prefix };
    pool.into_iter()
        .take(MAX_CANDIDATES)
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bad_uia::{AccessibilityStrategy, WindowToolkit};
    use crate::geometry::Rect;

    fn win(hwnd: u64, title: &str, process: &str, foreground: bool) -> WindowInfo {
        WindowInfo {
            hwnd,
            pid: hwnd as u32,
            process_name: process.into(),
            class_name: "C".into(),
            title: title.into(),
            rect: Rect::new(0, 0, 10, 10),
            visible_rect: Rect::new(0, 0, 10, 10),
            is_minimized: false,
            is_foreground: foreground,
            is_hung: false,
            strategy: AccessibilityStrategy::NativeUia,
            toolkit: WindowToolkit::Win32,
        }
    }

    fn sel(title: Option<&str>, process: Option<&str>) -> WindowSelector {
        WindowSelector {
            title: title.map(Into::into),
            process: process.map(Into::into),
        }
    }

    #[test]
    fn foreground_match_beats_z_order_and_others_are_listed() {
        let list = [
            win(1, "notes.txt - Notepad", "Notepad.exe", false),
            win(2, "Untitled - Notepad", "Notepad.exe", true),
            win(3, "Turbo Power", "ThrottleStop.exe", false),
        ];
        let (pick, others) = resolve_window(&list, &sel(Some("notepad"), None)).unwrap();
        assert_eq!(pick.hwnd, 2);
        assert_eq!(
            others,
            [WindowMatch {
                hwnd: 1,
                title: "notes.txt - Notepad".into()
            }]
        );
    }

    #[test]
    fn topmost_match_wins_without_a_foreground_match() {
        let list = [
            win(5, "Settings", "explorer.exe", true),
            win(7, "Turbo Power", "ThrottleStop.exe", false),
            win(9, "ThrottleStop 9.7", "ThrottleStop.exe", false),
        ];
        let (pick, others) = resolve_window(&list, &sel(None, Some("throttlestop"))).unwrap();
        assert_eq!(pick.hwnd, 7);
        assert_eq!(others.len(), 1);
        let (pick, others) =
            resolve_window(&list, &sel(Some("turbo"), Some("THROTTLESTOP.EXE"))).unwrap();
        assert_eq!((pick.hwnd, others.len()), (7, 0));
    }

    #[test]
    fn process_must_match_exactly() {
        let list = [win(1, "a", "ThrottleStopHelper.exe", false)];
        let err = resolve_window(&list, &sel(None, Some("ThrottleStop"))).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
    }

    #[test]
    fn no_match_lists_visible_windows_as_candidates() {
        let list: Vec<_> = (1..=12)
            .map(|i| win(i, &format!("w{i}"), "app.exe", false))
            .collect();
        let err = resolve_window(&list, &sel(Some("missing"), None)).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
        assert!(err.hint.is_some());
        assert_eq!(err.candidates.len(), MAX_CANDIDATES);
        assert_eq!(err.candidates[0], "w1 (app.exe) hwnd=1");
    }

    #[test]
    fn empty_selector_is_invalid() {
        let err = resolve_window(&[], &sel(Some("  "), None)).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }

    #[test]
    fn name_candidates_rank_prefix_then_substring_then_first_names() {
        let names = [
            "Apply",
            "Turbo Power",
            "Set Turbo",
            "turbo boost",
            "Apply",
            "",
            "OK",
        ];
        assert_eq!(
            name_candidates(names, "TURBO"),
            ["Turbo Power", "turbo boost", "Set Turbo"]
        );
        assert_eq!(
            name_candidates(names, "zzz"),
            ["Apply", "Turbo Power", "Set Turbo", "turbo boost", "OK"]
        );
        let many: Vec<String> = (0..30).map(|i| format!("item {i}")).collect();
        assert_eq!(
            name_candidates(many.iter().map(String::as_str), "item").len(),
            MAX_CANDIDATES
        );
    }
}

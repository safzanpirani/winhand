# winhand

winhand lets a program drive Windows desktop apps the way a person does. It reads each window's UI Automation tree, clicks, types, pastes, scrolls, moves and resizes windows, launches apps and captures screenshots, and it answers requests in a few milliseconds. It is written for AI agents and scripts that control a Windows PC remotely, for example over SSH, while someone may still be using that PC.

It runs as a small daemon (`winhand.exe`, about 2 MB) inside the logged-in user's desktop session. Clients talk to it over an authenticated loopback TCP port or a named pipe with `winhand call`.

## What it does

- **Observe.** Lists windows and displays, returns a compact element tree for a window, and reports what changed since the last observation as a structural diff. The tree includes the page inside Chromium and Electron windows, leaves out unnamed containers, and says which controls are on, selected, focused or disabled. Element tokens stay valid across observations and are refound once if the UI shifts.
- **Act.** Invokes, toggles, selects, expands and sets values through UI Automation patterns without moving the mouse when it can. It falls back to `SendInput` clicks, typing, hotkeys and scrolling, with DPI-correct coordinates across mixed-DPI monitors.
- **Capture.** Windows Graphics Capture, then `PrintWindow`, then GDI, with blank frames detected and demoted. Output is JPEG or PNG.
- **Share the desktop.** Real keyboard or mouse input from the person at the PC pauses injected input. Pastes restore the user's clipboard afterwards and stay out of Win+V history.
- **Survive bad apps.** UI Automation runs in a separate worker process that the supervisor kills and restarts when a provider hangs. Window classes with known broken providers go to MSAA instead.

## Install

winhand needs Windows 10 or 11 and is installed from an elevated shell. Build the exe (see below), then:

```powershell
mkdir C:\ProgramData\winhand
copy winhand.exe C:\ProgramData\winhand\
C:\ProgramData\winhand\winhand.exe install-task --exe C:\ProgramData\winhand\winhand.exe
```

`install-task` registers a scheduled task named `Winhand` that starts `winhand serve` in the user's interactive session at logon, on `127.0.0.1:47935`. `winhand doctor` checks the session, DPI awareness, displays and capture support.

Send a request:

```powershell
winhand call --op '{"method":"windows"}'
winhand call --op '{"method":"observe","window":{"process":"notepad.exe"}}'
winhand call --op '{"method":"capture","window":{"title":"Notepad"}}' --out-body shot.jpg
```

`winhand --help` lists every command and flag.

## Security model

- The daemon listens on loopback only. Each connection runs a mutual HMAC-SHA256 handshake with a random bearer token, and every frame after it carries a sequenced, direction-bound HMAC tag, so a local relay cannot inject, reorder or replay requests.
- The token lives in `C:\ProgramData\winhand\daemon.token`. An elevated daemon writes it readable by SYSTEM and Administrators only, with a high-integrity label.
- The optional named pipe rejects remote clients and checks the caller by impersonation after the first read. It is disabled when the daemon runs elevated.
- `install-task` accepts only the ProgramData path, refuses links and junctions, and applies a protected DACL to the directory and exe before it registers the task.
- Apps launched by an elevated daemon start through Explorer, so they run as the user.

## Protocol v3
`protocol_version` 3 (`version --json`, `ping`); client and daemon must match, older requests are not accepted. Requests reject unknown fields (ops, steps, targets, action kinds, selectors).
- **Window selector.** `observe`, `find`, `act`, `wait_change`, `capture` and `batch` take `"window": {"title": "Untitled", "process": "notepad.exe"}` instead of `hwnd` (title: case-insensitive substring; process: exact image name, `.exe` optional). `hwnd` wins when both are given. Several matches: the foreground one, else the topmost in z-order; the rest come back as `result.other_matches: [{"hwnd", "title"}]`.
- **Errors help.** `error.hint` is one actionable sentence and `error.candidates` (≤ 10) lists alternatives: visible windows (`"Title (proc.exe) hwnd=N"`) when a selector matches nothing, close element names when a locator matches nothing, `"re-observe the window"` on `stale_token`.
- **Elevation.** `ping`/`status`/`doctor --json` report `integrity_level` (`low|medium|high|system`). A target window whose process runs above the daemon's level fails with `uipi_blocked` instead of a silent one-node tree. `install-task` registers `RunLevel` `HighestAvailable` and starts `serve` under `conhost.exe --headless` (no console window); the worker is spawned with `CREATE_NO_WINDOW`.
- **Install and secrets.** Everything lives in `C:\ProgramData\winhand\` (exe, `daemon.token`, `task.xml`). `install-task` only accepts `--exe %ProgramData%\winhand\winhand.exe`; it refuses links/junctions on that path and a directory or exe not owned by Administrators or SYSTEM, then gives both a protected DACL (owner Administrators; SYSTEM and Administrators full, Users read+execute) and registers the task from `task.xml` there. An elevated `serve` writes the token readable by SYSTEM and Administrators only (high-integrity label), so the user's non-elevated token cannot read it, and disables `--pipe` (TCP only). Every event the daemon injects carries a `dwExtraInfo` tag; raw input with that tag is ignored, everything else (touchpads included) counts as human activity.
- **Act.** A `locator` act on a window with no cached snapshot observes it first. A `point` target is window-local physical pixels of that window's capture (origin = `capture_origin`, its `DWMWA_EXTENDED_FRAME_BOUNDS`); with `expect_frame` (the capture's `physical_rect`) it is refused with `stale_capture` once the window moved or resized (checked under the input lock right before injecting; `place` and `window_state` take the same lock). Without `target` the act goes to the focused control (`type_text`, `paste_text`, `hotkey`; the window must be foreground); with a token/locator target they run only when that element holds keyboard focus (else `focus_not_verified`, nothing typed). Captures report the captured `hwnd` (null for monitor/region) and `capture_origin` = the window's visible frame for every backend. `{"action":"place","x":0,"y":0,"width":1280,"height":1400}` restores the window and puts its visible frame at that virtual-desktop rect (physical pixels); it needs no target. `window_state` without a target acts on the top-level window itself (`minimize|maximize|restore|close|focus`).
- **Press.** `invoke` posts a click to Win32 buttons and selects a list, tree or tab item (open one with a `click` of `count` 2). For other controls it uses Invoke, Toggle, Select, Expand/Collapse or the default action. It does not raise the window or move the mouse. When the press opens a window, the receipt names it (`opened "Title" hwnd N`). If the handler takes longer than 1.5 s and no window appears, `timeout` means the outcome is unknown: inspect the window before sending more input. A disabled control returns `invalid_request`.
- **Press at a point.** `invoke` with a `point` target presses the button, link, box, tab, menu or list item at that point, also in a window that others cover. When no such control is there it returns `unsupported`, or clicks with the real mouse if `foreground_fallback` is set. A layer that an app hides from accessibility cannot be seen, so the control under it is pressed.
- **Type into a field.** `type_text` with a token or locator adds text at the end of a native edit control, or fills an empty field, without focus. Other fields need the keyboard: `foreground_fallback` clicks the field first, in the foreground window only.
- **New pages.** The first `observe` of a Chromium window waits up to 2.5 s for its page to be built.
- **Launch.** A program that cannot be found fails with `not_found` before Explorer can show an error box.
- **Locators.** A locator that finds nothing, or whose control moved, makes the daemon read the whole window once more, scrolled-out rows included. Names match exactly, then ignoring case. Several matches return `ambiguous_target` with a token and position for each.
- **Observe defaults.** `max_nodes` 600, `max_depth` 32, `traverse_document` true (`false` stops at a Chromium page's Document).
- **Paste.** The daemon pins the original control's UI Automation RuntimeId for `paste_text` and for `set_value` when it falls back to pasting. It checks that identity before Ctrl+V and Enter. A missing or different identity returns `focus_not_verified`. A clipboard change returns `clipboard_changed` and cancels the remaining keystrokes. The daemon restores the previous contents only if no other app has written a newer copy. If Ctrl+V already ran, check the control before retrying.
- **Mixed batch.** Steps are tagged by `"step"`: `act`, `observe`, `find`, `wait`, `focus_window`, `launch` (`{"path", "args"?, "wait_window"?, "timeout_ms"?}`; an elevated daemon starts it through Explorer, so it runs as the user). Launch results: `{"new_window", "pid"?, "hwnd"?, "title"?, "process_name"?}`; no `hwnd` means the shell accepted it but no window appeared. A window that appears but cannot be tied to `path` (a launcher such as `conhost.exe`) is reported after 3 s with `new_window: false`. The batch `hwnd`/`window` is the default window for steps that name none (`act` steps take `hwnd` too); without one, the latest `focus_window` or verified-new `launch` window is, and entering a `launch` clears it until that launch verifies a new window. After `focus_window`, the rest of the batch keeps the foreground input lock. Step results: `{index, kind, ok, result?, error?}`; an unmet `wait` fails its step with `timeout`.

```json
{"method":"batch","steps":[
  {"step":"launch","path":"notepad.exe"},
  {"step":"focus_window"},
  {"step":"act","kind":{"action":"type_text","text":"hello"}},
  {"step":"wait","condition":{"kind":"text_present","text":"hello"},"timeout_ms":3000}
]}
```

## Crates

- `winhand-proto`: platform-neutral wire framing (`[u32le header_len][JSON][u32le body_len][binary]`), the typed RPC schema, DPI and virtual-desktop math, the element ledger and tree diffs, window-class routing and the authentication primitives. It builds and tests on any OS.
- `winhand-win`: the Windows engine: UI Automation, capture, input, clipboard, the named pipe and task installation.
- `winhand`: the binary with `serve`, `worker`, `call`, `doctor`, `install-task` and `version`.

## Build

On Windows, `cargo build --release` produces `target/release/winhand.exe`. From Linux or macOS, cross-compile with [cargo-xwin](https://github.com/rust-cross/cargo-xwin):

```bash
cargo test --workspace
cargo xwin build --release --target x86_64-pc-windows-msvc -p winhand
sh scripts/build-release.sh   # same build, copied to dist/ with its SHA-256
```

`winhand version --json` prints `{version, protocol_version, os, arch}`.

## Exit codes

- `0`: ok
- `1`: runtime or RPC failure. A failure after the request was written prints `outcome unknown:`, so do not resend it blindly.
- `2`: usage or invalid flag
- `3`: authentication failure
- `4`: timeout or hung UI Automation provider
- `5`: `call` never sent the request (connect, token, handshake or version failure), so it is safe to retry

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

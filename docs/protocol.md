# The protocol of machand, winhand and droidhand

One JSON request goes in, one JSON answer comes back. This page describes version 3 in full for [winhand](https://github.com/safzanpirani/winhand), whose `winhand-proto` crate defines it. [machand](https://github.com/safzanpirani/machand) uses that crate. [droidhand](https://github.com/safzanpirani/droidhand) speaks the same language with some words of its own.

## Requests

| Method | What it does | machand | winhand | droidhand |
|---|---|---|---|---|
| `windows` | lists the open windows | yes | yes | the open apps |
| `observe` | reads a window as text | yes | yes | the whole screen |
| `find` | finds controls by name or role | yes | yes | no |
| `act` | does one thing to one control | yes | yes | yes |
| `batch` | runs a list of steps | yes | yes | yes |
| `wait_change` | waits for a change, for rest, or for a text | yes | yes | for rest or a text |
| `capture` | takes a picture | windows only | windows, monitors, regions | the screen |
| `launch` | opens an app, a file or an address | as a step | as a step | as a step or by itself |
| `displays`, `status` | describe the screens and the daemon | yes | yes | no; `droidhand status` |
| `ping` | asks whether the daemon answers | yes | yes | yes |
| `menu` | runs a menu bar command by its path | yes | no | no |
| `permissions` | shows what macOS allows | yes | no | no |
| `tree` | prints every node, for finding faults | no | no | yes |

## Steps of a batch

`act`, `observe`, `find`, `wait`, `focus_window` and `launch` in machand and winhand. `act`, `observe`, `wait`, `launch`, `front`, `read` and `expect` in droidhand:

- `front` brings an app forward unless it is there already.
- `read` copies a control, some rows of a list or the clipboard into the answer. With `"as": "name"` a later step can use the value as `{name}`.
- `expect` checks that a text or a state is there, or gone.
- `wait` in droidhand can name several texts with `"any": ["Sent", "Try again"]`, and `matched` says which one came. `"new": true` in the condition counts only what was not there before the last step. The wait ends early with `settled` when the screen has come to rest without the text; `"full": true` on the step waits to the end.

## What droidhand takes beside the steps

These stand next to `"steps"`:

| Field | What it does |
|---|---|
| `"observe": true` | adds the screen after the last step, as `after` |
| `"never": ["Pay"]` | refuses to press anything with that name, whatever the steps say |
| `"app": "Clock"` | lists and presses only this app |
| `"keep_going": true` | goes on after a failed step |
| `"changes": true` | gives only the lines that are new since the last listing |
| `"private": true` | shows one-time codes and what notifications say, which are left out otherwise |
| `"nobody_is_there": true` | acts although the phone does not tell when somebody touches it |

A target can say `"within": "Tent"` to mean the row with that text, and `scroll` takes `"direction": "down"` or `"until": "Storage"`.

## Actions

| Action | machand | winhand | droidhand |
|---|---|---|---|
| `invoke`, `click`, `type_text`, `set_value`, `hotkey`, `scroll` | yes | yes | yes |
| `window_state` | yes | yes | `minimize` and `close` |
| `toggle`, `select`, `expand`, `collapse`, `scroll_into_view`, `set_range_value`, `paste_text`, `place`, `locate` | yes | yes | no; `invoke` and `set_value` cover switches, lists and sliders |
| `move` (the mouse) | refused | yes | no |

## Where the three differ

- **Places.** machand counts in points, winhand in physical pixels, droidhand on a screen whose longer side is 1280.
- **The end of a batch.** For the last state add an `observe` step in machand and winhand, and `"observe": true` in droidhand. `final_observe_diff` works in winhand only.
- **The answer to a batch.** In machand and winhand `completed` is the number of steps that worked, `failed_step` counts from 0, and the `ok` of the whole answer stays true when a step fails. In droidhand `completed` is true or false, `failed_step` and `error.step` count from 1, and a failed step makes `ok` false, gives exit code 1 and adds the screen as `after`.
- **Text instead of JSON.** `droidhand call --text` prints the steps and the screen as plain text. In machand and winhand read `compact_text`.
- **`ping`.** droidhand answers with `holds_screen`, `locked`, `awake` and a sentence in `says`.
- **Did anything happen?** `retryable: true` in an error means that the step was not carried out. In winhand and droidhand some input may have gone out while the step was prepared, so look first. droidhand also says `sent` for each failed step and for the whole batch.
- **Mistakes in a request.** machand and winhand refuse a field they do not know, except in machand's own `menu` and `permissions`. droidhand ignores it.
- **Numbers of controls.** All three print `[token:number]`. In droidhand a control keeps its number while its name stays the same. In machand and winhand a number belongs to the reading that printed it and works for the last eight readings of a window.

## winhand in detail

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

## Exit codes of winhand

- `0`: ok
- `1`: runtime or RPC failure. A failure after the request was written prints `outcome unknown:`, so do not resend it blindly.
- `2`: usage or invalid flag
- `3`: authentication failure
- `4`: timeout or hung UI Automation provider
- `5`: `call` never sent the request (connect, token, handshake or version failure), so it is safe to retry

machand and droidhand use 0, 1, 2 and 5 with the same meaning.

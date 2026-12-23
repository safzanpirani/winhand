# Contributing

Bug reports and small fixes are welcome. Please open an issue before you start on something larger, so that nobody works for nothing.

- winhand drives the app windows of a Windows PC. The most useful report has the request, the whole answer and what was really on the screen. Take out names and texts that are private.
- `cargo test --workspace` runs on any system. The checks on GitHub also install winhand on a Windows machine and run `examples/packing-list.ps1`. For a change in `winhand-win`, say in the pull request which Windows version you tried it on.
- machand, winhand and droidhand share one [protocol](https://github.com/safzanpirani/winhand/blob/main/docs/protocol.md). A change to requests or answers has to fit all three.
- Code taken from another project needs its licence in the notices.

By contributing you agree that your work is licensed under MIT and Apache-2.0, like the rest.

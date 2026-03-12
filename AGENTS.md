# Repository Guidelines

## Project Structure & Module Organization

This repository is a small macOS clipboard conversion toolkit.

- `notion_to_lark_clipboard.swift`: main converter that reads Notion clipboard data and rewrites it as Feishu/Lark `docx/record`.
- `clipboard_dump.swift`: dumps current macOS pasteboard contents into a timestamped folder for inspection.
- `analyze_dump.py`: parses dump artifacts and Chromium custom clipboard payloads for debugging.
- `clipboard_dump_notion/` and `clipboard_dump_lark/`: checked-in sample captures used as reference fixtures. Raw bytes live under `raw/`; decoded HTML/text lives under `decoded/`.

Keep new scripts at the repository root unless there is enough code to justify a subdirectory.

## Build, Test, and Development Commands

- `swift clipboard_dump.swift --out /tmp/clipboard_dump_test`: capture the current pasteboard into a known directory.
- `env CLANG_MODULE_CACHE_PATH=.swift-cache/clang-module-cache SWIFT_MODULECACHE_PATH=.swift-cache/swift-module-cache swift notion_to_lark_clipboard.swift --from-dump clipboard_dump_notion --dry-run`: generate Lark JSON from the sample Notion dump without touching the clipboard.
- `env CLANG_MODULE_CACHE_PATH=.swift-cache/clang-module-cache SWIFT_MODULECACHE_PATH=.swift-cache/swift-module-cache swift notion_to_lark_clipboard.swift`: convert the current clipboard in place.
- `python3 analyze_dump.py clipboard_dump_notion`: inspect a dump and summarize structure differences.

Use the local `.swift-cache/` paths when running Swift in sandboxed environments.

## Coding Style & Naming Conventions

Use 4-space indentation in Swift and Python. Prefer small helper functions, explicit data structures, and straightforward control flow over abstraction. Use `camelCase` for Swift identifiers and `snake_case` for Python filenames and CLI flags. Keep comments short and only where the binary formats are non-obvious.

There is no configured formatter or linter in this repository. Match the existing style exactly when editing.

## Testing Guidelines

There is no formal automated test suite yet. Validate changes by:

- running the converter with `--dry-run` against `clipboard_dump_notion/`
- comparing the emitted `docx/record` shape with `clipboard_dump_lark/`
- doing one real copy -> convert -> paste check in Feishu Docs for visual parity

When adding support for a new block type, include a representative dump fixture.

## Commit & Pull Request Guidelines

Git history is not available in this workspace snapshot, so use simple imperative commit subjects such as `Add toggle block conversion` or `Fix checked todo mapping`.

PRs should include:

- a short summary of the clipboard formats or block types changed
- the exact validation commands you ran
- before/after notes or screenshots if the pasted rendering changed visibly

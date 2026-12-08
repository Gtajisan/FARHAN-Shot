# FARHAN-Shot Architecture

## Goals
Refactor the existing project incrementally while preserving its own identity, supported installation entry points, and existing history. The Wipwn repository is a reference for clean repository organization and a compact user experience, not a source to copy wholesale.

## Planned layout

```text
FARHAN-Shot/
├── assets/                 # Project-owned logo, screenshots, and documentation images
│   ├── README.md
│   └── screenshots/
├── docs/                   # Architecture, setup, and maintenance guides
├── farhan_shot/            # New, testable Python package (incremental migration)
│   ├── __init__.py
│   ├── cli.py
│   ├── config.py
│   ├── environment.py
│   ├── logging_config.py
│   ├── models.py
│   ├── reporting.py
│   └── safety.py
├── tests/                  # Unit tests; no real wireless hardware in CI
├── main.py                 # Compatibility launcher during migration
├── installer.sh
├── setup.py
├── README.md
├── CHANGELOG.md
└── VERSION
```

## Responsibilities

- `cli.py`: argument parsing, validation, help, and stable exit codes.
- `config.py`: validated non-secret configuration.
- `environment.py`: read-only Linux/Termux and dependency diagnostics.
- `logging_config.py`: consistent console/file logging with sensitive-data redaction.
- `reporting.py`: safe local report serialization and atomic file writes.
- `safety.py`: explicit authorized-scope checks for any permitted assessment workflow.
- `main.py`: compatibility entry point until migration is complete.

## Assets policy

Keep project-owned branding, screenshots, and documentation diagrams under `assets/`. Preserve attribution and license notices for any third-party asset. Do not copy donation QR codes, personal payment details, or operational PIN/credential datasets from another project. Do not import executable payloads or attack automation as assets. Existing operational datasets should not be expanded or repackaged as part of this safe maintenance refactor.

## Migration rules

1. Add CI and architecture documentation first.
2. Add the asset directory with a clear ownership/attribution policy.
3. Extract pure helpers before moving hardware-facing code.
4. Keep platform checks read-only and inject subprocess calls for tests.
5. Keep the existing `python3 main.py --help` entry point working.
6. Update documentation only after behavior is verified by tests.

CI must never access a wireless interface, perform authentication attempts, or run active network testing. The refactor scope is code quality, diagnostics, packaging, tests, and documentation—not improving PIN guessing, brute force, credential recovery, stealth, or unauthorized access.

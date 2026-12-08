# Full Refactor Plan

Reference: https://github.com/anbuinfosec/wipwn
Target: https://github.com/Gtajisan/FARHAN-Shot
Working branch: `refactor/safe-architecture`

## Repository observations

FARHAN-Shot currently has a large single-file Python entry point, Linux/Termux guides, shell installers, and a small pytest suite. Wipwn's public tree has a root-level README, changelog, version file, license, assets directory, and a single entry point. We can adopt the tidy repository conventions while keeping FARHAN-Shot's own source and attribution.

## Phases

### 1. Repository foundation
- Add Python CI for supported Python versions.
- Add architecture and migration documentation.
- Establish asset ownership and attribution rules.

### 2. Asset and documentation organization
- Put project-owned logo/screenshots in `assets/`.
- Move documentation images into `assets/screenshots/` and update Markdown references.
- Keep third-party notices beside reused assets.
- Do not copy donation/payment QR codes or operational PIN/credential datasets from Wipwn.

### 3. Python package extraction
- Extract read-only environment diagnostics, logging, typed configuration, and local reporting.
- Keep `main.py` as a compatibility launcher during migration.
- Test all extracted helpers without root privileges or wireless hardware.

### 4. Reliability and packaging
- Centralize dependency checks and installation guidance.
- Make installer scripts fail clearly and avoid destructive system changes.
- Mock subprocesses and test cleanup, interruption, and permission errors.

### 5. Release readiness
- Verify Linux and Termux instructions.
- Run CI and manual smoke tests.
- Add a changelog and version file only when a release is ready.

## Safety boundary

This is a safe software-maintenance refactor. It does not add or improve PIN guessing, brute-force, credential recovery, rate-limit bypass, stealth, MAC spoofing, or unauthorized access. Automated tests must never initiate wireless authentication or interact with real network interfaces.

## Acceptance checklist

- [ ] CI passes on supported Python versions.
- [ ] Existing CLI help remains available.
- [ ] Tests use mocks for external commands.
- [ ] Asset files have clear ownership and attribution.
- [ ] README image links resolve after asset moves.
- [ ] Termux/Linux support claims are verified.
- [ ] Documentation matches tested behavior.

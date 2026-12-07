# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]
### Changed
- DET-LEAVER-02 deployed as a scheduled analytics rule and proven end to end on 4 December 2026 (incident 244). The `.kql` file now matches the deployed rule: hourly run, 14-day lookback, `ingestion_time()` filter, entity mapping in the header.
- README: "4 December 2026: the rule was not running" section; DET-03 status now shows the deployment date.

### Added
- README: Upstream contributions section listing Azure-Sentinel PRs #15666 and #15633.
- Break my detection: an issue template for reporting a missed attack or a false positive, and a README section on how reports are handled and credited.

## [1.2.1] - 2026-11-30
### Added
- `docs/DET-PHI-01/evidence-review-checklist.md`: what to check in each screenshot before sharing.
- `docs/DET-PHI-01/README.md`: lab account hygiene note for the test account in the screenshots.

### Changed
- DET-PHI-01 write-up revised to v1.2.1 (`docs/DET-PHI-01/DET-PHI-01-brief-v1.2.1.pdf`): corrections and the repository link only. The rule, playbook and tests are unchanged from 1.2.0.
- README: added Known limitations; defined "Validated" as lab-tested, not production-tested; listed the DA-03 rule export.
- DET-PHI-01: aligned the wording of the first playbook failure (400 BadRequest) across the READMEs and the write-up.
- tools/package.json: name, description and licence (MIT) now match the repo.
- tools/validate.js: schema covers every table the repo queries, checks many files in one run, and reports `debug-tail.kql` as a fragment. Result: 16 passed, 0 failed, 1 skipped.

## [1.2.0] - 2026-11-27
### Added
- DET-PHI-01: PHI bulk download from an unfamiliar network. Rule query, Sentinel rule export, response playbook (Logic App template and Graph permission script), synthetic test harness, and lab validation results from 20 to 24 November 2026.
- DA-03: hourly health rule for OfficeActivity records that arrive more than a day late.
- Sample watchlist `PHI-Sensitive-Sites-sample.csv`.
- `docs/DET-PHI-01/`: write-up (PDF) and redacted evidence screenshots.
- `tools/validate.js`: offline KQL syntax and schema check.

## [1.1.0] - 2026-11-15
### Added
- INV-03: hunting query for every sign-in (interactive and non-interactive) since each leaver's own leave date, across the full retention window. Suggested by UriShay (CyberSnap) on Microsoft Tech Community.
### Changed
- README: DET-LEAVER-01 mapped to Valid Accounts T1078 / T1078.004 (previously T1098); clarified that validation was done in a lab environment.

 ## [1.0.0] - 2026-11-11
### Added
- Initial release of leaver account detections (v1 and v2).
- Leaver account re-enablement detection (DET-LEAVER-02).
- Investigation queries for account change and sign-in history.
- Detection Assurance health checks (A01, A03, DA-02).
- Brute force detection rule (MITRE T1110.001).

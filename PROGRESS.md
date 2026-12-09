# TriageLens Progress Tracker

- **Current Phase:** Phase 10 — Tests, CI, release preparation (Complete)
- **Status:** Complete
- **Overall Completion:** 100%

## Completed Phases
- **Phase 0 — Repository and environment setup** (5%)
- **Phase 1 — Data ingestion and normalisation** (15%)
- **Phase 2 — Sigma rule loader and matcher** (30%)
- **Phase 3 — Detection pipeline** (42%)
- **Phase 4 — Enrichment and correlation** (55%)
- **Phase 5 — Local model summaries and grounding** (68%)
- **Phase 6 — Prompt-injection defence** (78%)
- **Phase 7 — Evaluation harness** (86%)
- **Phase 8 — Streamlit dashboard** (92%)
- **Phase 9 — Documentation, diagrams, and demo assets** (96%)
- **Phase 10 — Tests, CI, release preparation** (100%)

## Deliverables Completed
- Added GitHub Actions workflow `.github/workflows/ci.yml` running offline `pytest` across Python 3.11 and 3.12 on push/PR
- Implemented pre-seeded demo mode (`demo/demo_events.json`, `triagelens/demo.py`, `TRIAGELENS_DEMO_MODE=1`, and sidebar `Load Built-in Demo` button in `app.py`)
- Added `Dockerfile.vercel` and `.dockerignore` for stateless OCI container preview on Vercel (`$PORT` / port 80, `/tmp/triagelens_demo.db`)
- Added `tests/test_demo.py` covering demo seeding, `TRIAGELENS_DEMO_MODE=1` auto-seeding, `Escalated` / `False Positive` UI actions, and CLI missing-DB error paths
- Bumped package version to `1.0.0` in `pyproject.toml` and `triagelens/__init__.py` and created local annotated tag `v1.0.0` (not pushed)

## Tests Passing / Failing
- `python -m pytest -v`: **47 passed, 0 failed**

## Known Risks
- Deploying `Dockerfile.vercel` to Vercel requires signing into Vercel / running `vercel deploy` explicitly; local container persistence resets on scale-to-zero and live Ollama is replaced by pre-seeded demo summaries / `summary_unavailable` fallback in cloud deployments.

## Exact Next Phase
- **v1.0.0 Complete.** Ready for explicit user approval to push to GitHub / deploy, or to begin post-v1.0 stretch goals.

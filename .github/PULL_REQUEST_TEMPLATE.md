## Summary

<!-- What does this change do, and why? -->

## Gates

- [ ] Every commit is signed off (`git commit -s`).
- [ ] A test for the behavior was run against code without it and failed for that reason. Say how you saw it fail.
- [ ] A refusal test asserts the reason for the refusal.
- [ ] No runtime dependency was added.
- [ ] `ruff check .`, `ruff format --check .`, `mypy` and `pytest` pass.
- [ ] `python tools/scrub.py` passes on the tree.
- [ ] `CHANGELOG.md` has an entry under `## [Unreleased]`.
- [ ] No credentials, real vault or account names, home-directory paths or private tool names in the diff or the fixtures.

## Control paths

- [ ] This touches `peer/`, `runners/`, `harden.py`, `trust.py`, `config.py`, `server.py` or `cli.py`, and it carries a test that fails if the control is removed.

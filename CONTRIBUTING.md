# Contributing to keysteward

Thanks for considering a contribution. The scope is narrow on purpose: this is a security control, so a small, readable change is easier to trust than a large one.

## Sign your commits (DCO)

Every commit carries a `Signed-off-by` line, which certifies the [Developer Certificate of Origin](https://developercertificate.org/). Use `git commit -s`. A pull request with an unsigned commit is not merged.

## Before you open a pull request

- Open an issue first for anything beyond a small fix.
- Run the checks locally:

  ```sh
  pip install -e '.[dev]'
  ruff check . && ruff format --check .
  mypy
  pytest
  python tools/scrub.py src tests tools docs README.md
  ```

- Add a line to `CHANGELOG.md` under `## [Unreleased]`.
- Keep the runtime dependency list empty. A change that adds one is declined; the process that holds the keys runs no third-party code.

## Tests are written red first

A test for a behavior or a bug must be run against code that lacks the behavior and be seen to fail for that reason, before the fix. Say in the pull request how you saw it fail. A refusal test asserts the reason for the refusal and not only that something was refused: a table of bad inputs that only checks "an error was raised" can pass for the wrong reason.

Validate any name that reaches a template, an argument vector or a path with `fullmatch`. Python's `$` matches before a trailing newline.

## Control paths get a closer read

A change under `src/keysteward/peer/`, `src/keysteward/runners/`, `harden.py`, `trust.py`, `server.py` or `config.py` is a change to a control. `.github/CODEOWNERS` names its owner, and GitHub requests that review, but the repository does not require it. There is one maintainer, who reads each control-path change at the head they merge. The change needs a test that fails if the control is removed, and every required check must pass.

## What not to include

No real credentials, no real vault, account or service names, no home-directory paths and no names of private tools or organizations. Examples use neutral names such as `EXAMPLE_API_KEY` and `my-llm-cli`. The scrub tool in `tools/scrub.py` checks for these and for dashes, banned words and hashtags in markdown.

## Downstream consumers

A consumer that runs the client may check its path before use. To run such a check against the built links in the test suite, set `KEYSTEWARD_CONSUMER_CHECK` to an executable that takes the link path and exits 0 to accept.

## Code of conduct

Participation is governed by `CODE_OF_CONDUCT.md`. Reports go to `conduct@ildan.ai`.

## License

keysteward is released under the Apache License 2.0 (see `LICENSE`). Contributions are accepted under the same license.

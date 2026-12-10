# ildan-keysteward has moved to keysteward

This project is now called `keysteward`. Version 0.2.1 is the last release under the old name. It holds no code and no command: installing it adds only its own description. Every new version is published as `keysteward`.

## How to move

Create a new environment and install the new project there:

```sh
python3 -m venv keysteward-env
keysteward-env/bin/pip install keysteward
```

The command (`keysteward`), the import package, the repository and the service names are unchanged. The five old command names (`key-broker-get`, `key-broker-start`, `key-broker-stop`, `key-broker-status`, `key-broker-request`) still work as aliases through the 2.x line.

## Do not install this over an old environment

The old and the new project share the import package `keysteward`. Installing or upgrading this release in an environment that holds 0.2.0 or earlier removes the old files and leaves no working package. If you need to stay on the old release for now, pin it:

```sh
pip install "ildan-keysteward==0.2.0"
```

One environment holds one of the two projects, never both.

## More

- Source, issues and the changelog: https://github.com/ildan-ai/keysteward
- The new project on the package index: https://pypi.org/project/keysteward/
- The security advisory GHSA-5fw4-9ww2-p9rg stays with this project. It covers 0.1.0, which is yanked.

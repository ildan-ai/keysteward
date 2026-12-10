# ks-exec

A wrapper in the style of `op run`, for a tool that needs a secret in its environment. It gets each value from keysteward, puts the value in the command's environment, and starts the command.

## Usage

```
ks_exec.py [--client PATH] --env ENVVAR=SERVICE [--env ENVVAR=SERVICE ...] -- COMMAND [ARG ...]
```

Example:

```
ks_exec.py --env OPENAI_API_KEY=openai -- python app.py
```

## How it works

For each pair, it runs `keysteward get SERVICE`. Then it replaces itself with the command. The value sits only in the command's environment. It never appears in an argument. It is never printed. It is never written.

It refuses, and never starts the command, when a value is:

- empty,
- not valid UTF-8,
- holding a NUL byte, or
- over 64 KiB.

It also refuses when the client fails. In that case it exits with the client's exit code. The client's own error lines pass through to standard error. The wrapper turns core dumps off for itself and for the command, because the command's environment holds the value.

## Setup

Add the script as its own `[sanctioned.<name>]` entry. List hand-out services only, the ones in `get_services`.

## What it is not

- Protection. This is a hand-out at the edge: once the value is handed out, the broker's checks no longer apply to it.
- The command, and anything that can read its environment, can use the value.
- On many systems, other processes of the same user can read the environment.

## Tests

```
python -m pytest examples
```

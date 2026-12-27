# Adapters

The core holds keys in memory. It checks which program is calling (on macOS this guards against accidents and is not a boundary against software running under your account). It scopes each listed program to its services. For a proxy service, it makes the upstream HTTPS call itself.

The core has no loopback target, no TLS interception, no HTTP listener and no exec wrapper. Anything beyond that lives at the edge, as an example.

## Examples

Two examples live in `examples/` in the repository. They are not in the wheel or the sdist, and they are not console scripts. They are not controls. The threat model does not rely on them. They exist so you can read one, run it, and discard it. The examples claim no protection. Each has its own tests, and CI runs them as a separate job.

### ks-http-adapter

A local HTTP endpoint for a tool with a base URL setting, such as the OpenAI, Anthropic and Gemini SDKs, LiteLLM and curl. It is a listed program of its own, with proxy services only. It takes the tool's request and forwards it through `keysteward request`.

It starts the tool as a child process. It gives the tool a per-run token and the base URL in the child's environment. The token is random, generated at launch, and never written to a file. The tool never holds the real key.

What it is not:

- Any process that holds the token, or that descends from the launched process, can use the adapter's scope. This is the same residual as any listed program that a same-user process can drive.
- The adapter's own listening port is outside keysteward's peer check.

### ks-exec

A wrapper in the style of `op run`, for a tool that needs the value in its environment. It is a hand-out at the edge. It is a listed program of its own, with hand-out services only, and it falls under the hand-out hourly ceiling.

After the hand-out, the tool holds the value. It can copy or log it.

### Copilot CLI proxy: not shipped

The intercepting HTTPS proxy for the Copilot CLI is not shipped. Reasons:

- It needs a local certificate authority. That would be a new long-lived secret that decrypts every connection the tool makes.
- The CLI's authentication flow and hosts are unverified.
- The CLI has no setting to send its GitHub calls through another host.

It stays an open decision for the maintainers. We revisit it only when those facts change.

## Why

The core stays small. Every adapter is something you can read, run and discard. An adapter that claimed protection would need a threat model of its own. An example does not have one, so no example claims protection.

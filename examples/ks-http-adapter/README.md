# ks-http-adapter

A local HTTP endpoint for a tool with a base URL setting. Use it with the OpenAI, Anthropic and Gemini SDKs, LiteLLM and curl. The adapter takes the tool's request and forwards it through `keysteward request`. The tool does not get the real key.

## Usage

```
ks_http_adapter.py [--client PATH] --service SERVICE --allow-path PATH [--allow-path PATH ...] [--host 127.0.0.1] [--port 0] [--token-env NAME ...] [--url-env NAME ...] -- COMMAND [ARG ...]
```

The token env name defaults to `KS_ADAPTER_TOKEN`. The URL env name defaults to `KS_ADAPTER_URL`.

Example. This launches a tool with `OPENAI_API_KEY` and `OPENAI_BASE_URL` as the env names:

```
ks_http_adapter.py --service openai --allow-path /v1/ --token-env OPENAI_API_KEY --url-env OPENAI_BASE_URL -- python app.py
```

## Setup

Add the script as its own `[sanctioned.<name>]` entry. List proxy services only. Do not list it for any service in `get_services`.

## Rules it enforces

- It binds only an IP literal that is loopback.
- It checks the token first, with a constant-time compare. It accepts the token as `Authorization: Bearer`, `x-api-key` or `x-goog-api-key`.
- It allows only GET and POST.
- The path must equal an allowed path, or sit under an allowed folder. An allowed folder ends in a slash. The path holds no encoded characters and no dot segments.
- It forwards only the content-type, accept and anthropic-version headers.
- The service is fixed at launch.
- The body is at most 1 MiB.
- It logs one line per request, with the method and status, and nothing else.
- It forwards the query as it came. It refuses a target with a percent escape in it, and a request that carries a literal copy of the run token in the path, the query, a forwarded header or the body (a best effort: the caller already holds the token), and a POST whose body is shorter than its declared length.
- If the client fails after the answer has started, it resets the connection, so the tool sees an error and not a short body that looks complete.
- It writes no file, and it turns core dumps off for itself and its child, because both hold the token in their environment.
- The client's own error output is dropped, not relayed.

## What it is not

- Any process that holds the token, or that descends from the launched process, can use the adapter's scope. This is the same residual as any listed program that a same-user process can drive.
- The adapter's own listening port is outside keysteward's peer check.

## Tests

```
python -m pytest examples
```

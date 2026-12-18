# AAP — Agent Action Protocol

[![CI](https://github.com/fusionlayerapp/aap/actions/workflows/ci.yml/badge.svg)](https://github.com/fusionlayerapp/aap/actions/workflows/ci.yml)

**Operator/tool/action descriptions that cross AI vendor boundaries.**

> **Status:** archived 2026-12-18, not maintained. The Model Context Protocol tool definition (`inputSchema`, `outputSchema`, behaviour annotations) covers the same ground and has broad vendor support: use MCP (https://modelcontextprotocol.io) instead.

AAP describes *what an agent can do*. Its sibling [UACP](https://github.com/fusionlayerapp/uacp) describes *what an agent knows*.

Spun out of UACP per ADR 0038. Sibling protocols: [UACP](https://github.com/fusionlayerapp/uacp) (context payloads), [Capture-Manifest](https://github.com/fusionlayerapp/capture-manifest) (capture provenance).

## Problem

Every AI vendor describes callable tools/actions differently: MCP tool schemas, OpenAI function definitions, and Anthropic tool-use blocks are structurally incompatible. An agent framework that wants to call the same action across vendors either locks itself to one vendor's format or hand-writes a per-vendor adapter for every tool. AAP defines one canonical Action Descriptor shape — name, input/output schema, side effects, authorization, invocation semantics — that a tool author writes once, so any AAP-aware router or agent can call it regardless of which vendor's tool-calling API sits in front.

## Spec

- [`spec/v0.2/AAP.md`](spec/v0.2/AAP.md) — normative specification (v0.2; previous [`spec/v0.1/AAP.md`](spec/v0.1/AAP.md))
- [`schema/v0.2/action-descriptor.schema.json`](schema/v0.2/action-descriptor.schema.json) — JSON Schema (v0.2; previous [`schema/action-descriptor.schema.json`](schema/action-descriptor.schema.json))
- [`examples/`](examples/) — concrete descriptors: MCP search_web, Anthropic computer_use, OpenAI get_weather

## Validate a descriptor

```bash
# from a clone of this repository (aap-validate is not published to npm yet)
node tools/aap-validate/index.js examples/mcp-search-web.json

# programmatic
import { validate } from './tools/aap-validate/index.js'
const result = validate(JSON.parse(fs.readFileSync('my-action.json', 'utf8')))
if (!result.valid) console.error(result.errors)
```

Exit code 0 = valid. Exit code 1 = validation errors. Exit code 2 = cannot read file.

## Worked example

[`examples/mcp-search-web.json`](examples/mcp-search-web.json) describes an MCP `search_web` tool as an AAP Action Descriptor:

```json
{
  "aap_version": "0.2",
  "id": "e8a2b4c6-1111-0000-aaaa-000000000001",
  "name": "search_web",
  "version": "1.0.0",
  "description": "Search the web and return top results. Mapped from MCP tool search_web.",
  "side_effects": ["network"],
  "input_schema": {
    "type": "object",
    "required": ["query"],
    "properties": {
      "query": { "type": "string", "minLength": 1, "maxLength": 1024, "description": "Search query string." }
    }
  },
  "output_schema": {
    "type": "object",
    "properties": {
      "results": {
        "type": "array",
        "items": {
          "type": "object",
          "properties": {
            "title": { "type": "string" },
            "url": { "type": "string" },
            "snippet": { "type": "string" }
          }
        }
      }
    }
  },
  "invocation": { "mode": "sync", "timeout_ms": 10000, "idempotent": true },
  "vendor": "generic",
  "descriptor_signature": "sha256:dc323b033d42fd4667da41cc1a51332bc6f4068ec47d5e0f7e25d2e1ac6d246a"
}
```

`side_effects: ["network"]` tells a caller this action makes an outbound call before it invokes it. `invocation.idempotent: true` tells a retry layer it is safe to retry on timeout. `descriptor_signature` is the SHA-256 of the descriptor's own canonical JSON (with the signature field removed), so a caller can detect a stale or accidentally changed descriptor. It is an unkeyed digest: it does not prove who wrote the descriptor and does not detect deliberate tampering.

## How to implement

1. Write an Action Descriptor JSON document for your action, following [`schema/v0.2/action-descriptor.schema.json`](schema/v0.2/action-descriptor.schema.json) — see the worked example above and the rest of [`examples/`](examples/) for the MCP, Anthropic and OpenAI shapes.
2. Validate it: `node tools/aap-validate/index.js my-action.json`.
3. Ship the descriptor next to your tool/operator. Any AAP-aware caller can read `input_schema`/`output_schema` without vendor-specific glue, and you can map it to a specific vendor's native tool format using the tables in [§8 of the spec](spec/v0.2/AAP.md).

## Run tests

```bash
npm test
```

## Key concepts

An **Action Descriptor** describes a callable action:
- `name`, `description`, `version`
- `side_effects` — `network`, `file_write`, `database_write`, `process`, etc.
- `input_schema` / `output_schema` — JSON Schema
- `authorization` — who must authorize
- `invocation` — sync/async/streaming, timeout, idempotent

Designed to round-trip with MCP, OpenAI function definitions, and Anthropic tool-use.
See [§8 of the spec](spec/v0.2/AAP.md) for mapping tables.

## License

Apache 2.0

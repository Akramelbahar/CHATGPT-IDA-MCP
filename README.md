# IDA MCP for ChatGPT

Drive **IDA Pro** from **ChatGPT** through the Model Context Protocol.
Ask ChatGPT to decompile functions, walk call graphs, find hardcoded
constants, rename symbols, and apply types — all on your live IDA database.

> **Author:** Akram Elbahar
> **License:** MIT — use it, fork it, ship it.

---

## What you get

- An **IDA Pro plugin** that exposes IDA's API over a localhost HTTP server.
- An **MCP server** (FastMCP 3.x, Streamable HTTP transport) that ChatGPT
  Developer Mode can connect to as a custom connector.
- **24 reverse-engineering tools** wired through end to end.

## Architecture

```
ChatGPT (Developer Mode)
   │  HTTPS + Streamable HTTP
   ▼
mcp_server/server.py        ← FastMCP server, exposed via cloudflared tunnel
   │  HTTP JSON-RPC (localhost only)
   ▼
ida_plugin/ida_mcp_bridge.py   ← runs inside IDA, marshals to main thread
   │
   ▼
IDA Pro + Hex-Rays
```

Two processes because IDA's API must run on its main thread, so the bridge
lives **inside** IDA. The MCP server is a thin translator that ChatGPT talks
to over HTTPS.

## Tools exposed (24)

**Discovery (ChatGPT canonical pair)**
- `search(query)` — search function names + strings
- `fetch(id)` — full context bundle for an address (calls `summarize_function`)

**Metadata & listing**
- `get_metadata`, `list_functions(name_filter)`, `list_segments`,
  `list_imports`, `list_exports`, `list_strings`

**Resolution**
- `get_function_by_name(name)`, `get_function_containing(ea)`

**Decompile / disassemble**
- `decompile(ea)` — Hex-Rays pseudocode
- `disassemble(ea, count)`

**Cross-references**
- `xrefs_to(ea)`, `xrefs_from(ea)`, `get_callers(ea)`, `get_callees(ea)`

**Search**
- `search_strings(substring)`
- `search_bytes(hex_pattern)` — IDA wildcard syntax `48 8B ?? E8`
- `search_immediate(value)` — find every instruction with this constant
  (great for hunting hardcoded keys)

**Mutation**
- `rename(ea, name)`, `set_comment(ea, comment)`,
  `set_function_prototype(ea, prototype)`, `save_database()`

**Bytes & macro**
- `read_bytes(ea, size)`
- `summarize_function(ea)` — pseudocode + callers + callees + strings in
  one round-trip (massive latency win for ChatGPT)

All `ea` arguments are hex strings like `"0x401000"`.

## Quick start

See **`QUICKSTART.md`** for the 5-minute version, or **`SETUP.md`** for the
full beginner walkthrough with troubleshooting.

## Project layout

```
ida-mcp-chatgpt/
├── README.md            ← this file
├── QUICKSTART.md        ← 5-minute setup
├── SETUP.md             ← beginner guide with troubleshooting
├── USAGE.md             ← prompt examples and workflows
├── LICENSE              ← MIT
├── ida_plugin/
│   └── ida_mcp_bridge.py    ← drop in IDA plugins folder
└── mcp_server/
    └── server.py             ← run with: python server.py
```

## Credit

Built by **Akram Elbahar**. If this saves you time on a reverse-engineering
session, a star or a mention is appreciated.

## Disclaimer

This tool gives ChatGPT live access to your IDA database, including the
ability to rename symbols, set comments, and apply types. Save your IDB
before letting an LLM modify it. The cloudflared tunnel exposes your local
MCP server to the internet — stop the tunnel when you're not actively using
the connector.

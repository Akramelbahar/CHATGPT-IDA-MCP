# Usage — prompts and workflows

How to actually drive IDA from ChatGPT once the connector is wired up.

## Tips

- **Always start a new chat** with the connector enabled — toggling mid-chat
  is unreliable.
- **Approve tool calls** the first time ChatGPT calls each one. After that
  it remembers for the session.
- **Use addresses as hex strings** (`"0x401000"`), not integers.
- **`summarize_function` is your friend** — it bundles 5 separate tool calls
  into 1, which matters a lot over the tunnel latency. Ask ChatGPT to
  "summarize" a function rather than "decompile and show xrefs and callers".

## Recipe book

### Triage a binary you just opened
> Get the metadata, list the segments, list the imports, and tell me what
> kind of binary this looks like.

### Find a function by name and explain it
> Find the function called `parse_config` and summarize what it does.

### Walk a call graph
> Summarize `main`, then for every function it calls, give me a one-line
> description.

### Hunt hardcoded constants (the GoPay HMAC trick)
> Search for the immediate value `0xDEADBEEF` and show me which functions
> use it.

### Pattern-match instructions
> Search for the byte pattern `48 8B ?? E8 ?? ?? ?? ??` and tell me which
> functions contain matches.

### Find string xrefs
> Search strings for "license_key", then for each result get the xrefs and
> tell me which functions reference them.

### Improve decompilation with types
> Decompile `0x401200`. The first argument looks like a length-prefixed
> buffer. Propose a prototype, apply it with `set_function_prototype`, then
> decompile again to see if it's clearer.

### Annotate as you go
> Rename `sub_401000` to `verify_signature` and add a comment explaining the
> verification logic. Then save the database.

### Native library analysis (Android JNI)
> List exports filtered by `Java_`. For each one, summarize it briefly.

### Anti-debug / root detection hunting
> Search strings for "su", "magisk", "frida", "ptrace". For each match,
> show me which functions reference it. We're looking for root detection.

## What to do when ChatGPT is wrong

LLMs hallucinate addresses. If ChatGPT confidently quotes a hex address you
don't recognize, tell it to verify with `get_function_containing` or
`xrefs_to` before continuing. The tools never lie — if you make ChatGPT
*use* them instead of guessing, you get reliable answers.

## Persistence

Mutations through `rename`, `set_comment`, and `set_function_prototype` only
exist in IDA's memory until you save. **Call `save_database` periodically**
or just say "save the IDB" and ChatGPT will do it. Otherwise an IDA crash
loses your annotations.

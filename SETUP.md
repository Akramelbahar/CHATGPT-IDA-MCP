# Setup Guide — IDA Pro MCP for ChatGPT

> By **Akram Elbahar** — see `README.md` for project overview, `USAGE.md` for prompts.

A step-by-step walkthrough for someone who has never set up an MCP server
before. If you can open IDA and run `python` from a terminal, you can do this.

## What you'll end up with

After following this guide, you'll be able to chat with ChatGPT and say things
like *"decompile the function at 0x401000"* or *"find every reference to the
string 'license_key'"* — and ChatGPT will actually do it inside your live IDA
session.

## What you need before starting

- **IDA Pro** with the **Hex-Rays decompiler** (free IDA won't work — no
  decompiler, no scripting API for plugins).
- **Python 3.10 or newer** installed on the same machine as IDA. Check with:
  ```bash
  python3 --version
  ```
- **A ChatGPT paid plan** — Plus, Pro, Business, or Enterprise. Free ChatGPT
  cannot use MCP connectors.
- **A terminal** you're comfortable with (Terminal on macOS/Linux, PowerShell
  on Windows).
- About **15 minutes**.

---

## Step 1 — Put the plugin inside IDA

The plugin is the piece that runs *inside* IDA and exposes IDA's API over a
tiny local web server. IDA loads it automatically on startup once it's in the
right folder.

**Find your IDA plugins folder:**

| OS | Path |
|---|---|
| Linux | `~/.idapro/plugins/` |
| macOS | `~/.idapro/plugins/` |
| Windows | `%APPDATA%\Hex-Rays\IDA Pro\plugins\` |

If the `plugins` folder doesn't exist, create it.

**Copy the file:**
```bash
# Linux / macOS
mkdir -p ~/.idapro/plugins
cp ida_plugin/ida_mcp_bridge.py ~/.idapro/plugins/
```

On Windows, just drag `ida_mcp_bridge.py` into the folder using Explorer.

**Verify it loaded:**

1. Open IDA Pro.
2. Open any binary (even a small `.exe` or `.so` is fine for testing).
3. Look at the **Output window** at the bottom of IDA. You should see:
   ```
   [ida-mcp-bridge] listening on http://127.0.0.1:8765
   ```

If you see that line, the plugin is live. If not, see the troubleshooting
section at the bottom.

---

## Step 2 — Install and run the MCP server

The MCP server is a small Python program that translates between ChatGPT's
MCP protocol and the IDA plugin. It runs in its own terminal window — leave
it open while you're working.

**Open a terminal and install dependencies:**
```bash
cd mcp_server
pip install fastmcp httpx
```

If `pip` complains about being outside a virtual environment, you can either
add `--break-system-packages` (quick) or create a venv (cleaner):
```bash
python3 -m venv venv
source venv/bin/activate     # Windows: venv\Scripts\activate
pip install fastmcp httpx
```

**Start the server:**
```bash
python server.py
```

You should see output like:
```
INFO  Starting MCP server 'ida-pro-mcp' with transport 'sse' on http://0.0.0.0:8000/sse
```

Leave this terminal open. If you close it, ChatGPT loses access.

**Quick sanity check** (in a different terminal):
```bash
curl http://127.0.0.1:8765 -X POST -d '{"id":1,"method":"get_metadata"}'
```
You should get JSON back with the path of the binary you opened in IDA. If
you do, the IDA plugin and the MCP server are both healthy.

---

## Step 3 — Expose the server to the internet

ChatGPT runs on OpenAI's servers, not on your machine, so it cannot reach
`localhost`. You need a public HTTPS URL that forwards to your local port
8000. The easiest free option is **Cloudflare Tunnel** — no account needed.

**Install cloudflared:**

| OS | Command |
|---|---|
| macOS | `brew install cloudflared` |
| Linux | Download the `.deb` or `.rpm` from cloudflare.com/products/tunnel |
| Windows | `winget install --id Cloudflare.cloudflared` |

**Start a tunnel:**
```bash
cloudflared tunnel --url http://localhost:8000
```

After a few seconds you'll see something like:
```
Your quick Tunnel has been created! Visit it at:
https://random-words-here.trycloudflare.com
```

**Copy that URL.** That's the address ChatGPT will connect to. Leave this
terminal open too — closing it kills the tunnel.

> **Heads up on security:** while the tunnel is up, anyone who knows that
> URL can call your IDA. The URL is random and unguessable, but treat it
> like a password. Stop the tunnel (Ctrl+C) when you're done working.

---

## Step 4 — Add the connector in ChatGPT

1. Open ChatGPT in your browser.
2. Click your profile picture → **Settings**.
3. Go to **Connectors** in the left sidebar.
4. Find **Developer mode** and turn it on. (If you don't see it, your plan
   might not support it yet — see troubleshooting.)
5. Click **Add custom connector** (or **Add MCP server**, the wording moves
   around).
6. Fill in:
   - **Name:** `IDA Pro`
   - **Description:** `Reverse engineering with my local IDA`
   - **URL:** the Cloudflare URL from Step 3, **with `/mcp` on the end**
     (no trailing slash, no `/sse`).
     Example: `https://random-words-here.trycloudflare.com/mcp`
   - **Authentication:** None (for now)
7. Save.

ChatGPT will probe the server. If it succeeds you'll see the connector listed
with a green status and the available tools (`search`, `fetch`, `decompile`,
etc.).

---

## Step 5 — Use it

1. Start a **new chat**.
2. Click the tools icon (the `+` or paperclip area) and **enable the IDA Pro
   connector** for this chat.
3. Try:
   > List the first 10 functions in the binary, then decompile the one called `main`.

ChatGPT should call `list_functions`, then `decompile`, and show you the
Hex-Rays output. The first time, it asks permission for each tool — approve
them.

**Other things to try:**
- *"Search for the string 'license' and show me which functions reference it."*
- *"Decompile the function at 0x401200 and explain what it does."*
- *"Find xrefs to 0x402000."*
- *"Rename the function at 0x401000 to `parse_config` and add a comment
  explaining it parses the JSON config."*

---

## When you're done

Stop everything in this order:
1. **Ctrl+C** the cloudflared terminal (kills the public URL first — most
   important).
2. **Ctrl+C** the `python server.py` terminal.
3. Close IDA when you're done with the binary.

Next time you want to use it, repeat **Steps 2 and 3** (the plugin is already
installed and loads automatically). The Cloudflare URL will be **different**
each time, so you'll need to update it in the ChatGPT connector settings.

> **Tip:** if you use this often, get a free Cloudflare account and create a
> *named* tunnel — the URL stays the same forever, so you only set it up in
> ChatGPT once. See `cloudflare.com/products/tunnel` docs.

---

## Troubleshooting

**`[ida-mcp-bridge]` line never appears in IDA's Output window**
- Check the file is named exactly `ida_mcp_bridge.py` and is in the right
  plugins folder for your OS.
- In IDA: **File → Script file...** and pick the plugin file directly. If it
  errors, the error tells you what's wrong (usually a missing module on IDA's
  Python).
- IDA ships its own Python. If you installed dependencies into system Python,
  IDA won't see them — but the plugin only uses the standard library, so this
  shouldn't matter.

**`pip install fastmcp` fails**
- Make sure you're on Python 3.10+. `python3 --version`.
- Try `pip install --upgrade pip` first.

**`server.py` starts but `curl` to port 8765 fails**
- IDA isn't running, or no binary is open in IDA, or the plugin didn't load.
  Go back and verify the Output window line.

**Cloudflare URL works in your browser but ChatGPT says "failed to connect"**
- Make sure you put `/mcp` on the end of the URL in the connector settings
  (not `/sse`, not just the bare domain).

**ChatGPT Settings has no "Developer mode" toggle**
- You're on the free plan, or your workspace admin disabled it (Business/
  Enterprise). Upgrade to Plus, or ask your admin.

**IDA freezes when ChatGPT calls a tool**
- Heavy decompilation of huge functions can take a while — IDA's UI will
  pause during that. Wait it out. If it never recovers, the function is
  probably one Hex-Rays can't handle (very large, obfuscated, or VM-based).

**"Permission denied" or auth errors from ChatGPT**
- The connector needs to be enabled *for the current chat*, not just added
  to your account. Look for a tools/connectors button in the chat input area.

---

## What to read next

- The project `README.md` — full list of tools and how to add new ones.
- [FastMCP docs](https://github.com/jlowin/fastmcp) — if you want to extend
  the server.
- [IDAPython docs](https://www.hex-rays.com/products/ida/support/idapython_docs/) —
  if you want to add new IDA-side tools to the bridge.

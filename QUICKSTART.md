# Quickstart — 5 minutes from zero to working

For people who already know what MCP is. Beginners → see `SETUP.md`.

## Prerequisites
- IDA Pro with Hex-Rays
- Python 3.10+
- ChatGPT Plus / Pro / Business / Enterprise (for Developer Mode)

## 1. Install the IDA plugin
```bash
# Linux / macOS
cp ida_plugin/ida_mcp_bridge.py ~/.idapro/plugins/
```
Windows: copy to `%APPDATA%\Hex-Rays\IDA Pro\plugins\`

Open IDA, load any binary, confirm the Output window shows:
```
[ida-mcp-bridge] listening on http://127.0.0.1:8765
```

## 2. Run the MCP server
```bash
cd mcp_server
pip install fastmcp httpx uvicorn
python server.py
```
Should print uvicorn running on `http://0.0.0.0:8000`. Leave it running.

## 3. Tunnel it to the internet
```bash
cloudflared tunnel --url http://localhost:8000
```
Copy the `https://*.trycloudflare.com` URL it prints.

## 4. Add the connector in ChatGPT
- Settings → Connectors → enable **Developer mode**
- **Add custom connector**
- Name: `IDA MCP`
- MCP Server URL: `https://YOUR-URL.trycloudflare.com/mcp` ← **`/mcp` on the end, no trailing slash**
- Authentication: No Auth
- Check "I understand and want to continue"
- Create

## 5. Use it
New chat → enable the **IDA MCP** connector → try:
> Get the binary metadata, then summarize the entry point function.

That's it.

## When you're done
Stop in this order:
1. Ctrl+C cloudflared (kills the public URL — most important)
2. Ctrl+C `python server.py`
3. Close IDA when done with the binary

The cloudflared URL changes every restart. For a permanent URL, set up a
free Cloudflare named tunnel.

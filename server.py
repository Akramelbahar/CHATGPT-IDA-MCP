"""ida_mcp_bridge.py — IDA Pro plugin v2

Part of: ida-mcp-chatgpt
Author:  Akram Elbahar
License: MIT

Drop in:
  Linux/macOS:  ~/.idapro/plugins/
  Windows:      %APPDATA%\\Hex-Rays\\IDA Pro\\plugins\\
"""
import json, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import idaapi, idautils, idc
import ida_funcs, ida_name, ida_bytes, ida_hexrays, ida_segment
import ida_xref, ida_typeinf, ida_search, ida_loader, ida_lines

HOST, PORT = "127.0.0.1", 8765


def _ea(x):
    if isinstance(x, int): return x
    s = str(x).strip()
    return int(s, 16)

def _run_on_main(fn):
    box = {}
    def w():
        try: box["ok"] = fn()
        except Exception as e: box["err"] = f"{type(e).__name__}: {e}"
        return 1
    idaapi.execute_sync(w, idaapi.MFF_WRITE)
    if "err" in box: raise RuntimeError(box["err"])
    return box.get("ok")


# ---- Metadata / listing ----

def t_get_metadata():
    return _run_on_main(lambda: {
        "path": idaapi.get_input_file_path(),
        "md5": (idc.retrieve_input_file_md5() or b"").hex() or None,
        "arch": idaapi.inf_get_procname(),
        "bits": 64 if idaapi.inf_is_64bit() else 32,
        "image_base": hex(idaapi.get_imagebase()),
        "entry": hex(idaapi.inf_get_start_ea()),
    })

def t_list_functions(limit=200, offset=0, name_filter=""):
    def _do():
        out, nf = [], (name_filter or "").lower()
        for i, ea in enumerate(idautils.Functions()):
            name = ida_name.get_ea_name(ea)
            if nf and nf not in name.lower(): continue
            if i < offset: continue
            f = ida_funcs.get_func(ea)
            out.append({"ea": hex(ea), "name": name, "size": f.size() if f else 0})
            if len(out) >= limit: break
        return out
    return _run_on_main(_do)

def t_list_segments():
    def _do():
        out = []
        for i in range(ida_segment.get_segm_qty()):
            s = ida_segment.getnseg(i)
            out.append({"name": ida_segment.get_segm_name(s),
                        "start": hex(s.start_ea), "end": hex(s.end_ea),
                        "perm": s.perm, "size": s.size()})
        return out
    return _run_on_main(_do)

def t_list_imports():
    def _do():
        out = []
        for i in range(idaapi.get_import_module_qty()):
            mod = idaapi.get_import_module_name(i) or "?"
            def cb(ea, name, ord_, _m=mod):
                out.append({"ea": hex(ea), "name": name or f"#{ord_}", "module": _m})
                return True
            idaapi.enum_import_names(i, cb)
        return out
    return _run_on_main(_do)

def t_list_exports():
    return _run_on_main(lambda: [
        {"ea": hex(ea), "name": name, "ordinal": ordinal}
        for (ordinal, _idx, ea, name) in idautils.Entries()
    ])

def t_list_strings(min_len=4, limit=500):
    def _do():
        out = []
        for s in idautils.Strings():
            v = str(s)
            if len(v) >= min_len:
                out.append({"ea": hex(s.ea), "value": v})
                if len(out) >= limit: break
        return out
    return _run_on_main(_do)


# ---- Resolution ----

def t_get_function_by_name(name):
    def _do():
        ea = ida_name.get_name_ea(idaapi.BADADDR, name)
        if ea == idaapi.BADADDR: raise RuntimeError(f"no symbol '{name}'")
        f = ida_funcs.get_func(ea)
        return {"ea": hex(ea), "name": name, "size": f.size() if f else 0}
    return _run_on_main(_do)

def t_get_function_containing(ea):
    ea = _ea(ea)
    def _do():
        f = ida_funcs.get_func(ea)
        if not f: raise RuntimeError(f"no function at {hex(ea)}")
        return {"ea": hex(f.start_ea), "end": hex(f.end_ea),
                "name": ida_name.get_ea_name(f.start_ea), "size": f.size()}
    return _run_on_main(_do)


# ---- Decompile / disassemble ----

def t_decompile(ea):
    ea = _ea(ea)
    def _do():
        if not ida_hexrays.init_hexrays_plugin():
            raise RuntimeError("Hex-Rays not available")
        cfunc = ida_hexrays.decompile(ea)
        if not cfunc: raise RuntimeError(f"decompile failed at {hex(ea)}")
        return str(cfunc)
    return _run_on_main(_do)

def t_disassemble(ea, count=40):
    ea = _ea(ea)
    def _do():
        out, cur = [], ea
        for _ in range(count):
            out.append({"ea": hex(cur), "text": idc.generate_disasm_line(cur, 0)})
            n = idc.next_head(cur)
            if n == idc.BADADDR: break
            cur = n
        return out
    return _run_on_main(_do)


# ---- Cross-references ----

def t_xrefs_to(ea):
    ea = _ea(ea)
    def _do():
        out = []
        for x in idautils.XrefsTo(ea):
            f = ida_funcs.get_func(x.frm)
            out.append({"from": hex(x.frm), "type": x.type,
                        "func": ida_name.get_ea_name(f.start_ea) if f else None})
        return out
    return _run_on_main(_do)

def t_xrefs_from(ea):
    ea = _ea(ea)
    return _run_on_main(lambda: [
        {"to": hex(x.to), "type": x.type, "name": ida_name.get_ea_name(x.to)}
        for x in idautils.XrefsFrom(ea)
    ])

def t_get_callers(ea):
    ea = _ea(ea)
    def _do():
        seen = {}
        for x in idautils.XrefsTo(ea):
            f = ida_funcs.get_func(x.frm)
            if f and f.start_ea not in seen:
                seen[f.start_ea] = ida_name.get_ea_name(f.start_ea)
        return [{"ea": hex(k), "name": v} for k, v in seen.items()]
    return _run_on_main(_do)

def t_get_callees(ea):
    ea = _ea(ea)
    def _do():
        f = ida_funcs.get_func(ea)
        if not f: raise RuntimeError(f"no function at {hex(ea)}")
        seen, cur = {}, f.start_ea
        while cur < f.end_ea:
            for x in idautils.XrefsFrom(cur, 0):
                if x.type in (ida_xref.fl_CN, ida_xref.fl_CF):
                    if x.to not in seen:
                        seen[x.to] = ida_name.get_ea_name(x.to)
            n = idc.next_head(cur, f.end_ea)
            if n == idc.BADADDR: break
            cur = n
        return [{"ea": hex(k), "name": v} for k, v in seen.items()]
    return _run_on_main(_do)


# ---- Search ----

def t_search_strings(substring, limit=200):
    def _do():
        sub, out = (substring or "").lower(), []
        for s in idautils.Strings():
            if sub in str(s).lower():
                out.append({"ea": hex(s.ea), "value": str(s)})
                if len(out) >= limit: break
        return out
    return _run_on_main(_do)

def t_search_bytes(hex_pattern, limit=50):
    """IDA pattern syntax, e.g. '48 8B ?? E8'."""
    def _do():
        out, ea = [], 0
        while len(out) < limit:
            ea = ida_search.find_binary(ea, idaapi.BADADDR, hex_pattern, 16, ida_search.SEARCH_DOWN)
            if ea == idaapi.BADADDR: break
            out.append({"ea": hex(ea)})
            ea += 1
        return out
    return _run_on_main(_do)

def t_search_immediate(value, limit=100):
    val = _ea(value) if isinstance(value, str) else int(value)
    def _do():
        out, ea = [], 0
        while len(out) < limit:
            ea, _ = ida_search.find_imm(ea, ida_search.SEARCH_DOWN, val)
            if ea == idaapi.BADADDR: break
            out.append({"ea": hex(ea), "disasm": idc.generate_disasm_line(ea, 0)})
            n = idc.next_head(ea)
            if n == idc.BADADDR: break
            ea = n
        return out
    return _run_on_main(_do)


# ---- Mutation ----

def t_rename(ea, name):
    ea = _ea(ea)
    return _run_on_main(lambda: bool(ida_name.set_name(ea, name, ida_name.SN_FORCE)))

def t_set_comment(ea, comment, repeatable=False):
    ea = _ea(ea)
    return _run_on_main(lambda: bool(idc.set_cmt(ea, comment, 1 if repeatable else 0)))

def t_set_function_prototype(ea, prototype):
    ea = _ea(ea)
    def _do():
        tif = ida_typeinf.tinfo_t()
        if not ida_typeinf.parse_decl(tif, None, prototype + ";", ida_typeinf.PT_SIL):
            raise RuntimeError("failed to parse prototype")
        return bool(ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE))
    return _run_on_main(_do)

def t_save_database():
    return _run_on_main(lambda: bool(ida_loader.save_database(idc.get_idb_path(), 0)))


# ---- Bytes ----

def t_read_bytes(ea, size=16):
    ea = _ea(ea)
    return _run_on_main(lambda: (ida_bytes.get_bytes(ea, size) or b"").hex())


# ---- Macro: bundle context for one function in one round-trip ----

def t_summarize_function(ea):
    ea = _ea(ea)
    def _do():
        f = ida_funcs.get_func(ea)
        if not f: raise RuntimeError(f"no function at {hex(ea)}")
        start = f.start_ea
        out = {"ea": hex(start), "name": ida_name.get_ea_name(start), "size": f.size()}
        try:
            if ida_hexrays.init_hexrays_plugin():
                cfunc = ida_hexrays.decompile(start)
                out["pseudocode"] = str(cfunc) if cfunc else None
        except Exception as e:
            out["pseudocode_error"] = str(e)
        callers = {}
        for x in idautils.XrefsTo(start):
            cf = ida_funcs.get_func(x.frm)
            if cf and cf.start_ea not in callers:
                callers[cf.start_ea] = ida_name.get_ea_name(cf.start_ea)
        out["callers"] = [{"ea": hex(k), "name": v} for k, v in callers.items()]
        callees, strings, cur = {}, [], start
        while cur < f.end_ea:
            for x in idautils.XrefsFrom(cur, 0):
                if x.type in (ida_xref.fl_CN, ida_xref.fl_CF):
                    if x.to not in callees:
                        callees[x.to] = ida_name.get_ea_name(x.to)
                else:
                    sb = idc.get_strlit_contents(x.to)
                    if sb:
                        try: strings.append({"ea": hex(x.to), "value": sb.decode("utf-8", "replace")})
                        except Exception: pass
            n = idc.next_head(cur, f.end_ea)
            if n == idc.BADADDR: break
            cur = n
        out["callees"] = [{"ea": hex(k), "name": v} for k, v in callees.items()]
        out["strings_referenced"] = strings[:30]
        return out
    return _run_on_main(_do)


TOOLS = {
    "get_metadata": t_get_metadata, "list_functions": t_list_functions,
    "list_segments": t_list_segments, "list_imports": t_list_imports,
    "list_exports": t_list_exports, "list_strings": t_list_strings,
    "get_function_by_name": t_get_function_by_name,
    "get_function_containing": t_get_function_containing,
    "decompile": t_decompile, "disassemble": t_disassemble,
    "xrefs_to": t_xrefs_to, "xrefs_from": t_xrefs_from,
    "get_callers": t_get_callers, "get_callees": t_get_callees,
    "search_strings": t_search_strings, "search_bytes": t_search_bytes,
    "search_immediate": t_search_immediate,
    "rename": t_rename, "set_comment": t_set_comment,
    "set_function_prototype": t_set_function_prototype,
    "save_database": t_save_database, "read_bytes": t_read_bytes,
    "summarize_function": t_summarize_function,
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a, **k): pass
    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            req = json.loads(self.rfile.read(n) or b"{}")
            m, p = req.get("method"), req.get("params") or {}
            if m not in TOOLS: raise ValueError(f"unknown tool '{m}'")
            result = TOOLS[m](**p)
            body = json.dumps({"id": req.get("id"), "result": result}).encode()
            self.send_response(200)
        except Exception as e:
            body = json.dumps({"error": str(e)}).encode()
            self.send_response(500)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


_started = False
def _serve(): HTTPServer((HOST, PORT), Handler).serve_forever()

class IdaMcpBridge(idaapi.plugin_t):
    flags = idaapi.PLUGIN_FIX
    comment = "IDA MCP Bridge"
    help = ""
    wanted_name = "IDA MCP Bridge"
    wanted_hotkey = ""
    def init(self):
        global _started
        if not _started:
            _started = True
            threading.Thread(target=_serve, daemon=True).start()
            print(f"[ida-mcp-bridge] listening on http://{HOST}:{PORT}")
        return idaapi.PLUGIN_KEEP
    def run(self, _): pass
    def term(self): pass

def PLUGIN_ENTRY(): return IdaMcpBridge()

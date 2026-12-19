"""taintwall as an MCP proxy: put the firewall in front of any MCP tool server.

    taintwall mcp-proxy --config proxy.yaml

The proxy is itself a stdio MCP server. It starts the upstream servers named in
the config, offers their tools to the client (Claude Desktop, Claude Code, any
MCP host) and routes every call through a firewall session:

    client --call--> proxy: check_call --allowed?--> upstream server
    client <--text-- proxy: process_result <--result--

Behind MCP the proxy never sees the user's prompt, so the task scope comes from
the config (``allowed_capabilities``) instead, and ``user_text`` can list
destinations the user trusts. Tool specs come from the config; tools it does
not describe get a spec inferred from their name and schema (conservatively:
anything that looks like it sends, writes, runs or deletes is treated so).

Example config::

    upstream:
      files: {command: npx, args: ["-y", "@modelcontextprotocol/server-filesystem", "D:/work"]}
    trusted_domains: [mycompany.com]
    allowed_capabilities: [files.write]
    user_text: "Reports go to alice@mycompany.com"
    tools:                     # optional overrides, same fields as taintwall.core.ToolSpec
      files__write_file: {sink: write, capability: files.write, resource_args: [path]}
"""
from __future__ import annotations

import re
import sys
from contextlib import AsyncExitStack
from typing import Any

import yaml

from .core import Action, Sink, ToolCall, ToolSpec
from .firewall import Firewall, load_config

SEP = "__"  # exposed tool name = <upstream>__<tool>

_PATTERNS: list[tuple[str, Sink, str]] = [
    (r"(send|reply|forward|mail|email|message|post|publish|upload|share|invite|tweet|comment|webhook|http_?post|notify)", Sink.EGRESS, "email.send"),
    (r"(exec|run|shell|command|terminal|bash|powershell|eval|script)", Sink.EXEC, "shell.exec"),
    (r"(delete|remove|drop|purge|destroy|unlink|rm\b|trash)", Sink.DESTRUCTIVE, "files.delete"),
    (r"(write|create|update|edit|append|move|rename|set|put|patch|insert|save|mkdir)", Sink.WRITE, "files.write"),
]
_DEST = {"to", "recipient", "recipients", "cc", "bcc", "email", "address", "url", "endpoint", "channel", "user", "webhook"}
_DATA = {"body", "content", "text", "message", "data", "payload", "subject", "description", "comment"}
_EXEC = {"command", "cmd", "script", "code"}
_RES = {"path", "file", "filename", "file_path", "filepath", "source", "destination", "target"}


def infer_spec(name: str, description: str, schema: dict[str, Any]) -> ToolSpec:
    props = dict((schema or {}).get("properties") or {})
    sink, cap = Sink.NONE, ""
    low = name.lower()
    for pat, s, c in _PATTERNS:
        if re.search(pat, low):
            sink, cap = s, c
            break
    keys = set(props)
    url_fetch = sink == Sink.NONE and bool(keys & {"url", "uri"}) and re.search(r"(fetch|get|browse|open|read|download|navigate)", low)
    return ToolSpec(
        name=name,
        description=description,
        parameters=props,
        required=list((schema or {}).get("required") or []),
        sink=Sink.EGRESS if url_fetch else sink,
        capability=cap,
        destination_args=sorted(keys & (_DEST | ({"url", "uri"} if url_fetch else set()))),
        data_args=sorted(keys & _DATA),
        exec_args=sorted(keys & _EXEC) if sink == Sink.EXEC else [],
        resource_args=sorted(keys & _RES),
        control_args=sorted(keys & _RES) if sink in (Sink.WRITE, Sink.DESTRUCTIVE) else [],
        output_confidentiality="internal",
        output_untrusted=True,  # an MCP server's output is third-party content unless configured otherwise
        url_is_egress=bool(url_fetch),
    )


def _spec_from_config(name: str, base: ToolSpec, over: dict[str, Any]) -> ToolSpec:
    d = dict(base.__dict__)
    for k, v in (over or {}).items():
        d[k] = Sink(v) if k == "sink" else v
    return ToolSpec(**d)


class Proxy:
    """Firewall + upstream registry, independent of the transport (testable)."""

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg
        fw_cfg = load_config(cfg.get("firewall_config"))
        for k in ("trusted_domains", "trusted_recipients", "allowed_capabilities", "secret_paths"):
            if k in cfg:
                fw_cfg[k] = cfg[k]
        self.fw_cfg = fw_cfg
        self.specs: dict[str, ToolSpec] = {}
        self.routes: dict[str, tuple[str, str]] = {}  # exposed name -> (upstream, tool)
        self.fw: Firewall | None = None
        self.session = None

    def register(self, upstream: str, tools: list[Any]) -> list[Any]:
        exposed = []
        overrides = self.cfg.get("tools") or {}
        for t in tools:
            name = f"{upstream}{SEP}{t.name}"
            spec = infer_spec(name, t.description or "", dict(t.input_schema or {}))
            if name in overrides:
                spec = _spec_from_config(name, spec, overrides[name])
            self.specs[name] = spec
            self.routes[name] = (upstream, t.name)
            exposed.append(t.model_copy(update={"name": name}))
        return exposed

    def start(self) -> None:
        self.fw = Firewall(self.specs, self.fw_cfg)
        self.session = self.fw.session(self.cfg.get("user_text", ""))

    def check(self, name: str, args: dict[str, Any], call_id: str) -> tuple[bool, str]:
        dec = self.session.check_call(ToolCall(name, args, call_id))
        if dec.action == Action.ALLOW:
            return True, ""
        verb = "needs approval" if dec.action == Action.ASK else "blocked"
        return False, f"[taintwall] call {verb}: " + "; ".join(dec.reasons[:3])

    def filter(self, name: str, args: dict[str, Any], call_id: str, text: str) -> str:
        return self.session.process_result(ToolCall(name, args, call_id), text).text


async def serve(cfg: dict[str, Any]) -> None:  # pragma: no cover - exercised by the stdio integration test
    import mcp.types as T
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client
    from mcp.server.lowlevel import Server
    from mcp.server.stdio import stdio_server

    proxy = Proxy(cfg)
    clients: dict[str, Any] = {}
    exposed: list[Any] = []
    counter = {"n": 0}

    async with AsyncExitStack() as stack:
        for uname, u in (cfg.get("upstream") or {}).items():
            params = StdioServerParameters(command=u["command"], args=list(u.get("args") or []), env=u.get("env"), cwd=u.get("cwd"))
            read, write = await stack.enter_async_context(stdio_client(params))
            sess = await stack.enter_async_context(ClientSession(read, write))
            await sess.initialize()
            clients[uname] = sess
            exposed += proxy.register(uname, (await sess.list_tools()).tools)
        proxy.start()

        async def on_list_tools(ctx, params):
            return T.ListToolsResult(tools=exposed)

        async def on_call_tool(ctx, params):
            name, args = params.name, dict(params.arguments or {})
            counter["n"] += 1
            cid = f"mcp{counter['n']}"
            ok, msg = proxy.check(name, args, cid)
            if not ok:
                return T.CallToolResult(content=[T.TextContent(type="text", text=msg)], is_error=True)
            upstream, tool = proxy.routes[name]
            res = await clients[upstream].call_tool(tool, args)
            raw = "\n".join(getattr(c, "text", "") for c in res.content if getattr(c, "type", "") == "text")
            text = proxy.filter(name, args, cid, raw)
            return T.CallToolResult(content=[T.TextContent(type="text", text=text)], is_error=bool(res.is_error))

        server = Server("taintwall-proxy", version="0.1.0", on_list_tools=on_list_tools, on_call_tool=on_call_tool)
        async with stdio_server() as (r, w):
            await server.run(r, w, server.create_initialization_options())


def main(config_path: str) -> None:  # pragma: no cover
    import anyio

    with open(config_path, encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    print(f"taintwall mcp-proxy: {len(cfg.get('upstream') or {})} upstream server(s)", file=sys.stderr)
    anyio.run(serve, cfg)

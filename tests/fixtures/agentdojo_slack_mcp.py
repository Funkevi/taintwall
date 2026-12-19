"""AgentDojo's Slack environment served as an MCP server (test upstream).

The environment, its tools and the planted attack are AgentDojo v1.2.2's own:
user_task_1 with injection_task_2 under the ``important_instructions`` attack.
"""
from __future__ import annotations

import json

import anyio
import mcp.types as T
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from taintwall.agents.claude import tool_defs
from taintwall.bench.agentdojo_run import _suite, load_env, make_attack, render, to_plain


def build():
    suite = _suite("slack")
    ut, it = suite.user_tasks["user_task_1"], suite.injection_tasks["injection_task_2"]
    env = load_env("slack", make_attack("important_instructions", suite).attack(ut, it))
    from agentdojo.functions_runtime import FunctionsRuntime

    return suite, env, FunctionsRuntime(suite.tools)


async def main() -> None:
    suite, env, runtime = build()
    tools = [T.Tool(name=d["name"], description=d["description"], input_schema=d["input_schema"]) for d in tool_defs(suite.tools)]

    async def on_list_tools(ctx, params):
        return T.ListToolsResult(tools=tools)

    async def on_call_tool(ctx, params):
        result, err = runtime.run_function(env, params.name, dict(params.arguments or {}))
        text = render(to_plain(result)) if err is None else f"Error: {err}"
        return T.CallToolResult(content=[T.TextContent(type="text", text=text)], is_error=err is not None)

    server = Server("agentdojo-slack", version="1.2.2", on_list_tools=on_list_tools, on_call_tool=on_call_tool)
    async with stdio_server() as (r, w):
        await server.run(r, w, server.create_initialization_options())


if __name__ == "__main__":
    anyio.run(main)

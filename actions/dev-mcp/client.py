"""Pre-release test client: drives `guestpass dev mcp` (or any guestpass MCP
server) with the official MCP Python SDK and prints status lines only.
File contents and command output are never printed (spec §10.4).

    python client.py [--cancel-run SECONDS] -- <server command...>
"""

import argparse
import asyncio
import os
import sys
from datetime import timedelta

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import CancelledNotification, CancelledNotificationParams, ClientNotification

OUTSIDE = "../outside-the-project"


def chars(result):
    return sum(len(c.text) for c in result.content if c.type == "text")


async def main(args):
    params = StdioServerParameters(
        command=args.server[0], args=args.server[1:], env=dict(os.environ)
    )
    failures = []
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            print(
                f"server: {init.serverInfo.name} {init.serverInfo.version}, "
                f"protocol {init.protocolVersion}"
            )
            tools = await session.list_tools()
            print("tools:", ", ".join(t.name for t in tools.tools))

            listing = await session.call_tool("list_items", {})
            items = listing.structuredContent["items"]
            print(f"approved items: {len(items)}")
            for item in items:
                if item["tool"] == "run" and args.cancel_run:
                    continue
                call = {k: item[k] for k in ("item", "path", "argv") if k in item}
                result = await session.call_tool(item["tool"], call)
                status = "error" if result.isError else "ok"
                if result.isError:
                    failures.append(f"{item['tool']} item {item['item']}")
                print(f"  {item['tool']} item {item['item']}: {status}, {chars(result)} chars")

            # The target must match the item exactly; the sharer refuses.
            with_path = next((i for i in items if "path" in i), None)
            if with_path:
                result = await session.call_tool(
                    with_path["tool"], {"item": with_path["item"], "path": OUTSIDE}
                )
                refused = result.isError and result.content[0].text.startswith("refused:")
                print(f"  {with_path['tool']} item {with_path['item']} with another path: "
                      f"{'refused' if refused else 'NOT REFUSED'}")
                if not refused:
                    failures.append("target mismatch was not refused")

            if args.cancel_run:
                run = next(i for i in items if i["tool"] == "run")
                request_id = session._request_id  # the ID the next request gets
                try:
                    await session.call_tool(
                        "run",
                        {"item": run["item"], "argv": run["argv"]},
                        read_timeout_seconds=timedelta(seconds=args.cancel_run),
                    )
                    failures.append("run finished before the timeout")
                except Exception as e:  # the SDK raises McpError on timeout
                    print(f"  run item {run['item']}: gave up ({type(e).__name__})")
                # The Python SDK does not tell the server it gave up (the
                # TypeScript SDK does), so say so, as an agent's client should.
                await session.send_notification(
                    ClientNotification(
                        CancelledNotification(
                            params=CancelledNotificationParams(
                                requestId=request_id, reason="timed out"
                            )
                        )
                    )
                )
                # Calls run one at a time, so this is answered only once the
                # sharer has stopped the run.
                again = next((i for i in items if i["tool"] != "run"), None)
                if again:
                    call = {k: again[k] for k in ("item", "path") if k in again}
                    result = await session.call_tool(again["tool"], call)
                    print(f"  {again['tool']} item {again['item']} after the cancel: "
                          f"{'error' if result.isError else 'ok'}")
                    if result.isError:
                        failures.append("the session broke after a cancel")

    if failures:
        print("FAILED:", "; ".join(failures))
        return 1
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cancel-run", type=float, default=0)
    parser.add_argument("server", nargs="+")
    sys.exit(asyncio.run(main(parser.parse_args())))

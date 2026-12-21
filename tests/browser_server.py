"""Loopback server for the real Playwright smoke check. No OS probes or mail."""
import asyncio
from contextlib import closing
import json
import os
from pathlib import Path
import socket
import tempfile
import threading

import uvicorn

from netmap.accounts import Accounts, hash_password
from netmap.app import create_app
from netmap.diagnostics import Diagnostics
from netmap.model import Edge, Graph, Node
from netmap.store import Store


async def spawn(*args, **kwargs):
    class Response:
        returncode = 0

        async def wait(self):
            return 0

    result = Response()
    result.stdout = asyncio.StreamReader()
    result.stdout.feed_data(b"synthetic reply\n")
    result.stdout.feed_eof()
    return result


def main():
    os.environ["NETMAP_HOSTS"] = "127.0.0.1"
    with tempfile.TemporaryDirectory() as scratch, socket.socket() as sock:
        database = Path(scratch) / "browser.sqlite"
        with closing(Store(database, clock=lambda: 1200)) as store:
            Accounts(store.conn).create_initial_admin("fixture", hash_password(b"synthetic-browser-only"))
            store.save(Graph(nodes=[
                Node(id="test", name="Fixture", addresses=["192.0.2.1"], x=0, y=0),
                Node(id="aliases", name="Aliases", kind="Radio Modem", enabled=False, x=200, y=0,
                     addresses=["2001:db8::1", "пример.рф", "straße.example"]),
            ], edges=[Edge(id="reverse", from_id="test", to_id="aliases")]))
        app = create_app(database, monitoring=False, diagnostics=Diagnostics(spawn=spawn))
        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning", proxy_headers=False))

        def stop():
            try:
                input()
            except EOFError:
                pass
            server.should_exit = True

        async def serve():
            task = asyncio.create_task(server.serve(sockets=[sock]))
            while not server.started and not task.done():
                await asyncio.sleep(.01)
            if server.started:
                print(json.dumps({"port": sock.getsockname()[1]}), flush=True)
                threading.Thread(target=stop, daemon=True).start()
            await task

        asyncio.run(serve())


if __name__ == "__main__":
    main()

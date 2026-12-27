"""Address metadata and bounded diagnostics, without touching the real network."""
import asyncio
import json

import pytest
import anyio
from fastapi.testclient import TestClient
from pydantic import ValidationError

from netmap.app import create_app
from netmap.comments import annotate, describe
from netmap.diagnostics import Diagnostics, command
from netmap.model import Graph, IperfSettings, Node
from netmap.monitor import Monitor
from netmap.store import Store


def graph():
    return Graph(nodes=[Node(id="one", name="One", x=0, y=0,
                             addresses=["10.0.0.10", "host.example"])])


def test_comments_normalize_persist_and_export_without_changing_targets(tmp_path):
    original = graph()
    data = original.model_dump()
    data["nodes"][0]["address_comments"] = {"HOST.EXAMPLE.": " DNS-имя ", "old.example": "Removed"}
    updated = Graph.model_validate(data)
    assert updated.nodes[0].address_comments == {"host.example": "DNS-имя"}
    path = tmp_path / "map.sqlite"
    store = Store(path)
    store.save(updated)
    store.close()
    with TestClient(create_app(path, monitoring=False)) as client:
        saved = client.get("/api/export").json()["nodes"][0]
        assert saved["addresses"] == original.nodes[0].addresses
        assert saved["address_comments"] == {"host.example": "DNS-имя"}
    data["nodes"][0]["address_comments"] = {"host.example": "x" * 1001}
    with pytest.raises(ValidationError):
        Graph.model_validate(data)


def test_annotations_use_interfaces_preserve_user_comments_and_do_not_guess_vpn():
    original = graph()
    original.nodes[0].addresses += ["10.20.1.1", "10.99.0.1", "100.100.1.1"]
    original.nodes[0].address_comments = {"host.example": "Комментарий владельца"}
    network = {"servers-linux": {"host": {"ip": "10.0.0.10", "interfaces": {
        "tun0": {"ip": "10.20.1.1/24", "type": "OpenVPN TCP server"}}}},
        "sites": {"site-a": {"name": "Площадка A", "subnets": ["10.0.0.0/24"]}}}
    updated, report = annotate(original, network)
    notes = updated.nodes[0].address_comments
    assert notes["host.example"] == "Комментарий владельца"
    assert notes["10.20.1.1"] == "OpenVPN TCP server · tun0"
    assert "Площадка A" in notes["10.0.0.10"]
    assert "не описано" in notes["10.99.0.1"]
    assert "CG-NAT" in notes["100.100.1.1"]
    assert report["added"] == 4
    assert updated.nodes[0].addresses == original.nodes[0].addresses
    assert original.nodes[0].address_comments == {"host.example": "Комментарий владельца"}
    assert annotate(updated, network)[1]["added"] == 0


def test_annotations_accept_null_subnets_and_mixed_case_interface_types():
    network = {"sites": {"empty": {"subnets": None}}}
    assert "не описано" in describe("10.0.0.10", {}, network)
    for kind, expected in (("Bridge", "Локальная сеть (bridge)"), ("WireGuard", "WireGuard")):
        entry = {"interfaces": {"iface": {"ip": "10.0.0.10", "type": kind}}}
        assert describe("10.0.0.10", entry, network) == expected + " · iface"


def test_allow_offline_defaults_for_legacy_maps_and_persists(tmp_path):
    body = graph().model_dump()
    body["nodes"][0].pop("allow_offline")
    assert Graph.model_validate(body).nodes[0].allow_offline is False
    body["nodes"][0]["allow_offline"] = True
    path = tmp_path / "map.sqlite"
    headers = {"X-Netmap-Request": "1"}
    with TestClient(create_app(path, monitoring=False)) as client:
        response = client.put("/api/map", json=body, headers=headers)
        assert response.status_code == 200
        assert response.json()["nodes"][0]["enabled"] is True
    with TestClient(create_app(path, monitoring=False)) as client:
        saved = client.get("/api/export").json()
        assert saved["nodes"][0]["allow_offline"] is True
        assert saved["nodes"][0]["addresses"] == body["nodes"][0]["addresses"]
        saved["nodes"][0]["allow_offline"] = False
        assert client.put("/api/map", json=saved, headers=headers).status_code == 200
        assert client.get("/api/export").json()["nodes"][0]["allow_offline"] is False


def test_allow_offline_does_not_disable_probes_or_rewrite_observed_history():
    async def scenario():
        clock = [100.0]
        store = Store(":memory:", clock=lambda: clock[0])
        marked = Node(id="mobile", name="Mobile", x=0, y=0, allow_offline=True,
                      addresses=["192.0.2.1", "192.0.2.2"])
        critical = Node(id="critical", name="Critical", x=10, y=10, addresses=["192.0.2.3"])
        store.save(Graph(nodes=[marked, critical]))
        seen = []

        async def probe(target, timeout):
            seen.append(target)
            return ("up", 1, "") if clock[0] == 110 and target == "192.0.2.1" else ("down", None, "")

        monitor = Monitor(store, probe=probe, clock=lambda: clock[0], monotonic=lambda: 0)
        try:
            await monitor.round()
            snapshot = monitor.snapshot()
            assert set(seen) == {"192.0.2.1", "192.0.2.2", "192.0.2.3"}
            assert snapshot["nodes"]["mobile"]["status"] == "down"
            assert snapshot["counts"]["down"] == 2
            clock[0] = 110
            await monitor.round()
            snapshot = monitor.snapshot()
            assert snapshot["nodes"]["mobile"]["status"] == "partial"
            assert [x["status"] for x in snapshot["nodes"]["mobile"]["addresses"]] == ["up", "down"]
            assert snapshot["counts"]["partial"] == 1 and snapshot["counts"]["down"] == 1
            observed = [r[0] for r in store.conn.execute(
                "SELECT status FROM history WHERE node_id='mobile' AND target='' ORDER BY id")]
            assert observed == ["down", "partial"]
            results = store.results()
            history = [tuple(r) for r in store.conn.execute("SELECT * FROM history ORDER BY id")]
            saved = store.graph()
            saved.nodes[0].allow_offline = False
            store.save(saved)
            assert store.results() == results
            assert [tuple(r) for r in store.conn.execute("SELECT * FROM history ORDER BY id")] == history
        finally:
            store.close()

    asyncio.run(scenario())


class FakeProcess:
    def __init__(self, *, hang=False):
        self.returncode = None
        self.killed = False
        self.stdout = asyncio.StreamReader()
        self.stdout.feed_data(b"first reply\nsecond reply\n")
        if not hang:
            self.stdout.feed_eof()

    def kill(self):
        self.killed = True
        self.returncode = -9

    async def wait(self):
        await asyncio.sleep(0)
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


def test_commands_are_fixed_argv_and_stream_output_with_browser_boundary(tmp_path):
    calls = []

    async def spawn(*args, **kwargs):
        calls.append((args, kwargs))
        return FakeProcess()

    runner = Diagnostics(spawn=spawn)
    with TestClient(create_app(tmp_path / "map.sqlite", monitoring=False, diagnostics=runner)) as client:
        headers = {"X-Netmap-Request": "1"}
        assert client.put("/api/map", json=graph().model_dump(), headers=headers).status_code == 200
        body = {"node_id": "one", "target": "10.0.0.10", "command": "ping"}
        assert client.post("/api/diagnostics", json=body).status_code == 403
        assert client.post("/api/diagnostics", json=body, headers={**headers, "Origin": "http://evil.example"}).status_code == 403
        for changes in ({"target": "8.8.8.8"}, {"node_id": "missing"}, {"target": "-c100"}):
            assert client.post("/api/diagnostics", json={**body, **changes}, headers=headers).status_code == 404
        assert client.post("/api/diagnostics", json={**body, "command": "shell"}, headers=headers).status_code == 422
        response = client.post("/api/diagnostics", json=body, headers=headers)
        events = [json.loads(line) for line in response.text.splitlines()]
        assert response.status_code == 200
        assert response.headers["x-accel-buffering"] == "no"
        assert [e["type"] for e in events] == ["start", "line", "line", "done"]
        assert events[-1]["returncode"] == 0 and runner.active == 0
        assert calls[0][0][-1] == body["target"] and "shell" not in calls[0][1]
        runner.active = 3
        assert client.post("/api/diagnostics", json=body, headers=headers).status_code == 429
    for kind in ("ping", "trace"):
        args = command(kind, "2001:db8::1")
        assert args[-1] == "2001:db8::1"
        with pytest.raises(ValueError):
            command(kind, "foo;whoami")


def test_diagnostic_defaults_and_node_ports_survive_export_and_restart(tmp_path):
    headers = {"X-Netmap-Request": "1"}
    path = tmp_path / "map.sqlite"
    with TestClient(create_app(path, monitoring=False)) as client:
        legacy = graph().model_dump(exclude_defaults=True)
        saved = client.put("/api/map", json=legacy, headers=headers).json()
        initial = Graph.model_validate(saved)
        assert initial.nodes[0].iperf_port == 5201 and initial.nodes[0].tcp_ports == []
        assert initial.settings.iperf == IperfSettings()
        saved["nodes"][0].update(iperf_port=5521, tcp_ports=[22, 443, 22])
        options = dict(protocol="udp", streams=3, duration=12, bandwidth_mbps=1.5, block_size=1200)
        saved["settings"]["iperf"] = options
        preview = client.post("/api/map/preview", json=saved, headers=headers).json()
        assert preview["nodes"]["changed"][0]["after"]["tcp_ports"] == [22, 443]
        assert preview["settings"]["iperf"]["after"] == options
        assert client.put("/api/map", json=saved, headers=headers).status_code == 200
    with TestClient(create_app(path, monitoring=False)) as client:
        exported = client.get("/api/export").json()
        assert exported["nodes"][0]["iperf_port"] == 5521
        assert exported["nodes"][0]["tcp_ports"] == [22, 443]
        assert exported["settings"]["iperf"] == options


@pytest.mark.parametrize("reverse", [False, True])
def test_iperf_uses_resolved_ip_saved_port_and_one_run_options(tmp_path, monkeypatch, reverse):
    calls = []

    async def resolve(*args):
        return "2001:db8::1"

    async def spawn(*args, **kwargs):
        assert kwargs["stdin"] == asyncio.subprocess.DEVNULL
        calls.append(args)
        return FakeProcess()

    runner = Diagnostics(spawn=spawn)
    with TestClient(create_app(tmp_path / "map.sqlite", monitoring=False, diagnostics=runner)) as client:
        monkeypatch.setattr(client.app.state.monitor, "resolver", resolve)
        headers = {"X-Netmap-Request": "1"}
        data = graph().model_dump()
        data["nodes"][0]["iperf_port"] = 5521
        data["settings"]["iperf"] = dict(protocol="udp", streams=3, duration=20, bandwidth_mbps=1.5, block_size=1200)
        saved = client.put("/api/map", json=data, headers=headers).json()
        body = dict(node_id="one", target="host.example", command="iperf-reverse" if reverse else "iperf")
        if reverse:
            body["options"] = dict(protocol="tcp", duration=90, bandwidth_mbps=0, block_size=None)
        response = client.post("/api/diagnostics", json=body, headers=headers)
        events = [json.loads(line) for line in response.text.splitlines()]
        assert events[0]["port"] == 5521 and events[0]["target"] == "2001:db8::1"
        assert events[-1]["returncode"] == 0 and not runner.owners and runner.active == 0
        args, = calls
        assert args[:7] == ("iperf3", "-c", "2001:db8::1", "-p", "5521", "-P", "3")
        assert args[args.index("-t") + 1] == ("90" if reverse else "20")
        assert args[args.index("-b") + 1] == ("0" if reverse else "500000")
        assert ("-R" in args) is reverse
        if reverse:
            assert "-u" not in args and "-l" not in args
        else:
            assert "-u" in args and args[args.index("-l") + 1] == "1200"
        assert client.get("/api/export").json() == saved


@pytest.mark.parametrize("override", [None, [80]])
def test_tcp_checks_saved_or_temporary_ports_and_streams_each_result(tmp_path, monkeypatch, override):
    async def check(target, port):
        assert target == "10.0.0.10"
        return "open" if port == 22 else "refused"

    monkeypatch.setattr("netmap.diagnostics.tcp_status", check)
    with TestClient(create_app(tmp_path / "map.sqlite", monitoring=False)) as client:
        headers = {"X-Netmap-Request": "1"}
        data = graph().model_dump()
        data["nodes"][0]["tcp_ports"] = [22, 443]
        saved = client.put("/api/map", json=data, headers=headers).json()
        body = dict(node_id="one", target="10.0.0.10", command="tcp")
        if override is not None:
            body["ports"] = override
        response = client.post("/api/diagnostics", json=body, headers=headers)
        events = [json.loads(line) for line in response.text.splitlines()]
        ports = override or [22, 443]
        assert events[1:-1] == [dict(type="port", port=p, status="open" if p == 22 else "refused") for p in ports]
        assert events[-1] == dict(type="done", returncode=0, open_ports=int(22 in ports), total_ports=len(ports))
        assert client.app.state.diagnostics.active == 0
        assert client.get("/api/export").json() == saved


def test_invalid_diagnostic_inputs_never_start_a_test(tmp_path):
    headers = {"X-Netmap-Request": "1"}
    with TestClient(create_app(tmp_path / "map.sqlite", monitoring=False)) as client:
        data = graph().model_dump()
        for invalid in ({"iperf_port": 0}, {"tcp_ports": [False]}, {"tcp_ports": [65536]}):
            proposed = data | {"nodes": [data["nodes"][0] | invalid]}
            assert client.put("/api/map", json=proposed, headers=headers).status_code == 422
        data["settings"]["iperf"] = {"protocol": "udp"}
        assert client.put("/api/map", json=data, headers=headers).status_code == 200
        body = dict(node_id="one", target="10.0.0.10", command="iperf")
        for options in ({"duration": 301}, {"streams": 0}, {"streams": True}, {"protocol": "http"},
                        {"bandwidth_mbps": -1}, {"block_size": 0}, {"port": 80}, {"args": ["-s"]}):
            response = client.post("/api/diagnostics", json=body | {"options": options}, headers=headers)
            assert response.status_code == 422
        for ports in ([65536], [True], ["22"], list(range(1, 18))):
            response = client.post("/api/diagnostics", json=body | {"command": "tcp", "ports": ports}, headers=headers)
            assert response.status_code == 422
        assert client.post("/api/diagnostics", json=body | {"target": "other.example"}, headers=headers).status_code == 404
        # A partial override must still respect the saved protocol.
        response = client.post("/api/diagnostics", json=body | {"options": {"block_size": 65508}}, headers=headers)
        assert response.status_code == 422 and "UDP" in response.json()["detail"]
        assert client.app.state.diagnostics.active == 0


def test_diagnostics_disconnect_timeout_and_missing_binary_release_capacity():
    async def scenario():
        processes = []

        async def spawn(*args, **kwargs):
            process = FakeProcess(hang=True)
            processes.append(process)
            return process

        runner = Diagnostics(spawn=spawn)
        assert runner.reserve()
        stream = runner.stream("ping", "10.0.0.10")
        assert json.loads(await anext(stream))["type"] == "start"
        assert json.loads(await anext(stream))["type"] == "line"
        await stream.aclose()
        assert processes[-1].killed and runner.active == 0
        assert runner.reserve()
        runner.duration = 0
        events = [json.loads(e) async for e in runner.stream("trace", "10.0.0.10")]
        assert events[-1]["type"] == "error" and processes[-1].killed and runner.active == 0

        async def missing(*args, **kwargs):
            raise FileNotFoundError()

        runner.duration = 45
        runner.spawn = missing
        assert runner.reserve()
        events = [json.loads(e) async for e in runner.stream("ping", "10.0.0.10")]
        assert events[-1]["type"] == "error" and runner.active == 0
        assert [runner.reserve() for _ in range(4)] == [True, True, True, False]

    asyncio.run(scenario())


def test_asgi_cancellation_scope_reaps_process_before_releasing_slot():
    async def scenario():
        process = FakeProcess(hang=True)
        started = asyncio.Event()

        async def spawn(*args, **kwargs):
            return process

        runner = Diagnostics(spawn=spawn)

        async def consume():
            assert runner.reserve()
            async for data in runner.stream("ping", "10.0.0.10"):
                if json.loads(data)["type"] == "line":
                    started.set()

        async with anyio.create_task_group() as group:
            group.start_soon(consume)
            await started.wait()
            group.cancel_scope.cancel()
        assert process.killed and runner.active == 0

    asyncio.run(scenario())


def test_friendly_cli_refuses_existing_database_and_duplicate_sections(tmp_path, monkeypatch):
    import base64
    from contextlib import closing

    from netmap.accounts import Accounts
    from netmap.import_friendly import convert, main

    duplicated = "[Device1]\nID=first\n[Device1]\nID=second\n"
    with pytest.raises(ValueError, match="Device1"):
        convert({"map": base64.b64encode(duplicated.encode()).decode(), "config": ""})

    existing = tmp_path / "existing.sqlite"
    with closing(Store(existing)) as store:
        directory = Accounts(store.conn)
        owner = directory.create_user("owner", "fixture")
        map_id = directory.create_map("Second map", owner)
        second = store.for_map(map_id)
        second.save(Graph(name="Second map", nodes=graph().nodes))
    source = tmp_path / "friendly.json"
    data = "[Device1]\nID=synthetic\nAddress=192.0.2.1\n"
    source.write_text(json.dumps({"map": base64.b64encode(data.encode()).decode(), "config": ""}))
    monkeypatch.setattr("sys.argv", ["import_friendly", str(source), "--db", str(existing)])
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 2
    with closing(Store(existing)) as store:
        assert store.revision() == 0
        assert store.for_map(map_id).graph().nodes[0].id == "one"
    fresh = tmp_path / "new.sqlite"
    monkeypatch.setattr("sys.argv", ["import_friendly", str(source), "--db", str(fresh)])
    main()
    with closing(Store(fresh)) as store:
        assert store.graph().nodes[0].id == "fp-synthetic"

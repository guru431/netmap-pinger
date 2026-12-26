"""A single bounded ICMP scheduler, independent of open browser tabs."""
from __future__ import annotations

import asyncio
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, suppress
import ipaddress
import logging
import math
import os
import re
import socket
import time

from .model import address
from .store import MapStore

log = logging.getLogger(__name__)


def probe_env():
    if os.name == "nt":
        return {key: value for key, value in os.environ.items() if not key.startswith("NETMAP_")}
    return {"PATH": os.defpath + ":/usr/local/bin", "LC_ALL": "C"}


class DNSCache:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.cache = OrderedDict()
        self.pending = {}

    async def lookup(self, resolver, target, timeout):
        loop = asyncio.get_running_loop()
        expiry, result = self.cache.get(target, (0, None))
        if expiry > self.clock():
            return result
        if target in self.pending:
            try:
                async with asyncio.timeout(timeout):
                    return await asyncio.shield(self.pending[target])
            except TimeoutError:
                return None
        future = self.pending[target] = loop.create_future()
        try:
            result = await resolver(target, timeout)
            if result and "%" in result:
                result = None
            self.cache[target] = (self.clock() + (30 if result else 5), result)
            self.cache.move_to_end(target)
            if len(self.cache) > 1024:
                self.cache.popitem(last=False)
            future.set_result(result)
            return result
        finally:
            self.pending.pop(target)
            if not future.done():
                future.set_result(None)


async def resolve_host(target: str, timeout: float) -> str | None:
    """Resolve separately so the shared DNS limit does not serialize slow ICMP probes."""
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            "getent", "ahosts", target, env=probe_env(), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        output, _ = await asyncio.wait_for(proc.communicate(), timeout)
        ips = [str(ipaddress.ip_address(line.split()[0])) for line in output.decode().splitlines() if line.strip() and "%" not in line.split()[0]]
        return next((ip for ip in ips if ":" not in ip), ips[0] if ips else None)
    except (OSError, TimeoutError, ValueError):
        return None
    finally:
        if proc is not None and proc.returncode is None:
            with suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()


class SocketDNS:
    def __init__(self, limit):
        self.pool = ThreadPoolExecutor(max_workers=limit, thread_name_prefix="netmap-dns")
        self.slots = asyncio.Semaphore(limit)

    async def __call__(self, target, timeout):
        try:
            async with asyncio.timeout(timeout):
                await self.slots.acquire()
                try:
                    request = asyncio.get_running_loop().run_in_executor(
                        self.pool, lambda: socket.getaddrinfo(target, None, type=socket.SOCK_DGRAM))
                except BaseException:
                    self.slots.release()
                    raise

                def finished(future):
                    self.slots.release()
                    if not future.cancelled():
                        future.exception()

                request.add_done_callback(finished)
                answers = await asyncio.shield(request)
                answers = [a for a in answers if "%" not in a[4][0] and not (len(a[4]) > 3 and a[4][3])]
                return next((a[4][0] for a in answers if a[0] == socket.AF_INET), answers[0][4][0])
        except (OSError, TimeoutError, IndexError):
            return None

    def close(self):
        self.pool.shutdown(wait=False, cancel_futures=True)


async def ping(target: str, timeout: float) -> tuple[str, float | None, str]:
    proc = None
    try:
        target = address(target)  # defense in depth: target can never be an option or shell expression
        args = (["ping.exe", "-n", "1", "-w", str(math.ceil(timeout * 1000)), target]
                if os.name == "nt" else
                ["ping", "-n", "-c", "1", "-W", str(math.ceil(timeout)), "--", target])
        proc = await asyncio.create_subprocess_exec(
            *args, env=probe_env(), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        output, _ = await asyncio.wait_for(proc.communicate(), timeout + 1)
        text = output.decode("oem" if os.name == "nt" else "utf-8", errors="replace")
        # The label is localized (time, время, Zeit, temps); the comparison and unit are stable.
        rtt = re.search(r"([=<])\s*([\d.,]+)\s*(?:ms|мс)\b", text, re.I)
        if proc.returncode == 0 and rtt:
            value = float(rtt[2].replace(",", "."))
            if rtt[1] == "<" or value <= timeout * 1000:
                return "up", value / 2 if rtt[1] == "<" else value, ""
        if proc.returncode in (0, 1):
            return "down", None, "Нет ответа ICMP"
        return "local_error", None, "Ошибка ping"
    except TimeoutError:
        return "error", None, "Превышено время проверки ICMP/DNS"
    except (OSError, ValueError) as exc:
        log.warning("Cannot start ICMP probe: %s", type(exc).__name__)
        return "local_error", None, "Не удалось запустить ping на сервере"
    finally:
        if proc is not None and proc.returncode is None:
            with suppress(ProcessLookupError):
                proc.kill()
            await proc.wait()


def node_status(node, results: dict, now: float, stale_after: float, *, memberships=None, paused=False) -> tuple[str, list[dict]]:
    items = []
    for target in node.addresses:
        sample = results.get(target)
        binding = memberships.get((node.id, target)) if memberships is not None else None
        if sample is not None and binding is not None and binding[1] != sample["checked_at"]:
            sample = None
        if paused or not node.enabled:
            item = {"target": target, "status": "paused", "checked_at": None, "rtt_ms": None, "detail": ""}
        elif sample is None:
            item = {"target": target, "status": "unknown", "checked_at": None, "rtt_ms": None, "detail": ""}
        else:
            item = dict(sample)
            if now - sample["checked_at"] > stale_after:
                item["status"] = "stale"
        items.append(item)
    states = [item["status"] for item in items]
    if paused or not node.enabled:
        status = "paused"
    elif not states:
        status = "unmonitored"
    elif all(s == "up" for s in states):
        status = "up"
    elif "up" in states:
        status = "partial"
    elif all(s == "down" for s in states):
        status = "down"
    elif "stale" in states:
        status = "stale"
    elif "error" in states:
        status = "error"
    else:
        status = "unknown"
    return status, items


def phase_summary(values):
    values = sorted(values)
    middle = len(values) // 2
    median = values[middle] if len(values) % 2 else (values[middle - 1] + values[middle]) / 2
    p95 = values[math.ceil(0.95 * len(values)) - 1]
    return {"count": len(values), "median": median, "p95": p95}


class Monitor:
    def __init__(self, store: MapStore, *, probe=ping, resolver=resolve_host,
                 clock=time.time, monotonic=time.monotonic, netwatch_mail=False,
                 probe_limit=None, dns_limit=None, check_ping=False, permits=None, blocked=lambda: False, cache=None, workers=64,
                 owner=None, owner_limits=None):
        self.store, self.probe, self.clock, self.monotonic = store, probe, clock, monotonic
        self.resolver = resolver
        self.blocked, self.cache, self.workers = blocked, cache or DNSCache(monotonic), workers
        self.owner = owner
        self.owner_probes, self.owner_dns = owner_limits or (nullcontext(), nullcontext())
        self.snapshot_token = None
        self.next_stale = math.inf
        self.last_stale = -math.inf
        self.probe_limit = probe_limit if probe_limit is not None else asyncio.Semaphore(64)
        self.dns_limit = dns_limit if dns_limit is not None else asyncio.Semaphore(5)
        self.netwatch_mail = netwatch_mail
        self.check_ping = check_ping
        self.permits = permits or (lambda target: True)
        self.wake = asyncio.Event()
        self.snapshot_graph = store.graph()
        self.settings = self.snapshot_graph.settings
        self._progress_mono = self._completed_mono = self._started_mono = None
        self._last_wall = self._last_observed = self._last_sample = store.latest_observation()
        self.round_durations = deque(maxlen=5)
        self.round_timings = deque(maxlen=5)
        self.progress = 0
        self.requested_rounds = set()
        self.manual_completions = deque(maxlen=10)
        self.next_delivery_prune = 0
        self.clock_error = False
        self.info = {"running": False, "round_number": 0, "completed_round": 0,
                     "round_started": None, "last_completed": None,
                     "last_progress": None, "polling": False,
                     "duration": 0, "last_error": "", "completed": 0, "targets": 0,
                     "ping_error": False}

    def now(self):
        wall = self.clock()
        if self._last_wall is not None and wall < self._last_wall:
            # Keep rows in observation order until corrected UTC reaches the previous high-water mark.
            self.clock_error = True
            observed = math.nextafter(self._last_observed, math.inf)
        else:
            self.clock_error = False
            self._last_wall = wall
            observed = wall if self._last_observed is None else max(wall, self._last_observed)
        self._last_observed = observed
        return observed

    def sample_time(self):
        now = self.now()
        if self._last_sample is not None and now <= self._last_sample:
            now = math.nextafter(self._last_sample, math.inf)
        self._last_sample = self._last_observed = now
        return now

    async def round(self):
        # Probe settings (timeout/concurrency) are a snapshot for the whole round.
        # Topology membership and gap attribution are refreshed only to avoid storing
        # an in-flight result against a node/address removed by an editor.
        graph = self.store.graph()
        self.settings = graph.settings
        def membership(current):
            mapping = {}
            for node in current.nodes:
                if node.enabled:
                    for target in node.addresses:
                        mapping.setdefault(target, []).append(node)
            return mapping

        members = membership(graph)
        targets = list(members)
        now = self.now()
        self.info.update(round_number=self.info["round_number"] + 1, round_started=now, last_progress=now, polling=True,
                         completed=0, targets=len(targets), last_error="")
        started = self._progress_mono = self._started_mono = self.monotonic()
        self.progress += 1
        if self.check_ping and (self.info["last_completed"] is None or self.info["ping_error"]):
            async with self.probe_limit:
                status, _, _ = await self.probe("127.0.0.1", graph.settings.timeout)
            if status != "up":
                self.info.update(ping_error=True, polling=False)
                return
        self.info["ping_error"] = False
        pending = iter(targets)
        current_revision = graph.revision
        original_bindings = bindings = self.store.probe_memberships()
        observed = {}
        starts_with = {node.id: frozenset(node.addresses) for node in graph.nodes if node.enabled}
        original_members = {target: {node.id for node in nodes} for target, nodes in members.items()}
        local_failure = False
        timings = {phase: [] for phase in ("worker_wait", "dns_wait", "dns", "probe_wait", "probe", "write")}

        change_count = self.store.conn.total_changes

        def refresh_members():
            nonlocal current_revision, members, bindings, change_count
            if self.store.conn.total_changes == change_count:
                return
            change_count = self.store.conn.total_changes
            if self.store.revision() != current_revision:
                current = self.store.graph()
                current_revision = current.revision
                members = membership(current)
                bindings = self.store.probe_memberships()

        def eligible(target):
            refresh_members()
            if graph.revision == current_revision:
                return members.get(target, ())
            attributed = []
            for node in members.get(target, ()):
                key = (node.id, target)
                if (node.id in original_members[target]
                        and bindings.get(key, (0,))[0] == original_bindings.get(key, (0,))[0]):
                    attributed.append(node)
            return attributed

        batch = []

        def flush():
            if not batch:
                return
            refresh_members()
            tick = self.monotonic()
            ready = [(*item, eligible(item[0])) for item in batch]
            with self.store.conn:
                self.store.conn.execute("BEGIN")
                for target, status, checked_at, rtt, detail, observed_tick, attributed in ready:
                    if attributed and self.store.result(target, status, checked_at, rtt, detail,
                                                        nodes=attributed, gap_after=self.stale_after(graph.settings)):
                        observed[target] = (checked_at, observed_tick, {node.id for node in attributed})
            timings["write"].append(self.monotonic() - tick)
            self.info["completed"] += len(batch)
            self.info["last_progress"] = batch[-1][2]
            self._progress_mono = self.monotonic()
            self.progress += len(batch)
            batch.clear()

        async def worker():
            nonlocal local_failure
            for target in pending:
                if not eligible(target):
                    continue
                timings["worker_wait"].append(self.monotonic() - started)
                resolved = target
                try:
                    ipaddress.ip_address(target)
                except ValueError:
                    resolved = None
                if resolved is None and not self.blocked():
                    wait_started = self.monotonic()
                    async with self.owner_dns, self.dns_limit:
                        if not eligible(target):
                            continue
                        phase_started = self.monotonic()
                        timings["dns_wait"].append(phase_started - wait_started)
                        if not self.blocked():
                            timeout = min(graph.settings.timeout, 5) if self.owner else graph.settings.timeout
                            resolved = await self.cache.lookup(self.resolver, target, timeout)
                        timings["dns"].append(self.monotonic() - phase_started)
                if self.blocked() or (resolved is not None and not self.permits(resolved)):
                    status, rtt, detail = "error", None, "Направление запрещено политикой опроса"
                elif resolved is None:
                    status, rtt, detail = "error", None, "Не удалось разрешить DNS-имя"
                else:
                    wait_started = self.monotonic()
                    async with self.owner_probes, self.probe_limit:
                        if not eligible(target):
                            continue
                        phase_started = self.monotonic()
                        timings["probe_wait"].append(phase_started - wait_started)
                        if self.permits(resolved):
                            status, rtt, detail = await self.probe(resolved, graph.settings.timeout)
                            timings["probe"].append(self.monotonic() - phase_started)
                        else:
                            status, rtt, detail = "error", None, "Направление запрещено политикой опроса"
                    if resolved != target and self.permits(resolved):
                        detail = f"DNS → {resolved}" + (f"; {detail}" if detail else "")
                if status == "local_error":
                    local_failure = True
                    status = "error"
                checked_at, tick = self.sample_time(), self.monotonic()
                self.info["last_progress"] = checked_at
                self._progress_mono = tick
                batch.append((target, status, checked_at, rtt, detail, tick))
                if len(batch) >= 50:
                    flush()
                    await asyncio.sleep(0)

        tasks = [asyncio.create_task(worker()) for _ in range(min(self.workers, graph.settings.concurrency, len(targets)))]
        try:
            if tasks:
                waiting = set(tasks)
                while waiting:
                    done, waiting = await asyncio.wait(waiting, timeout=.2, return_when=asyncio.FIRST_EXCEPTION)
                    for task in done:
                        task.result()
                    flush()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        if local_failure:
            async with self.probe_limit:
                local_status, _, _ = await self.probe("127.0.0.1", graph.settings.timeout)
            self.info["ping_error"] = local_status != "up"
        refresh_members()
        current, now, results = self.store.graph(), self.now(), self.store.results()
        self.settings = current.settings
        duration = self.monotonic() - started
        gap_after = self.stale_after(graph.settings, duration=max(duration, self.info["duration"]))
        complete = []
        observation_times = {}
        for node in current.nodes:
            if node.enabled and node.addresses:
                if (starts_with.get(node.id) != set(node.addresses)
                        or not all(target in observed and node.id in observed[target][2]
                                   for target in node.addresses)):
                    continue
                if any(bindings.get((node.id, target), (0,))[0] != original_bindings.get((node.id, target), (0,))[0]
                       for target in node.addresses):
                    continue
                observation_times[node.id] = max(observed[target][:2] for target in node.addresses)
            else:
                observation_times[node.id] = (now, self.monotonic())
            complete.append(node)
        statuses = {node.id: node_status(node, results, observation_times[node.id][0], gap_after)[0]
                    for node in complete}
        watched = {node.id for node in graph.nodes if node.netwatch_active}
        threshold = current.settings.netwatch_minutes if self.netwatch_mail else None
        write_started = self.monotonic()
        self.store.node_results(complete, statuses, now, gap_after, netwatch_minutes=threshold,
                                watch_nodes=watched, observation_times=observation_times, clock_error=self.clock_error)
        self.store.statistics.prune(now)
        if self.store.map_id == 1:
            self.store.optimize()
        if self.store.netwatch and self.store.statistics.next_prune != self.next_delivery_prune:
            with self.store.conn:
                self.store.netwatch.prune_delivery_events(now)
            self.next_delivery_prune = self.store.statistics.next_prune
        self.round_durations.append(duration)
        self.round_timings.append({
            "duration": duration,
            "final_write": self.monotonic() - write_started,
            "phases": {name: phase_summary(values) for name, values in timings.items() if values},
        })
        self.progress += 1
        self._completed_mono = self.monotonic()
        number = self.info["round_number"]
        if number in self.requested_rounds:
            self.manual_completions.append((number, now))
            self.requested_rounds.discard(number)
        self.info.update(last_completed=now, completed_round=number, duration=duration, polling=False)

    async def run(self):
        self.info["running"] = True
        try:
            while True:
                # Clear before sampling: changes during this round schedule one follow-up round.
                self.wake.clear()
                started = self.monotonic()
                try:
                    await self.round()
                except Exception:
                    self.requested_rounds.discard(self.info["round_number"])
                    self.info.update(last_error="Ошибка сборщика. Проверьте журнал сервиса.", polling=False)
                    log.exception("ICMP round failed")
                    delay = min(self.settings.interval, 5)
                else:
                    delay = max(1, self.settings.interval - (self.monotonic() - started))
                with suppress(TimeoutError):
                    await asyncio.wait_for(self.wake.wait(), delay)
        finally:
            self.info["running"] = False

    def stale_after(self, settings=None, *, duration=None) -> float:
        settings = settings or self.settings
        if duration is None:
            duration = self.info["duration"]
            if self.info["polling"] and self._progress_mono is not None:
                tick = self.monotonic()
                if tick - self._progress_mono <= self.progress_limit(settings):
                    duration = max(duration, tick - self._started_mono)
        return max(settings.interval * 3, duration * 2 + settings.timeout)

    @staticmethod
    def progress_limit(settings):
        return max(settings.interval * 3, settings.timeout * 2 + 2)

    def health(self) -> dict:
        """Readiness requires recent results or bounded progress, including the first round.

        A large round can exceed the interval while completing targets continuously.
        DNS plus ping may each consume a timeout before the first result arrives.
        """
        info, now, tick = self.info.copy(), self.now(), self.monotonic()
        settings = self.settings
        progress_limit = self.progress_limit(settings)
        progress = info["last_progress"]
        completed = info["last_completed"]
        progress_age = (tick - self._progress_mono if self._progress_mono is not None else
                        None if progress is None else max(0, now - progress))
        data_age = (tick - self._completed_mono if self._completed_mono is not None else
                    None if completed is None else max(0, now - completed))
        alive = bool(info["running"])
        if not alive:
            status = "stopped"
        elif self.clock_error:
            status = "clock_error"
        elif info["ping_error"]:
            status = "ping_error"
        elif info["last_error"]:
            status = "error"
        elif info["polling"]:
            status = "ready" if progress_age is not None and progress_age <= progress_limit else "stalled"
        elif data_age is None:
            status = "starting"
        else:
            status = "ready" if data_age <= self.stale_after(settings) else "stale"
        durations = list(self.round_durations)
        return dict(info, alive=alive, ready=status == "ready", status=status,
                     interval=settings.interval, round_durations=durations, progress=self.progress,
                     round_timings=list(self.round_timings),
                     exceeds_interval=len(durations) >= 3 and all(d > settings.interval for d in durations[-3:]),
                    progress_age=progress_age, progress_limit=progress_limit,
                    data_age=data_age, stale_after=self.stale_after(settings))

    def snapshot(self, *, known_revision=None, paused=False, selected_node=None, state_version=None, access=None) -> dict:
        if self.snapshot_graph.revision != self.store.revision():
            self.snapshot_graph = self.store.graph()
        graph, now = self.snapshot_graph, self.now()
        stale_after = self.stale_after(graph.settings)
        token = (graph.revision, self.progress, selected_node, paused, access, self.clock_error,
                 self.info["ping_error"], self.info["last_error"], self.info["polling"])
        if (state_version and known_revision == graph.revision and self.snapshot_token == token
                and self.state_version == state_version and self.last_stale < now - stale_after <= self.next_stale
                and not (selected_node and self.netwatch_mail)):
            return {"revision": graph.revision, "state_version": state_version, "server_time": now,
                    "stale_after": stale_after, "monitor": self.info | {"clock_error": self.clock_error,
                    "manual_completions": dict(self.manual_completions)}}
        results = self.store.results()
        if self.snapshot_token != token or not self.last_stale < now - stale_after <= self.next_stale:
            self.snapshot_token = token
            self.state_version = os.urandom(12).hex()
            self.last_stale = max((r["checked_at"] for r in results.values()
                                   if now - r["checked_at"] > stale_after), default=-math.inf)
            self.next_stale = min((r["checked_at"] for r in results.values()
                                   if now - r["checked_at"] <= stale_after), default=math.inf)
        nodes, counts = {}, {}
        memberships = self.store.probe_memberships()
        for node in graph.nodes:
            status, addresses = node_status(node, results, now, stale_after, memberships=memberships, paused=paused)
            nodes[node.id] = {"status": status, "addresses": addresses}
            counts[status] = counts.get(status, 0) + 1
            if node.id == selected_node and node.netwatch_active and self.store.netwatch:
                nodes[node.id]["netwatch"] = self.store.netwatch.node_state(
                    node, now, stale_after, graph.settings.netwatch_minutes,
                    self.store.mail_suppressed_until(node, now),
                    self.netwatch_mail and bool(graph.settings.netwatch_recipient))
        snapshot = {"revision": graph.revision, "state_version": self.state_version, "nodes": nodes, "counts": counts,
                "monitor": self.info | {"clock_error": self.clock_error, "manual_completions": dict(self.manual_completions)},
                "server_time": now, "stale_after": stale_after,
                "history_since": self.store.history.since(), "netwatch_mail": self.netwatch_mail}
        if known_revision != graph.revision:
            snapshot["graph"] = graph.model_dump()
        return snapshot

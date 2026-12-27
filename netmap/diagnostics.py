"""Bounded, cancellable diagnostics for addresses already present in the map."""
from __future__ import annotations

import asyncio
from contextlib import suppress
from ipaddress import ip_address
import json
import os
import socket

from anyio import CancelScope
from starlette.responses import JSONResponse, StreamingResponse

from .model import IPERF_PORT, IperfSettings, address
from .monitor import probe_env


def command(kind: str, target: str) -> list[str]:
    target = address(target)
    if kind == "ping":
        return (["ping.exe", "-n", "10", "-w", "1000", target] if os.name == "nt" else
                ["ping", "-n", "-c", "10", "-i", "1", "-W", "1", "--", target])
    if kind == "trace":
        return (["tracert.exe", "-d", "-h", "20", "-w", "1000", target] if os.name == "nt" else
                ["stdbuf", "-oL", "traceroute", "-n", "-m", "20", "-q", "1", "-w", "1", "--", target])
    raise ValueError("Неизвестная команда")


def iperf_command(target: str, port: int, settings: IperfSettings, *, reverse: bool) -> list[str]:
    # iperf3 applies -b independently to each stream. The form specifies the total.
    per_stream = max(1, int(settings.bandwidth_mbps * 1_000_000 / settings.streams)) if settings.bandwidth_mbps else 0
    args = ["iperf3", "-c", str(ip_address(target)), "-p", str(port), "-P", str(settings.streams),
            "-t", str(settings.duration), "-b", str(per_stream), "-f", "m", "--forceflush", "--connect-timeout", "5000"]
    if settings.protocol == "udp":
        args.append("-u")
    if settings.block_size is not None:
        args.extend(["-l", str(settings.block_size)])
    if reverse:
        args.append("-R")
    return args


async def tcp_status(target: str, port: int) -> str:
    ip = ip_address(target)
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.setblocking(False)
            # Windows may take just over two seconds to report a refused connection.
            async with asyncio.timeout(2.5):
                await asyncio.get_running_loop().sock_connect(sock, (str(ip), port))
        return "open"
    except TimeoutError:
        return "timeout"
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return "error"


def event(**data) -> bytes:
    return (json.dumps(data, ensure_ascii=False) + "\n").encode("utf-8")


class Diagnostics:
    def __init__(self, *, spawn=None, duration=45):
        self.spawn = spawn or asyncio.create_subprocess_exec
        self.duration = duration
        self.active = 0
        self.owners = set()
        self.last = {}

    def acquire(self, owner, initial):
        now = asyncio.get_running_loop().time()
        self.last = {key: at for key, at in self.last.items() if now - at < 1}
        if (owner in self.last or any(key == owner for key, _ in self.owners)
                or sum(not original for _, original in self.owners) >= 2 and not initial
                or not self.reserve()):
            return False
        self.owners.add((owner, initial))
        self.last[owner] = now
        return True

    def release(self, key):
        self.owners.discard(key)
        self.active -= 1

    def reserve(self) -> bool:
        # Called on the app's event loop, before returning a streaming response.
        if self.active >= 3:
            return False
        self.active += 1
        return True

    def response(self, kind: str, target: str, reservation=None, **options):
        events = self.stream(kind, target, release=False, **options)
        return DiagnosticResponse(self, events, reservation)

    async def stream(self, kind: str, target: str, *, release=True, iperf: IperfSettings | None = None,
                     iperf_port=IPERF_PORT, ports=()):
        proc = None
        deadline = iperf.duration + 10 if iperf else self.duration
        try:
            yield event(type="start", command=kind, target=target, **({"port": iperf_port} if iperf else {}))
            async with asyncio.timeout(deadline):
                if kind == "tcp":
                    opened = 0
                    for port in ports:
                        status = await tcp_status(target, port)
                        opened += status == "open"
                        yield event(type="port", port=port, status=status)
                    yield event(type="done", returncode=0, open_ports=opened, total_ports=len(ports))
                    return

                args = (iperf_command(target, iperf_port, iperf, reverse=kind == "iperf-reverse")
                        if iperf else command(kind, target))
                # Cygwin iperf3 can stall if the parent is reading from the inherited pipe.
                proc = await self.spawn(*args, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                                        stderr=asyncio.subprocess.STDOUT,
                                        env=probe_env())
                # Output is streamed as it arrives; the browser renders it as plain text.
                while line := await proc.stdout.readline():
                    yield event(type="line", text=line.decode(
                        "oem" if os.name == "nt" else "utf-8", errors="replace").rstrip("\r\n"))
                code = await proc.wait()
                yield event(type="done", returncode=code)
        except TimeoutError:
            yield event(type="error", text={"message": "Остановлено по лимиту {0} с", "params": [deadline]})
        except (OSError, ValueError):
            message = ("Не удалось запустить iperf3. Проверьте установку на сервере мониторинга." if iperf else
                       "Не удалось запустить команду на сервере. Проверьте установку ping/traceroute/coreutils.")
            yield event(type="error", text=message)
        finally:
            try:
                # Starlette cancels the streaming task when the browser disconnects.
                # Shield reaping from its cancellation scope as well as killing the process.
                with CancelScope(shield=True):
                    if proc is not None and proc.returncode is None:
                        with suppress(ProcessLookupError):
                            proc.kill()
                        await proc.wait()
            finally:
                if release:
                    self.active -= 1


class DiagnosticResponse(StreamingResponse):
    def __init__(self, runner, events, reservation):
        self.reservation = reservation
        self.runner = runner
        self.events = events
        super().__init__(self.events, media_type="application/x-ndjson",
                         headers={"X-Accel-Buffering": "no"})

    async def __call__(self, scope, receive, send):
        if self.reservation is None and not self.runner.reserve():
            return await JSONResponse({"detail": "Уже выполняются три команды. Дождитесь завершения."},
                                      status_code=429)(scope, receive, send)
        try:
            await super().__call__(scope, receive, send)
        finally:
            try:
                with CancelScope(shield=True):
                    await self.events.aclose()
            finally:
                self.runner.release(self.reservation)

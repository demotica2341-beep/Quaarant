"""The reverse-shell listener and the fake mining pool (stratum).

The listener plays the attacker's `nc -l`: it sends one harmless command (an echo and exit)
and logs what comes back, which proves a shell was attached. The pool answers stratum's
JSON-RPC (subscribe, authorize, submit; xmrig's login) and logs each call: the miner's
"wallet" is the evidence.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from zoo.sinks.log import HitLog, body_fields, clip

SHELL_COMMAND = b"echo ZOO_REVSHELL_OK; exit\n"
SHELL_READ = 64 * 1024
SHELL_WAIT = 3.0
STRATUM_LINE = 8192
STRATUM_CALLS = 100
STRATUM_IDLE = 30.0


def _peer(writer: asyncio.StreamWriter) -> str:
    p = writer.get_extra_info("peername")
    return f"{p[0]}:{p[1]}" if p else "?"


async def handle_shell(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, log: HitLog) -> None:
    peer = _peer(writer)
    got = b""
    try:
        writer.write(SHELL_COMMAND)
        await writer.drain()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + SHELL_WAIT
        while len(got) < SHELL_READ and (left := deadline - loop.time()) > 0:
            try:
                chunk = await asyncio.wait_for(reader.read(SHELL_READ - len(got)), left)
            except TimeoutError:
                break
            if not chunk:
                break
            got += chunk
    except ConnectionError:
        pass
    finally:
        writer.close()
    log.write("tcp", event="shell", peer=peer, sent=SHELL_COMMAND.decode(), received=body_fields(got))


def stratum_reply(msg: dict[str, Any]) -> dict[str, Any]:
    mid = msg.get("id")
    method = msg.get("method")
    result: Any
    if method == "mining.subscribe":
        result = [[["mining.notify", "zoo"]], "00000000", 4]
    elif method in ("mining.authorize", "mining.submit", "mining.extranonce.subscribe"):
        result = True
    elif method == "login":  # xmrig / monero stratum
        result = {"id": "zoo", "status": "OK", "job": {"job_id": "zoo-1", "blob": "00" * 76, "target": "ffffffff"}}
    elif method in ("submit", "keepalived"):
        result = {"status": "OK"}
    else:
        return {"id": mid, "result": None, "error": [20, "unknown method", None]}
    return {"id": mid, "result": result, "error": None}


async def handle_stratum(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, log: HitLog) -> None:
    peer = _peer(writer)
    log.write("stratum", event="connect", peer=peer)
    try:
        for _ in range(STRATUM_CALLS):
            line = await asyncio.wait_for(reader.readuntil(b"\n"), STRATUM_IDLE)
            try:
                msg = json.loads(line)
                if not isinstance(msg, dict):
                    raise ValueError("not an object")
            except ValueError:
                log.write("stratum", event="garbage", peer=peer, data=body_fields(line))
                break
            log.write(
                "stratum",
                event="call",
                peer=peer,
                method=clip(str(msg.get("method")), 128),
                params=clip(json.dumps(msg.get("params"), ensure_ascii=True)),
            )
            writer.write(json.dumps(stratum_reply(msg)).encode() + b"\n")
            await writer.drain()
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()

"""A fake `qt mcp` for the SDK's unit tests: the MCP wire protocol, sandboxes in memory."""

import base64
import json
import sys
import threading
import time

argv = sys.argv[1:]
assert "mcp" in argv and "--root" in argv, argv
assert argv[argv.index("--host") + 1] == "box" if "--host" in argv else True, argv
lock = threading.Lock()
boxes = {}  # id -> {path: bytes}
log = []
n = [0]


def out(msg):
    with lock:
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()


def ok(text, structured):
    return {"content": [{"type": "text", "text": text}], "structuredContent": structured}


def err(text):
    return {"content": [{"type": "text", "text": text}], "isError": True}


def new_box(files):
    n[0] += 1
    i = "sb%d" % n[0]
    boxes[i] = dict(files)
    return i


def call(name, a):
    if name == "sandbox_create":
        if a["image"] == "missing":
            return err("sandbox_create: manifest unknown")
        return ok("created", {"id": new_box({}), "image": a["image"]})
    box = boxes.get(a.get("id"))
    if box is None and name != "sandbox_list":
        return err("%s: sandbox %r not found" % (name, a.get("id")))
    if name == "sandbox_exec":
        cmd = a.get("command") or " ".join(a["argv"])
        if cmd.startswith("sleep"):
            time.sleep(float(cmd.split()[1]))
        if cmd == "test":
            code = 0 if box.get("/work/fix.py") == b"good" else 1
            return ok("", {"exit_code": code, "stdout": "", "stderr": "" if code == 0 else "FAILED"})
        return ok("", {"exit_code": 0, "stdout": cmd + "\n", "stderr": "", "stdout_truncated": False})
    if name == "sandbox_write_file":
        data = a["content"].encode() if a.get("encoding") != "base64" else base64.b64decode(a["content"])
        box[a["path"]] = data
        return ok("wrote", {"bytes": len(data)})
    if name == "sandbox_read_file":
        p = a["path"]
        if p in box:
            try:
                return ok("", {"content": box[p].decode(), "encoding": "utf-8"})
            except UnicodeDecodeError:
                return ok("", {"content": base64.b64encode(box[p]).decode(), "encoding": "base64"})
        kids = [{"name": k[len(p) + 1:], "size": len(v), "dir": False} for k, v in box.items() if k.startswith(p + "/")]
        if kids:
            return ok("", {"entries": kids})
        return err("sandbox_read_file: no such file")
    if name == "sandbox_fork":
        return ok("forked", {"ids": [new_box(box) for _ in range(a["count"])]})
    if name == "sandbox_diff":
        other = boxes.get(a.get("against"), {})
        changed = [{"kind": "modified", "path": p} for p in sorted(box) if other.get(p) != box[p]]
        return ok("", {"changes": changed, "only_in_sandbox": [], "only_in_against": []})
    if name == "sandbox_export":
        return err("The human declined the export; nothing was written to the host.")
    if name == "sandbox_destroy":
        del boxes[a["id"]]
        return ok("destroyed", {"id": a["id"]})
    if name == "sandbox_list":
        return ok("", {"sandboxes": [{"id": i} for i in sorted(boxes)]})
    return err("unknown tool")


def handle(m):
    if m["method"] == "initialize":
        assert "elicitation" not in m["params"]["capabilities"], "the SDK must not offer to approve exports"
        r = {"protocolVersion": m["params"]["protocolVersion"], "capabilities": {"tools": {}}, "serverInfo": {"name": "qt", "version": "fake"}}
    elif m["method"] == "tools/list":
        r = {"tools": [{"name": "sandbox_create"}]}
    elif m["method"] == "tools/call":
        r = call(m["params"]["name"], m["params"]["arguments"])
    else:
        out({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32601, "message": "method not found"}})
        return
    out({"jsonrpc": "2.0", "id": m["id"], "result": r})


# Ask the client something once, to check it answers requests it can't serve.
out({"jsonrpc": "2.0", "id": "srv1", "method": "roots/list"})
for line in sys.stdin:
    m = json.loads(line)
    if "method" not in m:
        if m.get("id") == "srv1":
            assert m["error"]["code"] == -32601, m
        continue
    if "id" not in m:
        continue
    threading.Thread(target=handle, args=(m,)).start()

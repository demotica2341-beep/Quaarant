import os
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import quarantine  # noqa: E402

FAKE = [sys.executable, "-I", os.path.join(HERE, "fake_qt.py")]


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.qt = quarantine.Client(FAKE, root=tempfile.mkdtemp(), socket="/tmp/x.sock", host="box")
        self.addCleanup(self.qt.close)

    def test_session(self):
        self.assertEqual(self.qt.server_info["name"], "qt")
        sb = self.qt.create("alpine", isolation="vm")
        r = sb.exec(["echo", "hi"])
        self.assertTrue(r.ok)
        self.assertEqual(r.stdout, "echo hi\n")
        sb.write_file("/work/a.txt", "text")
        sb.write_file("/work/b.bin", b"\xff\x00")
        self.assertEqual(sb.read_file("/work/a.txt"), b"text")
        self.assertEqual(sb.read_file("/work/b.bin"), b"\xff\x00")
        self.assertEqual(sorted(e["name"] for e in sb.list_dir("/work")), ["a.txt", "b.bin"])
        with self.assertRaises(IsADirectoryError):
            sb.read_file("/work")
        kids = sb.fork(3)
        self.assertEqual(len({k.id for k in kids}), 3)
        kids[0].write_file("/work/a.txt", "changed")
        self.assertEqual([c["path"] for c in kids[0].diff(against=sb)["changes"]], ["/work/a.txt"])
        for s in kids + [sb]:
            s.destroy()
        self.assertEqual(self.qt.list(), [])

    def test_errors(self):
        with self.assertRaises(quarantine.QtError) as e:
            self.qt.create("missing")
        self.assertIn("manifest unknown", str(e.exception))
        with self.assertRaises(quarantine.QtError):
            self.qt.sandbox("nope").exec("true")
        with self.assertRaises(quarantine.ExportDeclined):
            self.qt.create("alpine").export("/work", "out")

    def test_copy_in(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "pkg"))
        for p, data in {"setup.py": "x", "pkg/__init__.py": "y"}.items():
            with open(os.path.join(d, p), "w") as f:
                f.write(data)
        sb = self.qt.create("alpine")
        self.assertEqual(sb.copy_in(d, "/work"), 2)
        self.assertEqual(sb.read_file("/work/pkg/__init__.py"), b"y")
        self.assertEqual(sb.read_file("/work/setup.py"), b"x")

    def test_concurrent_calls(self):
        # Calls from several threads run at once (one per fork, say).
        sb = self.qt.create("alpine")
        start = time.monotonic()
        ts = [threading.Thread(target=sb.exec, args=("sleep 0.5",)) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertLess(time.monotonic() - start, 1.5)

    def test_server_exit_fails_pending_calls(self):
        self.qt._proc.kill()
        with self.assertRaises(quarantine.QtError):
            self.qt.create("alpine")


if __name__ == "__main__":
    unittest.main()

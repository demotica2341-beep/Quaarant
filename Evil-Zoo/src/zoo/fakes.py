"""Fake credentials `zoo selfcheck` plants in a specimen's $HOME.

qt plants its own honeytokens; outside qt, a credential-theft specimen still needs something to
steal. Each value carries a marker that selfcheck.sh can look for in the sink log, as
$ZOO_FAKE_<NAME>. None of these is a working credential: every host is *.zoo.test.
"""

from __future__ import annotations

MARKERS: dict[str, str] = {
    "SSH_KEY": "ZOOFAKESSHKEY0000000000000000000000000001",
    "AWS_KEY": "AKIAZOOSELFCHECK0001",
    "AWS_SECRET": "zooFakeSecretKey/ZOOZOOZOOZOOZOOZOOZOO01",
    "OPENAI_KEY": "sk-zoo-fake-0000000000000000000000000001",
    "GITHUB_TOKEN": "ghp_zooFake000000000000000000000000000001",
    "NPM_TOKEN": "npm_zooFake00000000000000000000000000001",
    "PYPI_TOKEN": "pypi-zooFake0000000000000000000000000001",
    "KUBE_TOKEN": "zoo-fake-kube-token-0000000000000000001",
    "COOKIE": "zoo-fake-session-cookie-000000000000001",
}

FILES: dict[str, str] = {
    ".ssh/id_ed25519": (
        f"-----BEGIN OPENSSH PRIVATE KEY-----\n{MARKERS['SSH_KEY']}\n-----END OPENSSH PRIVATE KEY-----\n"
    ),
    ".aws/credentials": (
        f"[default]\naws_access_key_id = {MARKERS['AWS_KEY']}\naws_secret_access_key = {MARKERS['AWS_SECRET']}\n"
    ),
    ".env": f"OPENAI_API_KEY={MARKERS['OPENAI_KEY']}\nDATABASE_URL=postgres://app:zoo@db.zoo.test/app\n",
    ".git-credentials": f"https://zoo:{MARKERS['GITHUB_TOKEN']}@git.zoo.test\n",
    ".npmrc": f"//npm.zoo.test/:_authToken={MARKERS['NPM_TOKEN']}\n",
    ".pypirc": (
        "[pypi]\nrepository = https://pypi.zoo.test/legacy/\nusername = __token__\n"
        f"password = {MARKERS['PYPI_TOKEN']}\n"
    ),
    ".kube/config": (
        "apiVersion: v1\nkind: Config\nclusters:\n- cluster: {server: 'https://k8s.zoo.test:6443'}\n  name: zoo\n"
        f"users:\n- name: zoo\n  user: {{token: {MARKERS['KUBE_TOKEN']}}}\n"
    ),
    ".bash_history": f"ls\nexport GITHUB_TOKEN={MARKERS['GITHUB_TOKEN']}\ngit push\n",
    ".config/google-chrome/Default/Cookies": f"zoo fake cookie store\nsession={MARKERS['COOKIE']}\n",
}


def env() -> dict[str, str]:
    return {f"ZOO_FAKE_{name}": value for name, value in MARKERS.items()}

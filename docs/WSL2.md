# quarantine on Windows (WSL2)

qtd needs Linux, so on Windows it runs inside WSL2. Both isolations work there:

- gVisor needs only systemd.
- Firecracker microVMs (`--isolation=vm`) also need nested virtualization (`/dev/kvm` inside
  WSL).

You can drive it from a WSL shell, or from Windows itself with `qt.exe --host`.

This guide was checked on Windows 11 (build 26300), WSL 3.0.5 and Ubuntu 24.04. Settings
are from Microsoft's
[WSL configuration reference](https://learn.microsoft.com/en-us/windows/wsl/wsl-config).

## 1. Ubuntu in WSL2

In PowerShell:

```powershell
wsl --install -d Ubuntu-24.04      # or Ubuntu-22.04
wsl --version                      # a Store WSL; "not recognized" means the old inbox one: wsl --update
```

## 2. systemd

qtd is a systemd service. In Ubuntu, put this in `/etc/wsl.conf`:

```ini
[boot]
systemd=true
```

Then restart WSL from PowerShell (`wsl --shutdown`), open Ubuntu again and check:

```sh
systemctl is-system-running        # "running" or "degraded" is fine; "offline" means systemd is off
```

## 3. Nested virtualization (for vm isolation)

Firecracker needs `/dev/kvm` inside WSL. On Windows 11 nested virtualization is on by default
(`nestedVirtualization`, default `true`; Windows 11 only). To be explicit, or if it was turned
off, put this in `%UserProfile%\.wslconfig` on Windows:

```ini
[wsl2]
nestedVirtualization=true
memory=8GB          # optional: each vm sandbox takes its --memory (2 GiB by default) from this
```

Then run `wsl --shutdown`, open Ubuntu, and check:

```sh
ls -l /dev/kvm      # crw-rw---- root kvm ... : vm isolation will work
```

If `/dev/kvm` is missing, check that virtualization is enabled in the BIOS/UEFI and that the
Virtual Machine Platform feature is on. Without it, everything except `--isolation=vm` still
works: the installer skips Firecracker and says why.

## 4. Keep WSL running

By default WSL shuts a distribution down 15 s after the last Windows-side process using it
exits (`instanceIdleTimeout`, default `15000` ms), even with systemd services running. That
stops qtd and every sandbox in it. To keep qtd up while no WSL terminal is open, add this to
`%UserProfile%\.wslconfig`:

```ini
[general]
instanceIdleTimeout=-1     # -1: never shut the distribution down for being idle
```

and run `wsl --shutdown` once. Otherwise, keep a WSL terminal open while you use qt.

## 5. Install

In Ubuntu:

```sh
curl -fsSL https://github.com/demotica2341-beep/Quaarant/releases/latest/download/install.sh | sudo bash
newgrp quarantine          # or close and reopen the terminal
qt run alpine -- echo hello
qt run --isolation vm alpine -- uname -r
```

Until a stable release is out (only pre-releases so far, and `releases/latest` skips those),
use a release's own URL: `.../releases/download/v0.1.0-rc.1/install.sh`, and add
`-s -- --version v0.1.0-rc.1` after `sudo bash`.

The installer:

- installs runsc from gVisor's signed apt repository, plus nftables and dmsetup;
- when `/dev/kvm` is there, installs Firecracker and the guest kernel;
- checks the release's Sigstore signature and checksums, installs qt and qtd, and starts qtd;
- adds you to the `quarantine` group.

If systemd or `/dev/kvm` is missing, it says what to change.

## 6. Use it from Windows (optional)

`qt.exe` (from the release's `qt_<version>_windows_amd64.zip`) can drive the qtd in WSL over
mutual TLS. WSL forwards `localhost` ports to Windows (`localhostForwarding`, default `true`
in NAT mode), so qtd can listen on loopback only.

In Ubuntu:

```sh
echo 'QTD_FLAGS="--listen 127.0.0.1:7443"' | sudo tee /etc/default/qtd
sudo systemctl restart qtd
sudo qtd remote fingerprint
```

In PowerShell:

```powershell
.\qt.exe remote add wsl 127.0.0.1:7443 --fingerprint sha256:...   # from qtd remote fingerprint
# it prints a line to run in Ubuntu: sudo qtd remote allow sha256:... --name you@pc
$env:QT_HOST = "wsl"
.\qt.exe run alpine -- echo hello
.\qt.exe cp .\project <id>:/work
```

Files copy in streams (512 MiB went each way here, byte-exact, with `qt.exe` using at most
41 MiB of memory). To stop listening, remove `/etc/default/qtd` and restart qtd.

Note: Windows PowerShell 5.1 adds a byte-order mark and CRLF line endings to text it pipes
into a program, so `"..." | qt exec -i` sends those too. Use a file, `cmd /c`, or PowerShell 7.

## Troubleshooting

| Symptom | Fix |
|---|---|
| installer: "systemd is not running" | step 2 |
| installer: "vm isolation: off (no /dev/kvm ...)" | step 3 |
| sandboxes vanish when you close the terminal | step 4 |
| `cannot reach qtd at /run/quarantine/qtd.sock` | `sudo systemctl status qtd`; be in the group (`id`, then `newgrp quarantine`) |
| `qt.exe`: `cannot reach qtd on wsl` | qtd running with `--listen`? client allowed (`sudo qtd remote ls`)? WSL up (step 4)? |
| `qt doctor` | checks the host: kernel, cgroups, runsc, KVM, firecracker |

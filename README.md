# boxscan

Enumeration-only recon tool. Templates and one-liners ship in this repo.

No exploits, no password sprays, no `nmap --script vuln`.

```text
boxscan.py        # scanner
lookat.py         # Look at hints after a scan
commands.yaml     # one-liners that actually run
templates/ports/  # headings that pick those one-liners
templates/box/    # blank notes if the box folder is empty
install.sh        # puts `boxscan` on PATH
```

---

## First-time setup (once)

```bash
git clone git@github.com:PassTh3H4sh/boxscan.git ~/boxscan
cd ~/boxscan
chmod +x install.sh boxscan.py
./install.sh
```

If the command is missing:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
```

```bash
sudo apt install python3-yaml
```

Keep `boxscan.py`, `lookat.py`, `commands.yaml`, and `templates/` together.

```bash
boxscan -h
```

---

## Each use (every target)

```bash
mkdir -p ~/boxes/<name>
cd ~/boxes/<name>
boxscan -t TARGET
```

Current directory is the box folder.

```bash
boxscan -t TARGET --dry-run
boxscan -t TARGET --skip-udp-rest
boxscan -t TARGET --skip-udp
boxscan -t TARGET --no-hints
boxscan -t TARGET --nmap-append "-T4"
```

`--repo` points at a different `templates/` tree. Default is `templates/` next to the script.

### What you get

```text
nmap
nmap_udp_top100
nmap_udp_rest
General-Info.md
External/<port>-<svc>.md
scans/
Exploit.md
```

**Look at** is automatic. `--no-hints` turns it off.

Edit tools in `templates/ports/` and `commands.yaml`.

---

## After a pull

```bash
cd ~/boxscan && git pull
rm -f ~/.local/bin/oscp-scan /usr/local/bin/oscp-scan
./install.sh
```

---

## Scope

Authorized labs / exam targets only.

# boxscan

Enumeration-only recon tool. Templates and one-liners ship in this repo.

No exploits, no password sprays, no `nmap --script vuln`.

```text
boxscan.py        # scanner
ui.py             # color HUD, stages, percent bar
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

Keep `boxscan.py`, `ui.py`, `lookat.py`, `commands.yaml`, and `templates/` together.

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
boxscan -t TARGET --plain
```

`--plain` turns off color, the banner, and the live percent bar.

`--repo` points at a different `templates/` tree. Default is `templates/` next to the script.

### HUD

While a scan is running you get:

- a color banner with target / box dir / mode
- boxed **STAGE n/6** headers (`init` → `TCP sweep` → `UDP top 100` → `UDP remaining` → `parse results` → `service enum`)
- a pinned percent bar that also shows the current command
- nmap `About x% done` / `ETC` lines folded into that bar
- green **OPEN** hits when nmap discovers a port
- `[RUN]` / `[ok]` / `[fail]` / `[skip]` per one-liner so you know which tool is live

Redirected output or `NO_COLOR=1` falls back to plain text. `FORCE_COLOR=1` keeps ANSI in pipes.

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

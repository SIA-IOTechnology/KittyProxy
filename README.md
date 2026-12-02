# KittyProxy

**Tech detected. Module suggested. Run it solo or with your team.**

KittyProxy is the HTTP/HTTPS proxy UI extension for [KittySploit](https://github.com/SIA-IOTechnology/Kittysploit-framework). Browser traffic lands in a clear UI, the stack behind the page is recognized, and framework modules line up on their own. Launch one in a click—or run together with AI built into the session.

<p align="center">
  <img src="docs/screenshots/suggestions.png" alt="KittyProxy detects WordPress, nginx, and PHP, then suggests matching KittySploit modules with an Execute button" width="100%">
</p>

Real UI. Example traffic on `shop.example`.

## Why it matters

- **The stack shows up for you.** WordPress, nginx, PHP, React—versions appear, and matching modules show up below, ranked by priority.
- **One click to run.** The target is prefilled from the captured request. A terminal shows what the module finds.
- **Shared sessions.** Everyone sees the same flows; chat stays in sync; an invite code is enough.
- **AI on the traffic.** A local model (Ollama, LM Studio) summarizes the page, highlights interesting parameters, and suggests next steps.

## At a glance

### Detect tech, get module suggestions

Open a request. The **Tech** tab lists what was seen, versions, then KittySploit modules that fit. Each suggestion has a score, reasons, and a button to run it on that URL.

### Run modules, read results live

The module opens already configured. The URL comes from captured traffic. **Run** starts execution; output stays in the terminal, run after run.

<p align="center">
  <img src="docs/screenshots/modules.png" alt="WordPress scanner module running in KittyProxy with target URL filled and results in the terminal" width="100%">
</p>

### Collaboration, chat, and AI

Create a session, share the code, and traffic flows between participants. The AI assistant (local or cloud) reads a request: summary, tech stack, attack ideas, and next steps—with chat on the side.

<p align="center">
  <img src="docs/screenshots/collab.png" alt="KittyProxy collaboration session with three participants, local AI assistant, and chat" width="100%">
</p>

AI works on traffic you have already captured. It helps you decide what to try next—it is not a compliance certificate.

## Install via KittySploit

KittyProxy is **not a standalone app**. You install it from the [KittySploit](https://github.com/SIA-IOTechnology/Kittysploit-framework) marketplace as a **UI extension**—same console where you run modules, workspaces, and collaboration.

**1. Install [KittySploit](https://github.com/SIA-IOTechnology/Kittysploit-framework)** (if you do not have it yet):

```bash
git clone https://github.com/SIA-IOTechnology/Kittysploit-framework.git
cd Kittysploit-framework
./install/install.sh
python3 kittyconsole.py
```

**2. Install KittyProxy from the framework shell:**

```bash
kittysploit> market install kittyproxy
```

That drops the extension under `extensions/kittyproxy/latest/` and creates **`launch_kittyproxy.py`** at the framework root (generated file).

**3. Start the proxy UI** (from the KittySploit root):

```bash
python launch_kittyproxy.py
```

Or from this repo during development:

```bash
kittysploit> market install /path/to/KittyProxy
```

**4. Use it**

1. Point your browser at **`127.0.0.1:8080`** (proxy).
2. Install the local CA certificate when prompted (required for HTTPS).
3. Open the web UI at **`http://127.0.0.1:8443`**.

Requires KittySploit **≥ 1.0.0** (`kittysploit_min` in `extension.toml`). If the framework root is not auto-detected, set `KITTYSPLOIT_HOME` to your KittySploit install directory.

Without a marketplace install, the framework `proxy` command will prompt you to run `market install kittyproxy`.

For local AI, run a model on your machine—for example with Ollama:

```toml
[AI]
enabled = true
base_url = "http://127.0.0.1:11434"
model = "llama3.2"
```

| Option | Default | Description |
|--------|---------|-------------|
| `--proxy-port` | `8080` | Proxy listen port |
| `--api-port` | `8443` | Web UI / API port |
| `--api-host` | `127.0.0.1` | API bind address |
| `-v` | off | Verbose logging |

## In the UI

- **Module suggestions** when tech is detected
- **Run KittySploit modules** with live terminal output
- **Collaboration**—shared session, flows, chat, browser mirror
- **AI assistant** (local or cloud) in the session
- Intercept, replay, intruder, API tester, fuzzing, JWT
- Plugins, PCAP import, workspaces

## Development

Application code lives under `src/kittyproxy/`. Entry point: `src/main.py`.

To add an interception plugin, start from `src/kittyproxy/plugins/template.py`.

MIT License—see [LICENSE](LICENSE).
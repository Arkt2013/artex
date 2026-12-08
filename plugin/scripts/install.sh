#!/usr/bin/env bash
# Installs the ARTEX MCP plugin for local agents: builds the artex-mcp binary and
# merges the MCP server entry into each selected agent's config (with a backup).
#
#   plugin/scripts/install.sh --agent opencode
#   plugin/scripts/install.sh --agent cursor,gemini --data ~/.artex
#   plugin/scripts/install.sh --all --no-build
#
# Nothing is sent to a target and no proxy is started by this script.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
PLUGIN_DIR="$ROOT/plugin"
BIN="$PLUGIN_DIR/bin/artex-mcp"
DATA_DIR="${ARTEX_DATA_DIR:-$HOME/.artex}"
PROXY="${ARTEX_MCP_PROXY:-}"
SERVER_NAME="${ARTEX_MCP_NAME:-artex}"
AGENTS=""
BUILD=1
SKILLS=0
REPLAY=0

usage() {
  cat <<EOF
usage: $0 [options]

Options:
  --agent <list>   comma-separated: opencode, antigravity, cursor, gemini, claude, codex
                   (opencode & antigravity install unified plugin bundles: MCP + skills)
  --all            every agent whose config directory exists
  --data <dir>     plugin data dir (default: \$ARTEX_DATA_DIR or ~/.artex)
  --proxy <addr>   recording proxy address handed to the server (default: empty / 0-port)
  --name <name>    MCP/plugin name in the configs (default: artex)
  --no-build       use the existing $BIN instead of building it
  --skills         link bundled skills for agents without unified plugin bundles (cursor)
  --enable-replay  expose request_send: one request per call behind three gates
                   (hard rules, agent self-check, explicit human approval)
  -h, --help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --agent) AGENTS="$2"; shift 2 ;;
    --all) AGENTS="all"; shift ;;
    --data) DATA_DIR="$2"; shift 2 ;;
    --proxy) PROXY="$2"; shift 2 ;;
    --name) SERVER_NAME="$2"; shift 2 ;;
    --no-build) BUILD=0; shift ;;
    --skills) SKILLS=1; shift ;;
    --enable-replay) REPLAY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

command -v python3 >/dev/null 2>&1 || die "python3 is required to merge JSON configs"

if [ "$BUILD" = 1 ]; then
  command -v go >/dev/null 2>&1 || die "Go 1.26+ is required to build (or pass --no-build with a prebuilt binary)"
  info "building $BIN"
  mkdir -p "$PLUGIN_DIR/bin"
  ( cd "$ROOT" && go build -trimpath -ldflags "-s -w" -o "$BIN" ./cmd/artex-mcp )
  ok "built $BIN"
fi
[ -x "$BIN" ] || die "binary not found: $BIN (run without --no-build or build it first)"
mkdir -p "$DATA_DIR"

# merge_json <file> <mode> : mode is one of opencode|cursor|gemini|claude
merge_json() {
  local file="$1" mode="$2"
  if [ -f "$file" ]; then
    cp "$file" "$file.bak.$(date +%s)"
    info "backed up $file"
  else
    mkdir -p "$(dirname "$file")"
  fi
  python3 - "$file" "$mode" "$SERVER_NAME" "$BIN" "$DATA_DIR" "$PROXY" "$PLUGIN_DIR/opencode" "$REPLAY" <<'PY'
import json, os, sys
path, mode, name, binary, data, proxy, opencode_plugin_dir, replay = sys.argv[1:9]
cfg = {}
if os.path.exists(path) and os.path.getsize(path) > 0:
    with open(path) as f:
        cfg = json.load(f)
args = ["serve", "--data", data, f"--proxy={proxy}"]
if replay == "1":
    args.append("--enable-replay")
entry_stdio = {"command": binary, "args": args}
if mode == "opencode":
    # Remove legacy standalone mcp.servers.<name> entry; unified plugin owns MCP + skills.
    if isinstance(cfg.get("mcp"), dict) and isinstance(cfg["mcp"].get("servers"), dict):
        cfg["mcp"]["servers"].pop(name, None)
    plugin_uri = f"file://{opencode_plugin_dir}"
    default_data = os.path.join(os.path.expanduser("~"), ".artex")
    plugins = cfg.get("plugins")
    if not isinstance(plugins, list):
        plugins = []
    # Deduplicate any previous entry for this plugin directory
    cleaned = []
    for item in plugins:
        if isinstance(item, str) and item in (plugin_uri, opencode_plugin_dir):
            continue
        if isinstance(item, dict) and item.get("package") in (plugin_uri, opencode_plugin_dir):
            continue
        cleaned.append(item)
    opts = {}
    if data != default_data:
        opts["dataDir"] = data
    if proxy != "":
        opts["proxy"] = proxy
    if name != "artex":
        opts["serverName"] = name
    if replay == "1":
        opts["replay"] = True
    if opts:
        cleaned.append({"package": plugin_uri, "options": opts})
    else:
        cleaned.append(plugin_uri)
    cfg["plugins"] = cleaned
else:
    cfg.setdefault("mcpServers", {})[name] = entry_stdio
with open(path, "w") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PY
  ok "configured $file"
}

install_antigravity() {
  local dest="$HOME/.gemini/config/plugins/$SERVER_NAME"
  mkdir -p "$dest/skills" "$dest/rules"
  python3 - "$dest" "$SERVER_NAME" "$BIN" "$DATA_DIR" "$PROXY" "$REPLAY" <<'PY'
import json, os, sys
dest, name, binary, data, proxy, replay = sys.argv[1:7]
manifest = {
    "name": name,
    "displayName": "ARTEX Security Research",
    "version": "0.2.0",
    "description": "面向授权 SRC 工作的本地被动安全研究与合规流量分析插件（16 个 MCP 工具 + 9 个内置技能 + 常驻法律合规红线规则），严格禁止自动化探测/改数据/越界/深入利用，所有风险动作强制人工审核。",
    "homepage": "https://github.com/wyf-yfw/ARTEX",
    "repository": "https://github.com/wyf-yfw/ARTEX",
    "suggestedPrompts": [
        "检查 ARTEX 代理与数据目录状态，并初始化一个新的 SRC 项目工作区",
        "校验当前目标域名是否在授权 Scope 内，并从已录制流量中同步资产与接口清单",
        "基于已绑定真实抓包证据的漏洞记录，导出脱敏后的 SRC 报告草稿",
    ],
}
with open(os.path.join(dest, "plugin.json"), "w") as f:
    json.dump(manifest, f, indent=2, ensure_ascii=False)
    f.write("\n")
args = ["serve", "--data", data, f"--proxy={proxy}"]
if replay == "1":
    args.append("--enable-replay")
mcp_cfg = {
    "mcpServers": {
        name: {
            "command": binary,
            "args": args,
        }
    }
}
with open(os.path.join(dest, "mcp_config.json"), "w") as f:
    json.dump(mcp_cfg, f, indent=2)
    f.write("\n")
PY
  [ -f "$PLUGIN_DIR/README.md" ] && cp "$PLUGIN_DIR/README.md" "$dest/README.md"
  if [ -f "$PLUGIN_DIR/rules/AGENTS.md" ]; then
    cp "$PLUGIN_DIR/rules/AGENTS.md" "$dest/rules/AGENTS.md"
    ok "installed always-on safety rules to $dest/rules/AGENTS.md"
  fi
  install_skills "$dest/skills"
  ok "installed Antigravity unified plugin at $dest"
}

install_codex() {
  local file="$HOME/.codex/config.toml"
  mkdir -p "$(dirname "$file")"
  if [ -f "$file" ] && grep -q "^\[mcp_servers\.$SERVER_NAME\]" "$file"; then
    ok "$file already has [$SERVER_NAME]"
    return
  fi
  [ -f "$file" ] && cp "$file" "$file.bak.$(date +%s)"
  cat >> "$file" <<EOF

[mcp_servers.$SERVER_NAME]
command = "$BIN"
args = ["serve", "--data", "$DATA_DIR", "--proxy=$PROXY"]
EOF
  ok "configured $file"
}

want() {
  case ",$AGENTS," in
    *,all,*) return 0 ;;
    *",$1,"*) return 0 ;;
  esac
  return 1
}

# install_skills <dest> symlinks every bundled core skill (never clobbers a
# real directory the user owns).
install_skills() {
  local dest="$1" n=0 d id
  mkdir -p "$dest"
  for d in "$PLUGIN_DIR"/skills/*/; do
    [ -f "$d/SKILL.md" ] || continue
    id=$(basename "$d")
    if [ -e "$dest/$id" ] && [ ! -L "$dest/$id" ]; then
      warn "skill $id already exists at $dest/$id; skipping"
      continue
    fi
    ln -sfn "${d%/}" "$dest/$id"
    n=$((n + 1))
  done
  ok "linked $n skills into $dest"
}

[ -n "$AGENTS" ] || { usage; die "no agent selected"; }

if want opencode && [ -d "$HOME/.config/opencode" ]; then
  merge_json "$HOME/.config/opencode/opencode.json" opencode
  # Clean legacy standalone symlinks if present (plugin owns skills now)
  for d in "$PLUGIN_DIR"/skills/*/; do
    [ -f "$d/SKILL.md" ] || continue
    id=$(basename "$d")
    [ -L "$HOME/.config/opencode/skills/$id" ] && rm -f "$HOME/.config/opencode/skills/$id"
  done
fi
if want antigravity && [ -d "$HOME/.gemini/config" ]; then
  install_antigravity
fi
if want cursor && [ -d "$HOME/.cursor" ]; then
  merge_json "$HOME/.cursor/mcp.json" cursor
fi
if want gemini && [ -d "$HOME/.gemini" ]; then
  merge_json "$HOME/.gemini/settings.json" gemini
fi
if want claude && [ -d "$HOME/.claude" ]; then
  merge_json "$HOME/.claude/mcp.json" claude
fi
if want codex && [ -d "$HOME/.codex" ]; then
  install_codex
fi

if [ "$SKILLS" = 1 ]; then
  if want cursor && [ -d "$HOME/.cursor" ]; then
    install_skills "$HOME/.cursor/skills"
  fi
fi

cat <<EOF

$(ok "ARTEX MCP plugin installed")
  binary : $BIN
  data   : $DATA_DIR
  proxy  : $PROXY
  skills : $PLUGIN_DIR/skills

Next:
  1. Restart your agent so it reloads its MCP servers.
  2. Start the recording proxy once: $BIN proxy   (or let each agent session start it)
  3. Trust the CA in the browser: $BIN ca
  4. Point the browser proxy at $PROXY and browse the target.
EOF

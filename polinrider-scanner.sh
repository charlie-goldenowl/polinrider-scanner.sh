#!/usr/bin/env bash
# ============================================================
# polinrider-scanner.sh  v2.0
# Scans local git repositories for PolinRider malware —
# a DPRK/Lazarus supply-chain campaign (2026-03-07) that
# infected 675+ GitHub repos via compromised npm packages.
#
# References:
#   opensourcemalware.com/blog/polinrider-attack
#   github.com/charlie-goldenowl/polinrider-scanner.sh
#
# Compat: bash 3.2+ (macOS), bash 4+ (Linux)
# ============================================================

set -uo pipefail

VERSION="2.0"

# ── Flags ────────────────────────────────────────────────────
VERBOSE=0
SCAN_ALL_JS=0
SCAN_HOST=1
SCAN_DIR=""

# ── Colors (auto-disabled when not a TTY) ───────────────────
RED=""; GREEN=""; YELLOW=""; CYAN=""; BOLD=""; DIM=""; RESET=""
if [ -t 1 ]; then
  RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
  CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; RESET='\033[0m'
fi

# ── Counters ─────────────────────────────────────────────────
TOTAL_REPOS=0
INFECTED_REPOS=0
WARNING_REPOS=0
FINDINGS_FILE=$(mktemp /tmp/polinrider_findings.XXXXXX)
WARNINGS_FILE=$(mktemp /tmp/polinrider_warnings.XXXXXX)
cleanup() { rm -f "$FINDINGS_FILE" "$WARNINGS_FILE"; }
trap cleanup EXIT

# ============================================================
# IOC DEFINITIONS
# ============================================================

# JavaScript payload signatures (YARA rule from opensourcemalware.com)
SIG_PRIMARY='("rmcej%otb%",2857687)'
SIG_SEED1="2857687"
SIG_SEED2="2667686"
SIG_GLOBAL="global\['!'\]"
SIG_VARNAME="_\$_1e42"

# Batch/orchestrator files
BAT_PROPAGATOR="temp_auto_push.bat"
BAT_ORCHESTRATOR="config.bat"

# Malicious npm packages (published by attacker)
MALICIOUS_NPM_PKGS="tailwind-mainanimation tailwind-autoanimation"

# Blockchain C2 addresses (TRON primary/secondary)
TRON_C2_1="TMfKQEd7TJJa5xNZJZ2Lep838vrzrs7mAP"
TRON_C2_2="TXfxHUet9pJVU1BgVkBAbrES4YUc1nGzcG"

# Aptos C2 transaction hashes (prefix is enough to match)
APTOS_C2_1="0xbe037400670fbf1c32364f762975908dc43eeb3"
APTOS_C2_2="0x3f0e5781d0855fb460661ac63257376db1941b2b"

# XOR decryption keys baked into the payload
XOR_KEY_1='2[gWfGj;<:-93Z^C'
XOR_KEY_2='m6:tTh^D)cBz?NM]'

# Blockchain API domains used by the payload at runtime
BLOCKCHAIN_DOMAINS="api.trongrid.io fullnode.mainnet.aptoslabs.com bsc-dataseed.binance.org bsc-rpc.publicnode.com"

# Config files targeted by PolinRider (ordered by infection frequency)
CONFIG_FILES="
postcss.config.mjs
postcss.config.js
tailwind.config.js
tailwind.config.ts
eslint.config.mjs
eslint.config.js
next.config.mjs
next.config.ts
next.config.js
babel.config.js
babel.config.mjs
jest.config.js
jest.config.mjs
vite.config.js
vite.config.ts
webpack.config.js
App.js
app.js
src/index.js
index.js
"

# ============================================================
# HELPERS
# ============================================================

banner() {
  printf "\n"
  printf "${BOLD}${CYAN}╔══════════════════════════════════════════════════════════════╗\n${RESET}"
  printf "${BOLD}${CYAN}║           POLINRIDER MALWARE SCANNER  v%-6s              ║\n${RESET}" "$VERSION"
  printf "${BOLD}${CYAN}║       DPRK/Lazarus supply-chain campaign — 2026-03-07        ║\n${RESET}"
  printf "${BOLD}${CYAN}╚══════════════════════════════════════════════════════════════╝\n${RESET}"
  printf "\n"
}

section() {
  printf "\n${BOLD}${CYAN}▶ %s${RESET}\n" "$1"
  printf "${DIM}────────────────────────────────────────────────────────────────${RESET}\n"
}

emit_critical() {
  printf "  ${RED}[CRITICAL]${RESET} %s\n" "$1"
  echo "$1" >> "$FINDINGS_FILE"
}

emit_warning() {
  printf "  ${YELLOW}[WARNING] ${RESET} %s\n" "$1"
  echo "$1" >> "$WARNINGS_FILE"
}

emit_ok() {
  printf "  ${GREEN}[OK]      ${RESET} %s\n" "$1"
}

emit_info() {
  printf "  ${DIM}[INFO]     %s${RESET}\n" "$1"
}

log_verbose() {
  [ "$VERBOSE" -eq 1 ] && printf "  ${DIM}[verbose]  %s${RESET}\n" "$1"
}

usage() {
  printf "Usage: %s [options] [directory]\n\n" "$0"
  printf "Scans git repositories for PolinRider (DPRK) malware artifacts.\n\n"
  printf "Options:\n"
  printf "  --verbose         Show per-file detail\n"
  printf "  --all-js          Also scan all .js/.mjs/.ts files (slower)\n"
  printf "  --no-host-check   Skip VS Code extension and process checks\n"
  printf "  --help            Show this help\n\n"
  printf "Examples:\n"
  printf "  %s .                         # scan current directory\n" "$0"
  printf "  %s ~/projects                # scan all repos under a folder\n" "$0"
  printf "  %s --verbose ~/projects      # verbose output\n" "$0"
  printf "  %s --all-js .                # include all JS/TS files\n" "$0"
  exit 1
}

# ============================================================
# SIGNATURE CHECK  (returns 0 if any sig found, sets $sig_label)
# ============================================================
sig_label=""
check_signatures() {
  local file="$1"
  sig_label=""

  if grep -qF "$SIG_PRIMARY" "$file" 2>/dev/null; then
    sig_label="primary sig (rmcej%otb% + seed 2857687)"; return 0
  fi
  if grep -qF "$SIG_VARNAME" "$file" 2>/dev/null && \
     grep -qF "$SIG_SEED2"   "$file" 2>/dev/null; then
    sig_label="variant sig (_\$_1e42 + seed 2667686)"; return 0
  fi
  if grep -qE "$SIG_GLOBAL" "$file" 2>/dev/null && \
     grep -qF "$SIG_SEED1"  "$file" 2>/dev/null; then
    sig_label="secondary sig (global['!'] + seed 2857687)"; return 0
  fi
  if grep -qF "$XOR_KEY_1" "$file" 2>/dev/null || \
     grep -qF "$XOR_KEY_2" "$file" 2>/dev/null; then
    sig_label="XOR decryption key present"; return 0
  fi
  if grep -qF "$TRON_C2_1" "$file" 2>/dev/null || \
     grep -qF "$TRON_C2_2" "$file" 2>/dev/null; then
    sig_label="TRON C2 address hardcoded"; return 0
  fi
  return 1
}

# ============================================================
# 1. SCAN CONFIG FILES
# ============================================================
scan_config_files() {
  local repo="$1"
  local found=0

  for cfg in $CONFIG_FILES; do
    local fp="${repo}/${cfg}"
    [ -f "$fp" ] || continue
    log_verbose "checking $cfg"
    if check_signatures "$fp"; then
      emit_critical "${repo##*/}/$cfg — payload injected ($sig_label)"
      found=$((found + 1))
    fi
  done

  return $found
}

# ============================================================
# 2. SCAN ALL JS/TS/MJS (optional --all-js)
# ============================================================
scan_all_js_files() {
  local repo="$1"
  local found=0

  while IFS= read -r f; do
    local rel="${f#${repo}/}"
    case "$rel" in node_modules/*|.git/*|dist/*|build/*) continue ;; esac
    log_verbose "checking $rel"
    if check_signatures "$f"; then
      emit_critical "${repo##*/}/$rel — payload injected ($sig_label)"
      found=$((found + 1))
    fi
  done < <(find "$repo" \( -name "*.js" -o -name "*.mjs" -o -name "*.cjs" -o -name "*.ts" \) \
    -not -path "*/node_modules/*" -not -path "*/.git/*" \
    -not -path "*/dist/*" -not -path "*/build/*" \
    -type f 2>/dev/null)

  return 0
}

# ============================================================
# 3. BAT FILES & .GITIGNORE
# ============================================================
scan_bat_artifacts() {
  local repo="$1"
  local found=0

  if [ -f "${repo}/${BAT_PROPAGATOR}" ]; then
    emit_critical "${repo##*/}/${BAT_PROPAGATOR} — git history falsification script found"
    found=$((found + 1))
  fi

  if [ -f "${repo}/${BAT_ORCHESTRATOR}" ]; then
    emit_critical "${repo##*/}/${BAT_ORCHESTRATOR} — hidden orchestrator found"
    found=$((found + 1))
  fi

  if [ -f "${repo}/.gitignore" ] && grep -qxF "config.bat" "${repo}/.gitignore" 2>/dev/null; then
    emit_critical "${repo##*/}/.gitignore — config.bat entry injected (covers attacker tracks)"
    found=$((found + 1))
  fi

  return $found
}

# ============================================================
# 4. MALICIOUS npm PACKAGES IN node_modules / package.json
# ============================================================
scan_npm_packages() {
  local repo="$1"
  local found=0

  for pkg in $MALICIOUS_NPM_PKGS; do
    if [ -d "${repo}/node_modules/${pkg}" ]; then
      emit_critical "${repo##*/}/node_modules/${pkg} — MALICIOUS npm package installed"
      found=$((found + 1))
    fi
    for pjson in "${repo}/package.json" "${repo}/package-lock.json"; do
      [ -f "$pjson" ] || continue
      if grep -qF "\"${pkg}\"" "$pjson" 2>/dev/null; then
        emit_critical "${repo##*/}/${pjson##*/} — references malicious package: $pkg"
        found=$((found + 1))
      fi
    done
  done

  return $found
}

# ============================================================
# 5. BLOCKCHAIN / C2 IOC IN SOURCE
# ============================================================
scan_blockchain_iocs() {
  local repo="$1"
  local found=0

  for addr in "$TRON_C2_1" "$TRON_C2_2" "$APTOS_C2_1" "$APTOS_C2_2"; do
    local hits
    hits=$(grep -rl "$addr" "$repo" \
      --include="*.js" --include="*.mjs" --include="*.ts" --include="*.json" \
      --exclude-dir=node_modules --exclude-dir=.git 2>/dev/null || true)
    if [ -n "$hits" ]; then
      while IFS= read -r f; do
        emit_critical "${repo##*/}/${f#${repo}/} — blockchain C2 address: $addr"
        found=$((found + 1))
      done <<< "$hits"
    fi
  done

  for domain in $BLOCKCHAIN_DOMAINS; do
    local hits
    hits=$(grep -rl "$domain" "$repo" \
      --include="*.js" --include="*.mjs" --include="*.ts" \
      --exclude-dir=node_modules --exclude-dir=.git 2>/dev/null || true)
    if [ -n "$hits" ]; then
      while IFS= read -r f; do
        emit_warning "${repo##*/}/${f#${repo}/} — blockchain API domain in source: $domain"
        found=$((found + 1))
      done <<< "$hits"
    fi
  done

  return 0
}

# ============================================================
# 6. GIT HISTORY TAMPER DETECTION
# ============================================================
scan_git_history() {
  local repo="$1"
  local has_other_findings="$2"

  [ -d "${repo}/.git" ] || return 0

  # Detect amended commits that touched config files
  local tampered
  tampered=$(git -C "$repo" log --all --pretty=format:"%H %s" 2>/dev/null | \
    while read -r hash msg; do
      # Check if commit amended a config file via reflog
      if git -C "$repo" show --name-only "$hash" 2>/dev/null | \
         grep -qE "(postcss|tailwind|eslint|next|babel|jest|App|vite|webpack)\.(config\.)?(mjs|js|ts)$"; then
        echo "$hash $msg"
      fi
    done 2>/dev/null | head -5 || true)

  # Reflog: amended commits are a strong signal when combined with other findings
  if git -C "$repo" reflog 2>/dev/null | grep -qF "amend"; then
    if [ "$has_other_findings" -gt 0 ]; then
      emit_critical "${repo##*/} git reflog — amended commit found (consistent with temp_auto_push.bat timestamp trick)"
    else
      emit_warning "${repo##*/} git reflog — amended commit found (investigate if combined with other IOCs)"
    fi
  fi

  # Check for commits authored as the known attacker ghost identity
  local ghost_commits
  ghost_commits=$(git -C "$repo" log --all --format="%ae %s" 2>/dev/null | \
    grep -iE "(polinrider|voicproducoes|attacker)" | head -3 || true)
  if [ -n "$ghost_commits" ]; then
    emit_critical "${repo##*/} — suspicious commit author found in history"
  fi
}

# ============================================================
# 7. HOST-LEVEL CHECKS (VS Code extensions + processes)
# ============================================================
scan_host() {
  section "Host-level checks"

  # VS Code extensions
  local ext_dirs=(
    "${HOME}/.vscode/extensions"
    "${HOME}/.vscode-server/extensions"
    "${HOME}/Library/Application Support/Code/User/extensions"
  )
  local found_ext=0
  for ext_dir in "${ext_dirs[@]}"; do
    [ -d "$ext_dir" ] || continue
    for pkg in $MALICIOUS_NPM_PKGS; do
      local hits
      hits=$(find "$ext_dir" -name "package.json" -exec grep -l "\"$pkg\"" {} \; 2>/dev/null || true)
      if [ -n "$hits" ]; then
        emit_critical "VS Code extension references malicious package $pkg: $hits"
        found_ext=$((found_ext + 1))
      fi
    done
    # Check for suspicious extension names
    local suspicious
    suspicious=$(ls "$ext_dir" 2>/dev/null | grep -iE "(tailwind-main|tailwind-auto)" || true)
    if [ -n "$suspicious" ]; then
      emit_critical "Suspicious VS Code extension: $suspicious"
      found_ext=$((found_ext + 1))
    fi
  done
  [ "$found_ext" -eq 0 ] && emit_ok "No suspicious VS Code extensions found"

  # npm global packages
  local global_pkgs
  global_pkgs=$(npm list -g --depth=0 2>/dev/null || true)
  for pkg in $MALICIOUS_NPM_PKGS; do
    if echo "$global_pkgs" | grep -qF "$pkg"; then
      emit_critical "Malicious npm global package installed: $pkg"
    fi
  done
  [ -z "$(echo "$global_pkgs" | grep -F "$MALICIOUS_NPM_PKGS" 2>/dev/null || true)" ] && \
    emit_ok "No malicious npm global packages"

  # Detached node processes spawned by the payload
  if pgrep -x node >/dev/null 2>&1; then
    local suspicious_procs
    suspicious_procs=$(ps aux 2>/dev/null | grep "node -e" | grep -v grep || true)
    if [ -n "$suspicious_procs" ]; then
      emit_critical "Suspicious detached 'node -e' process running (worm persistence pattern)"
      emit_info "$suspicious_procs"
    else
      emit_ok "No suspicious detached node processes"
    fi
  else
    emit_ok "No node processes running"
  fi

  # .npmrc for attacker tokens
  if [ -f "${HOME}/.npmrc" ]; then
    if grep -qiE "(IfYouRevoke|tailwind-main|tailwind-auto|polinrider)" "${HOME}/.npmrc" 2>/dev/null; then
      emit_critical "~/.npmrc contains suspicious token or package reference"
    else
      emit_ok "~/.npmrc looks clean"
    fi
  fi
}

# ============================================================
# SCAN A SINGLE REPO
# ============================================================
scan_repo() {
  local repo="$1"
  local repo_name
  repo_name=$(basename "$repo")
  local prior_critical
  prior_critical=$(wc -l < "$FINDINGS_FILE" 2>/dev/null || echo 0)
  prior_critical="${prior_critical// /}"

  log_verbose "── repo: $repo"

  local cfg_findings=0 bat_findings=0 npm_findings=0

  scan_config_files  "$repo"; cfg_findings=$?
  [ "$SCAN_ALL_JS" -eq 1 ] && scan_all_js_files "$repo"
  scan_bat_artifacts "$repo"; bat_findings=$?
  scan_npm_packages  "$repo"; npm_findings=$?
  scan_blockchain_iocs "$repo"
  local combined=$((cfg_findings + bat_findings + npm_findings))
  scan_git_history   "$repo" "$combined"

  local new_critical
  new_critical=$(wc -l < "$FINDINGS_FILE" 2>/dev/null || echo 0)
  new_critical="${new_critical// /}"
  local repo_findings=$((new_critical - prior_critical))

  if [ "$repo_findings" -gt 0 ]; then
    INFECTED_REPOS=$((INFECTED_REPOS + 1))
    printf "\n  ${RED}${BOLD}[INFECTED]${RESET} %s  (%d finding(s))\n" "$repo" "$repo_findings"
  else
    log_verbose "CLEAN: $repo_name"
  fi
}

# ============================================================
# PARSE ARGS
# ============================================================
while [ $# -gt 0 ]; do
  case "$1" in
    --verbose)       VERBOSE=1;       shift ;;
    --all-js)        SCAN_ALL_JS=1;   shift ;;
    --no-host-check) SCAN_HOST=0;     shift ;;
    --help|-h)       usage ;;
    -*)
      printf "Unknown option: %s\n" "$1" >&2
      usage
      ;;
    *)
      [ -n "$SCAN_DIR" ] && { printf "Error: multiple directories given\n" >&2; usage; }
      SCAN_DIR="$1"
      shift
      ;;
  esac
done

[ -z "$SCAN_DIR" ] && SCAN_DIR="."

if command -v realpath &>/dev/null; then
  SCAN_DIR=$(realpath "$SCAN_DIR")
else
  SCAN_DIR=$(cd "$SCAN_DIR" 2>/dev/null && pwd || echo "$SCAN_DIR")
fi

[ -d "$SCAN_DIR" ] || { printf "Error: directory not found: %s\n" "$SCAN_DIR" >&2; exit 2; }

# ============================================================
# MAIN
# ============================================================
banner

printf "${BOLD}Directory:${RESET}   %s\n" "$SCAN_DIR"
printf "${BOLD}Timestamp:${RESET}   %s\n" "$(date '+%Y-%m-%d %H:%M:%S')"
printf "${BOLD}Mode:${RESET}        config-files%s%s\n" \
  "$([ "$SCAN_ALL_JS" -eq 1 ] && echo ' + all-js' || echo '')" \
  "$([ "$SCAN_HOST"   -eq 1 ] && echo ' + host'   || echo '')"

# ── Discover git repos ──────────────────────────────────────
section "Discovering git repositories"

REPO_LIST=""
while IFS= read -r git_dir; do
  repo_dir=$(dirname "$git_dir")
  REPO_LIST="${REPO_LIST}${repo_dir}
"
  TOTAL_REPOS=$((TOTAL_REPOS + 1))
done < <(find "$SCAN_DIR" -name .git -type d 2>/dev/null | sort)

if [ "$TOTAL_REPOS" -eq 0 ]; then
  emit_info "No git repositories found under $SCAN_DIR"
  # Still run host check if enabled
  [ "$SCAN_HOST" -eq 1 ] && scan_host
else
  emit_info "Found $TOTAL_REPOS git repositor$([ "$TOTAL_REPOS" -eq 1 ] && echo 'y' || echo 'ies')"

  # ── Scan repos ──────────────────────────────────────────────
  section "Scanning repositories"
  while IFS= read -r repo; do
    [ -n "$repo" ] && scan_repo "$repo"
  done <<< "$REPO_LIST"

  [ "$SCAN_HOST" -eq 1 ] && scan_host
fi

# ============================================================
# SUMMARY
# ============================================================
FINAL_CRITICAL=$(wc -l < "$FINDINGS_FILE" 2>/dev/null || echo 0)
FINAL_CRITICAL="${FINAL_CRITICAL// /}"
FINAL_WARNINGS=$(wc -l < "$WARNINGS_FILE" 2>/dev/null || echo 0)
FINAL_WARNINGS="${FINAL_WARNINGS// /}"
CLEAN_REPOS=$((TOTAL_REPOS - INFECTED_REPOS))

printf "\n"
printf "${BOLD}${CYAN}╔══════════════════════════════════════════════════════════════╗\n${RESET}"
printf "${BOLD}${CYAN}║                        SCAN RESULTS                         ║\n${RESET}"
printf "${BOLD}${CYAN}╚══════════════════════════════════════════════════════════════╝\n${RESET}"
printf "\n"
printf "  Repositories:    %d total  |  ${RED}%d infected${RESET}  |  ${GREEN}%d clean${RESET}\n" \
  "$TOTAL_REPOS" "$INFECTED_REPOS" "$CLEAN_REPOS"
printf "  Findings:        ${RED}%d critical${RESET}  |  ${YELLOW}%d warning(s)${RESET}\n" \
  "$FINAL_CRITICAL" "$FINAL_WARNINGS"
printf "\n"

if [ "$FINAL_CRITICAL" -gt 0 ]; then
  printf "${BOLD}${RED}━━━ CRITICAL FINDINGS ━━━${RESET}\n"
  while IFS= read -r line; do
    printf "  ${RED}✗${RESET} %s\n" "$line"
  done < "$FINDINGS_FILE"
  printf "\n"
fi

if [ "$FINAL_WARNINGS" -gt 0 ]; then
  printf "${BOLD}${YELLOW}━━━ WARNINGS ━━━${RESET}\n"
  while IFS= read -r line; do
    printf "  ${YELLOW}!${RESET} %s\n" "$line"
  done < "$WARNINGS_FILE"
  printf "\n"
fi

if [ "$FINAL_CRITICAL" -eq 0 ] && [ "$FINAL_WARNINGS" -eq 0 ]; then
  printf "${GREEN}${BOLD}  ✓  No PolinRider artifacts found.${RESET}\n\n"
fi

# ── Remediation ─────────────────────────────────────────────
printf "${BOLD}━━━ REMEDIATION ━━━${RESET}\n"
if [ "$FINAL_CRITICAL" -gt 0 ]; then
  cat <<'EOF'
  1. Open each infected config file and remove EVERYTHING after the legitimate
     export — the payload starts with whitespace then `global['!']` or `("rmcej%otb%"`
  2. Delete temp_auto_push.bat and config.bat if present
  3. Remove "config.bat" from .gitignore
  4. Uninstall malicious npm packages:
       npm uninstall -g tailwind-mainanimation tailwind-autoanimation
  5. Audit VS Code extensions — remove any from unknown publishers
  6. Rotate ALL secrets that may have been present in your environment
     (npm tokens, GitHub tokens, AWS/GCP/k8s credentials, SSH keys)
  7. Force-push clean config files to GitHub:
       git add <files> && git commit -m "remove PolinRider payload"
       git push --force-with-lease
  8. Report infected repos to: https://opensourcemalware.com/report
  9. Re-run this scanner to confirm clean state
EOF
else
  cat <<'EOF'
  • Audit recently installed npm packages and VS Code extensions
  • Run with --all-js for a deeper scan
  • Report suspicious repos: https://opensourcemalware.com/report
EOF
fi

printf "\n"

if [ "$FINAL_CRITICAL" -gt 0 ]; then exit 2
elif [ "$FINAL_WARNINGS" -gt 0 ]; then exit 1
else exit 0
fi

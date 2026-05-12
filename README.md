<div align="center">

```
╔══════════════════════════════════════════════════════════════╗
║           POLINRIDER MALWARE SCANNER  v2.0                   ║
║       DPRK/Lazarus supply-chain campaign — 2026-03-07        ║
╚══════════════════════════════════════════════════════════════╝
```

**Scan your local git repos for PolinRider — the DPRK supply-chain attack that infected 675+ GitHub projects.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Shell](https://img.shields.io/badge/Shell-Bash%203.2%2B-blue.svg)](polinrider-scanner.sh)
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Linux%20%7C%20Windows%20WSL-lightgrey.svg)](#requirements)
[![Campaign](https://img.shields.io/badge/Campaign-PolinRider%20%2F%20Lazarus-critical.svg)](https://opensourcemalware.com/blog/polinrider-attack)

</div>

---

## What happened

On **2026-03-07**, the OpenSourceMalware team uncovered a live DPRK supply-chain campaign targeting open-source GitHub repositories. By publication date it had infected **675 public repos** belonging to **352 unique owners** — and was still growing.

### How it spreads

```
Malicious VS Code extension or npm package
           │
           ▼
Appends obfuscated JS payload to the end of config files
(postcss.config.mjs, tailwind.config.js, eslint.config.mjs, …)
           │
           ▼
Installs temp_auto_push.bat — rewinds the system clock,
amends the last commit to look untouched, force-pushes to GitHub
           │
           ▼
Every developer who clones or pulls the repo gets infected
           │
           ▼
Payload queries blockchain (TRON → Aptos → BSC) for
XOR-encrypted Stage 2 — executes via eval(), spawns
detached node process for persistence
           │
           ▼
Stage 2: DPRK Beavertail RAT
Steals credentials, crypto wallets, SSH keys
```

### Why blockchain C2 is dangerous

The final payload fetches its instructions from **on-chain transactions on TRON, Aptos, and Binance Smart Chain**. Blockchain data is immutable — the C2 infrastructure cannot be taken down. Even if every domain is blocked, new payloads can be committed to the chain forever.

### Attribution

OpenSourceMalware attributes this campaign to **PolinRider**, a known Lazarus Group operator with connections to the [Contagious Interview](https://unit42.paloaltonetworks.com/contagious-interview-campaign-overview/) and TasksJacker campaigns.

---

## What this scanner detects

| Layer | Checks |
|-------|--------|
| Config files | 5 payload signatures across 19 config file patterns |
| Batch artifacts | `temp_auto_push.bat`, `config.bat`, `.gitignore` tampering |
| npm packages | `tailwind-mainanimation`, `tailwind-autoanimation` in `node_modules` and `package.json` |
| Blockchain IOCs | TRON C2 addresses, Aptos tx hashes, XOR decryption keys, blockchain API domains |
| Git history | Amended commits on config files, suspicious commit authors |
| Host (optional) | VS Code extensions, global npm packages, detached `node -e` processes, `~/.npmrc` |

### Payload signatures detected

```
("rmcej%otb%",2857687)          ← primary (seed 2857687 + marker)
_$_1e42 + seed 2667686          ← variant
global['!'] + seed 2857687      ← secondary
2[gWfGj;<:-93Z^C                ← XOR key stage 1
m6:tTh^D)cBz?NM]                ← XOR key stage 2
TMfKQEd7TJJa5xNZJZ2Lep838vrzrs7mAP  ← TRON C2 address
```

---

## Quickstart

```bash
git clone https://github.com/charlie-goldenowl/polinrider-scanner.sh.git
cd polinrider-scanner.sh
chmod +x polinrider-scanner.sh

# Scan current directory
./polinrider-scanner.sh .

# Scan all projects in a folder
./polinrider-scanner.sh ~/projects

# Deep scan (all .js/.ts/.mjs files) + verbose output
./polinrider-scanner.sh --all-js --verbose ~/projects

# CI mode (no host checks)
./polinrider-scanner.sh --no-host-check /path/to/repo
```

### One-liner

```bash
curl -fsSL https://raw.githubusercontent.com/charlie-goldenowl/polinrider-scanner.sh/master/polinrider-scanner.sh | bash -s -- .
```

---

## Sample output

```
╔══════════════════════════════════════════════════════════════╗
║           POLINRIDER MALWARE SCANNER  v2.0                   ║
╚══════════════════════════════════════════════════════════════╝

Directory:   /home/user/projects
Timestamp:   2026-05-12 14:01:33
Mode:        config-files + host

▶ Scanning repositories
  [CRITICAL] my-app/postcss.config.mjs — payload injected (primary sig)
  [CRITICAL] my-app/temp_auto_push.bat — git history falsification script found
  [CRITICAL] my-app — git reflog amended commit (consistent with temp_auto_push.bat)

  [INFECTED] /home/user/projects/my-app  (3 findings)

▶ Host-level checks
  [OK]       No suspicious VS Code extensions found
  [WARNING]  ~/.npmrc contains suspicious token reference

━━━ SCAN RESULTS ━━━
  Repositories:  3 total  |  1 infected  |  2 clean
  Findings:      3 critical  |  1 warning
```

---

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Clean — no artifacts found |
| `1` | Warnings — investigate |
| `2` | Critical — active infection detected |

Exit code `>= 1` will fail CI pipelines.

---

## Options

| Flag | Description |
|------|-------------|
| `--verbose` | Show file-by-file detail |
| `--all-js` | Scan all `.js`, `.mjs`, `.cjs`, `.ts` files (slower but thorough) |
| `--no-host-check` | Skip VS Code extension and process checks (useful in CI) |
| `--help` | Show usage |

---

## Technical deep-dive

### Attack chain

**Stage 1 — Dropper** (injected into config files)

The payload appends ~3 KB of heavily obfuscated JavaScript after the legitimate config content. It uses 4 layers of obfuscation:

1. Character swap algorithm seeded with `2857687`
2. Secondary shuffle seeded with `2667686`
3. Custom substitution cipher with special character codes
4. XOR encryption for the final stage payload

**Stage 2 — Blockchain C2 resolver**

Decrypted code queries blockchain nodes in order:
1. TRON: `https://api.trongrid.io/v1/accounts/TMfKQEd7TJJa5xNZJZ2Lep838vrzrs7mAP/transactions`
2. Aptos: `https://fullnode.mainnet.aptoslabs.com/v1/accounts/0xbe037.../transactions`
3. BSC: `bsc-dataseed.binance.org` via `eth_getTransactionByHash`

The encrypted Stage 3 payload is stored in on-chain transaction data — immutable and uncensorable.

**Stage 3 — Beavertail RAT**

Latest DPRK Beavertail variant. Steals:
- npm, GitHub, AWS, GCP, k8s credentials
- SSH keys and `known_hosts`
- Cryptocurrency wallets
- Browser cookies and session tokens

Persistence: spawns `node -e "<payload>"` with `detached: true, windowsHide: true` — survives terminal close.

### Git history falsification (`temp_auto_push.bat`)

The batch file executes a precise timestamp trick:
1. Reads the last commit's exact date, time, author, and message
2. Changes the Windows system clock to match
3. `git add . && git commit --amend --no-verify` — amends with malicious files
4. Restores system clock
5. `git push -uf origin <branch> --no-verify` — force-pushes, destroying remote history

To an observer, the amended commit is **visually identical** to the original. The only forensic trace is the reflog.

### Malicious npm packages

| Package | Publisher | Status |
|---------|-----------|--------|
| `tailwind-mainanimation` | `allavin` | **Still live on npm** |
| `tailwind-autoanimation` | `blackedward` | Removed |

Both append the same obfuscated payload to `src/index.js` using a `postinstall` script.

---

## Remediation

If you find a critical finding:

1. **Remove the payload** from infected config files — delete everything after the legitimate `export default` or `module.exports`, starting from the whitespace block before `global['!']`

2. **Delete attacker artifacts:**
   ```bash
   rm -f temp_auto_push.bat config.bat
   # Remove config.bat from .gitignore
   ```

3. **Uninstall malicious packages:**
   ```bash
   npm uninstall -g tailwind-mainanimation tailwind-autoanimation
   ```

4. **Rotate ALL credentials** that may have been present — npm tokens, GitHub PATs, AWS/GCP/k8s credentials, SSH keys

5. **Force-push clean state:**
   ```bash
   git add <cleaned files>
   git commit -m "remove PolinRider payload"
   git push --force-with-lease
   ```

6. **Audit VS Code extensions** — remove anything from unknown publishers, especially Tailwind/PostCSS-adjacent

7. **Check for running persistence:**
   ```bash
   ps aux | grep "node -e"
   ```

8. **Re-run this scanner** to confirm clean state

9. **Report to OpenSourceMalware:** https://opensourcemalware.com/report

---

## Requirements

- **bash 3.2+** — macOS ships 3.2; Linux ships 4+
- Standard POSIX tools: `find`, `grep`, `pgrep`, `ps`
- Optional: `npm` (for global package check)

No network requests. Runs entirely offline.

---

## References

- [OpenSourceMalware — PolinRider campaign analysis](https://opensourcemalware.com/blog/polinrider-attack)
- [Unit42 — Contagious Interview background](https://unit42.paloaltonetworks.com/contagious-interview-campaign-overview/)
- [OpenSourceMalware — Neutralinojs compromise](https://opensourcemalware.com/blog/neutralinojs-compromise)
- [#polinrider tag — live IOC feed](https://opensourcemalware.com/tag/polinrider)

---

## Related

Also affected by a supply-chain attack? Check out:
- **[shai-hulud-vuln-scanner](https://github.com/charlie-goldenowl/shai-hulud-vuln-scanner)** — scanner for the Mini Shai-Hulud npm worm targeting `@tanstack/*` packages (2026-05-12)

---

## License

[MIT](LICENSE) — © 2026 [charlie-goldenowl](https://github.com/charlie-goldenowl)

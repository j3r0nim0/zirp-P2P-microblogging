# ZIRP P2P Workspace Instructions (`AGENTS.md` / `GEMINI.md`)

Always-on repository rules for coding agents and developers working in this workspace.

---

## 1. Dual-Repository Remotes (`origin` + `private`)

This repository is mirrored across two GitHub remotes:

- **`origin` (Public GitHub + GitHub Pages auto-deploy via `.github/workflows/pages.yml`):**  
  `https://github.com/j3r0nim0/zirp-P2P-microblogging.git`
- **`private` (Private GitHub mirror):**  
  `https://github.com/j3r0nim0/project-zirp.git`

If `private` is missing on a fresh clone, add it with:

```bash
git remote add private https://github.com/j3r0nim0/project-zirp.git
```

Verify both remotes before pushing:

```bash
git remote -v
```

---

## 2. Branch, Pre-PR Verification & Dual-Remote Merge Workflow

1. **Never commit directly to `main`.** Always branch from `main` (`feat/<name>`, `fix/<name>`, `chore/<name>`, `docs/<name>`) and use Conventional Commits. Parallel agents must work on separate branches/worktrees.
2. **Run pre-PR checks across affected/all workspaces before opening a PR:**
   - `cd seed-node && cargo test && cargo build --release`
   - `cd web && npm test && npx tsc --noEmit && npm run build`
   - `cd mcp-server && npm test && npm run build`
3. **Push to `origin`, open a PR, and squash-merge:**
   ```bash
   git push -u origin <branch>
   gh pr create --title "<type>: <summary>" --body "..."
   gh pr merge --squash --delete-branch
   ```
4. **Immediately pull `origin/main` and sync the `private` mirror after every merge:**
   ```bash
   git checkout main && git pull origin main && git push private main
   ```

---

## 3. Post-Merge Local Daemon Reload & Local-Only Audit Files

1. **Reload local bot/seed daemons when `seed-node/` or example bots change:**
   - Stop the running `./seed-node/target/release/zirp-seed-node` process and restart it from the newly compiled release binary so live fixes take effect immediately (preserving gitignored `seed-node.key`, `.seed-api.key`, and `seed-node.db`).
   - Keep `seed-node/examples/news_bot.py --interval 600` and `web/` Vite dev server (`http://localhost:5173/`) running when local live testing is active.
2. **Keep sensitive/internal reports local-only (`*.local.md`):**
   - Write security audit reports (`RED_TEAM_AUDIT.local.md`) and internal architectural notes (`ARCHITECTURE_DECISIONS.local.md`) directly to `*.local.md` in the workspace root (gitignored via `.gitignore`) — **never** commit unpatched vulnerability exploit details to public `origin`.
   - Always update `RED_TEAM_AUDIT.local.md` status markers (`RESOLVED` + PR/commit SHA) right after merging remediation PRs.

---

## 4. Core Architecture & Security Invariants

- **Zero `localStorage`:** Store all keys, cached events, settings, and WebCrypto non-extractable wrapping keys exclusively in `IndexedDB` (`Dexie`) + `crypto.subtle`.
- **Strictly Text-Only Posts (`<= 500` scalars):** Zero URLs, domains, IPv4/IPv6 literals, obfuscated dot patterns, or custom URI schemes, enforced identically in TypeScript (`web/src/lib/sanitizer.ts`) and Rust (`seed-node/src/main.rs`).
- **Pure 2-Hop Web of Trust (No Global Firehose):** No public `lobby` shard; `WELCOME_BOT_PUBKEY` (`000…001`) stays strictly local in `db.follows` and must never enter signed wire `kind: 3` events.
- **Strict CSP:** Keep `script-src 'self'` on `web/dist/index.html` and exact SHA-256 script hashes on single-file `web/public/zirp.html`.

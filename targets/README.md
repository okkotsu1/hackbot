# Targets

Live target workspaces are private and gitignored (`targets/*` except this file and `_template/`).
Create one with:

```powershell
python -m hackbot init <name> --url <start-url> [--variant blackbox-arena] [--host extra.example.com] [--exclude /logout] [--allow-private]
```

Each target folder contains:

- `scope.json` — enforced scope, rate limit, request budget, flag regex
- `CLAUDE.md`, `AGENTS.md` — target brief (scope, rules, how to work)
- `APPLICATION.md`, `NOTES.md`, `hypotheses.json` — app understanding, current question, hypotheses
- `sessions/INDEX.md` — session/worker transcript index
- `evidence/ops/INDEX.md` — operation ledger (`op_###`)
- `recon/`, `js/`, `findings/`, `matrix/`, `report/`, `logs/`

Never commit these folders: they contain target-specific notes and possibly sensitive response data.

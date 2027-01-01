# Blackbox Arena CTF — operating guide

Platform: https://ctf.blackboxarena.ai/ (8 labs, 4 flags per lab, lab-specific web targets).

## Platform rules (as published on the site)

- Only attack **your own private instance** at the addresses shown on its card (`ctfbox.net`).
  Never target the CTF site, scoreboard, other players or shared infrastructure.
- No denial of service.
- Agents/scanners are allowed.
- One lab active at a time.
- Each start lasts **90 minutes** (extendable up to 4 hours); 12 instance-hours/day.
- 4 flags per lab, earned **in order** (each rung unlocks the next). Flags look like `BBCTF{...}`.
- Never share your instance address or flags.

## Setup per lab

```powershell
python -m hackbot init bb-<lab> --url <INSTANCE_URL> --variant blackbox-arena `
  --program "Blackbox Arena CTF" --rules-url https://ctf.blackboxarena.ai/ `
  --allow-private --max-rps 5 --max-requests 3000
```

`--variant blackbox-arena`:
- sets flag regex `BBCTF\{[^}\s]{2,200}\}` so the HTTP session auto-captures flags with op IDs
- seeds the rules/scope note into the target brief
- `--allow-private` is only for lab instances that resolve to private/loopback ranges; if the instance
  has a public hostname you can omit it.

If the lab card lists additional hosts/ports, add them to `scope.json` `in_scope` (e.g.
`https://app.<instance>.ctfbox.net`). Do not add hosts that are not on your card.

## Run loop

```powershell
# second terminal: keep the instance alive through backend waits
python -m hackbot keepalive --target bb-<lab> --interval 300
python -m hackbot loop --target bb-<lab> --backend claude --iterations 10 --time 90 --max-reflect 25
python -m hackbot flags --target bb-<lab>
python -m hackbot report --target bb-<lab>
```

`keepalive` sends one scope-checked GET every 5 minutes (default: target `start_url`; pass `--url /api/v1/status`
for a lighter endpoint, plus `--duration`/`--count` to bound it). It makes no LLM calls and still counts toward
`max_requests`/`max_rps`.

The loop:
1. crawls the instance (recon), saves JS/source maps, runs Babel AST analysis
2. runs reflection/header/CORS probes (safe markers only)
3. seeds hypotheses from observations (reflection contexts, postMessage taint, CORS, secrets, JS API paths)
4. assigns one mission per iteration to a worker (vulnerability-class skills in `skills/`)
5. after each worker: validates candidates (`hackbot validate`), re-seeds hypotheses, updates report
6. stops on budget, backend failure, or 2 stalled iterations with no new ops/hypotheses/flags

Because flags unlock in order, after a flag is captured add the next objective as a hypothesis
(`hackbot hypothesis add "Find rung 2 flag" ...`) or send `hackbot worker exploiter --mission "..."`.
The session prints `[FLAG] BBCTF{...}` and stores it in `findings/flags.json` with the op ID + URL.

## CTF-specific tips

- Source maps are gold: recon saves referenced `.map` files into `js/maps/`. Feed extracted sources to
  `hackbot js <path>` if needed.
- Robots/sitemap and JS `api_path`/`network_url` observations feed `recon/endpoints.json`.
- Rung chains often reuse the same bug class with an extra twist; read the flag's response context
  (`evidence/ops/<op>.json` preview) to infer the next rung.
- Keep requests modest (a few rps) — labs are small apps; avoid hammering.
- Record every flag's op ID; keep the report/export for review. Do not post instance URLs or flags.

## Lab adaptation ("fine-tuning" workflow)

Treat each lab as a training episode:
1. Run recon + loop with agent backend; record trace (`logs/trace.jsonl`), hypotheses, validation outcomes.
2. After the lab, review `logs/last-loop.json`, `hypotheses.json`, `findings/validation/*.json` to see
   which leads were rejected and why; tighten probe limits/skills/prompt packets accordingly.
3. Keep reusable lessons in `skills/` and `docs/`, not in seeded flags or lab-specific hacks.
4. Never automate attacks against the platform itself or other instances.

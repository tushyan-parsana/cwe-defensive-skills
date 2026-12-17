# Token-Optimized Trigger Router

Tiny, dependency-free routers that turn the **~5k-token** `triggers.min.json` index into an
instant "which playbook do I load?" decision — so an AI agent never holds the full
~110k–150k-token library in context.

## Files
- `route.py` — Python 3, no dependencies.
- `route.js` — Node.js, no dependencies.

Both read `../triggers.min.json`.

## How it fits the agent loop
```
signals (nmap output, prompt, file type, error text)
        │
        ▼
  route()  ──►  best-matching playbook path  (uses ~5k-token index only)
        │
        ▼
  agent loads THAT ONE .md playbook (~1.5–2k tokens) and executes its methodology
```

## Usage
```bash
# Python
python route.py "port 445 open, kerberoast GetUserSPNs SPN"
python route.py --top 3 "graphql introspection __schema"
echo "id_rsa found, port 22 ssh" | python route.py -

# Node
node route.js "unquoted service path SeImpersonatePrivilege"
node route.js --top 3 "volatility memory dump pslist malfind"
```

Output (one JSON object per match):
```json
{"name":"kerberoasting","path":"instructions/active-directory/kerberoasting.md","priority":"high","hits":3,"matched":["kerberoast","GetUserSPNs","SPN"]}
```

## Scoring
- Each matched trigger = +10 to rank; `priority` (high/medium/low) breaks ties.
- Single-word triggers use word-boundary matching; multi-word / numeric / path-like
  triggers (e.g. `"hashcat 13100"`, `"169.254.169.254"`) use substring matching.
- No match → falls back to the global loop (`_meta/00-global-methodology.md`).

## Import as a library
```python
from route import route
best = route("csrf jwt alg none", top=1)[0]
open(best["path"]).read()   # feed this playbook to your agent
```
```js
const { route } = require("./route.js");
const best = route("padding oracle CBC", 1)[0];
```

---
Author: **Salman Khan** — https://www.linkedin.com/in/salman0x01/ · Powering the **XHack AI Agent** — https://xhack.io

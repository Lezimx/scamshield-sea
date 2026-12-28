# ScamShield SEA

A privacy-first scam desk for Thailand and Southeast Asia, built as a static website for the
Open Agentic Web (MVP Profile 0.3). Paste a suspicious SMS, LINE message, WhatsApp message or
call script; a deterministic rule engine written from official regional guidance reads it in
your browser and tells you which known scam pattern matched, what to do in the next ten
minutes, and where to report it.

**ภาษาไทย (สรุปย่อ):** ScamShield SEA เป็นเว็บตรวจข้อความมิจฉาชีพสำหรับไทยและเอเชียตะวันออกเฉียงใต้
ทำงานทั้งหมดในเบราว์เซอร์ของคุณ ไม่มีเซิร์ฟเวอร์ ไม่มีการอัปโหลด และไม่ต้องใช้คีย์ API
ระบบจะปิดข้อมูลส่วนตัว (เบอร์โทร เลขบัญชี เลขบัตร) ก่อนตรวจ แล้วบอกว่าตรงกับรูปแบบมิจฉาชีพใด
พร้อมขั้นตอนแจ้งความและช่องทางทางการ (AOC 1441, ธปท., TCSD, ScamShield 1799, NSRC 997)
และปิดผนึกหลักฐานด้วย SHA-256 เพื่อให้ตรวจสอบภายหลังได้

## The problem

A scam message in this region is cheap to send and expensive to misjudge. The victim's question
is never "is this text suspicious" — it is "do I pay, and if money already moved, what do I do in
the next hour". Two things make that hard:

- the same message arrives in Thai, English or both, and the giveaway is a mix of urgency,
  a lookalike domain, a request for an OTP and a payment rail;
- the tools that could answer it usually want the victim's phone number, bank account and
  national ID uploaded first, which is the last thing a frightened person should do.

ScamShield SEA answers locally, and it never calls a message safe. The verdict is one of
`HIGH_RISK`, `CAUTION` or `NO_KNOWN_PATTERN`, and `NO_KNOWN_PATTERN` means exactly that.

## Architecture

```
Visitor message
   → local PII redaction (phone · bank account · national ID · email · OTP stripped)
   → deterministic SEA rule engine (no key, no network)
   → optional BYOK agents / consented peer (Agent Customs)   ← the only step that can leave the tab
   → Web Crypto SHA-256 sealed receipt (chain-linked, local only)
```

- `js/scam_engine.js` — the rule engine, redaction, scoring, action plan, incident drafts.
- `js/demo_cases.js` — five realistic cases: four scams and one genuine bank alert.
- `js/receipts.js` — SHA-256 sealing, chain verification, local case log.
- `js/app.js` — the page. Raw visitor text is never written to the DOM; only redacted text is.
- `runtime/` — the official browser runtime: agents, model router, consent cards, tool calls.
- `scamshield_sea.network.json` — three local agents (`scamshield_coordinator`,
  `pattern_analyst`, `report_drafter`) plus one consented peer link to Agent Customs, a peer
  security auditor that inspects suspicious URLs and sites for prompt injection and card
  capture. It is passport control for agents, not a shipping or parcel customs office.
- `site-actions.js` / `bridge/bridge-actions.js` — five site actions, of which three read-only
  ones are shared with other origins through the ActionBridge.

### Data boundary

| Data | Stays in this tab | Leaves only if you opt in |
| --- | --- | --- |
| Raw message text | yes | never |
| Phone, account, ID, email, OTP | yes (redacted before matching) | never |
| Redacted text | yes | to your own model router, when you start a chat |
| Suspicious URL | yes | to Agent Customs, after you accept the consent card |
| Sealed receipt and its hash | yes (localStorage) | never |

## Run it locally

```powershell
node server.mjs            # http://127.0.0.1:8787/
```

Any static file server works; `server.mjs` only adds the CORS headers the spec asks for on
public agent artifacts. There is no build step and no dependency to install.

## Verify it

```powershell
node --test tests/scam_engine.test.mjs
```

The tests use Node's built-in runner only, so there is nothing to install. They cover the five
demo cases, every rule family, the "never safe" verdict rule, PII redaction, receipt chaining
and tamper detection, and the published artifacts (manifest, network, links, bridge).

Full conformance check against the official validator, with the site running on port 8787:

```powershell
node conformance/check_site.mjs --local-site --scripted-only http://127.0.0.1:8787/
```

The judge audit run prints `Result: PASS` with S1, M1–M5, L1, N1–N12, F1, R1 and P1, P3–P6 all
passing (P2 needs a real model key and is not part of the scripted run).

## Connect your agents to ScamShield SEA

Three read-only actions are shared with any origin through the ActionBridge. No key, no signup,
no server of ours, and the reply is already redacted:

```json
{
  "allowed_peers": ["https://lezimx.github.io"],
  "tools": [
    {
      "name": "scamshield_sea",
      "type": "peer",
      "url": "https://lezimx.github.io/scamshield-sea/scamshield_sea",
      "bridge": "https://lezimx.github.io/scamshield-sea/bridge/action-bridge.html",
      "methods": ["check_message", "get_reporting_steps", "draft_incident_report"],
      "effect": "read"
    }
  ]
}
```

`load_demo_case` (write) and `seal_evidence_receipt` (irreversible) are never shared.

## Try the tamper test

Seal a check in the Receipts section, then press **Simulate 1-byte tamper**. The page flips one
byte in a throwaway copy, recomputes the SHA-256 with Web Crypto and shows the mismatch, so the
tamper-evidence is visible without touching the real log. **Restore & re-verify** proves the
untouched log still verifies.

## What this is not

Not legal advice, not a clean bill of health, and not affiliated with AOC 1441, the Bank of
Thailand, TCSD, ScamShield or NSRC. It cites their guidance; it does not speak for them.

## License

MIT — see [LICENSE](LICENSE). Copyright 2026 Lezimx.

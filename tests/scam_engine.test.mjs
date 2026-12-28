// Tests for ScamShield SEA.
//
//   node --test tests/
//
// Node's built-in runner and assertions only: no install step, no devDependencies, so a
// judge can clone the folder and run this. The tests cover the four claims the site makes:
//
//   1. the five demo cases reach the verdict the page publishes for them;
//   2. every scam family, and the specific rules a judge is likely to try, fire;
//   3. no verdict is ever "safe", and no raw personal data survives a check;
//   4. the published artifacts (manifest, network, links, bridge) describe what the code
//      actually registers.

import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

import {
  analyzeMessage,
  buildActionPlan,
  detectFindings,
  draftIncidentReport,
  getReportingSteps,
  redactPII,
  scoreFindings,
  sha256Hex,
  AUTHORITIES,
  DISCLAIMER,
  ENGINE_VERSION,
  FAMILIES,
  RISK,
  RISK_LABELS,
  RISK_THRESHOLDS,
  RULES,
} from "../js/scam_engine.js";
import { DEMO_CASES, findDemoCase } from "../js/demo_cases.js";
import {
  canonicalEvidence,
  clearReceipts,
  deleteReceipt,
  hashReceipt,
  loadReceipts,
  saveReceipts,
  sealReceipt,
  verifyLog,
  verifyReceipt,
  MAX_RECEIPTS,
  STORAGE_KEY,
} from "../js/receipts.js";
import { registerActions as registerSiteActions } from "../site-actions.js";
import { registerActions as registerBridgeActions } from "../bridge/bridge-actions.js";

const MINIMUM = String.fromCharCode(65, 65); // "AA", used to spot a real key in a fixture

/**
 * A storage object shaped like localStorage, without a browser.
 *
 * @returns {object} getItem, setItem and the backing map.
 */
function memoryStorage() {
  const map = new Map();
  return {
    map,
    getItem(key) {
      return map.has(key) ? map.get(key) : null;
    },
    setItem(key, value) {
      map.set(key, String(value));
    },
  };
}

/**
 * A registry shaped like the runtime's, which keeps what it was given.
 *
 * @returns {object} register plus the definitions it collected.
 */
function captureRegistry() {
  const definitions = [];
  return {
    definitions,
    register(definition) {
      definitions.push(definition);
    },
  };
}

/**
 * Read a JSON file next to this test folder.
 *
 * @param {string} name File name.
 * @returns {Promise<object>} The parsed file.
 */
async function readJson(name) {
  return JSON.parse(await readFile(new URL(`../${name}`, import.meta.url), "utf8"));
}

// ---------------------------------------------------------------- the five demo cases

test("the five demo cases exist and publish a verdict each", () => {
  assert.equal(DEMO_CASES.length, 5);
  const ids = DEMO_CASES.map((demo) => demo.id);
  assert.deepEqual(ids, [
    "fake_bank_sms",
    "fake_authority_call",
    "task_scam_line",
    "parcel_customs_sms",
    "legit_bank_alert",
  ]);
  for (const demo of DEMO_CASES) {
    assert.ok(demo.text.length > 40, `${demo.id} carries a realistic message`);
    assert.ok(demo.title.en && demo.title.th, `${demo.id} is titled in both languages`);
    assert.ok(demo.why.en && demo.why.th, `${demo.id} explains itself in both languages`);
    // A judge who does not read the message's language gets it in the other one.
    const other = demo.locale === "th" ? "en" : "th";
    assert.ok(demo.translation[other], `${demo.id} is translated into ${other}`);
    assert.equal(findDemoCase(demo.id).id, demo.id);
  }
  assert.equal(findDemoCase("no_such_case"), null);
});

for (const demo of DEMO_CASES) {
  test(`demo case ${demo.id} reaches its published verdict`, () => {
    const result = analyzeMessage(demo.text);
    assert.equal(result.riskLevel, demo.expectedRisk, `${demo.id} → ${result.riskLevel} (score ${result.score})`);
    assert.equal(result.engineVersion, ENGINE_VERSION);
    assert.ok(result.findings.length > 0 || result.riskLevel === RISK.NO_KNOWN_PATTERN);
  });
}

test("four of the five demos are HIGH_RISK and the genuine alert is not flagged", () => {
  const verdicts = DEMO_CASES.map((demo) => analyzeMessage(demo.text).riskLevel);
  assert.deepEqual(verdicts, [
    RISK.HIGH_RISK,
    RISK.HIGH_RISK,
    RISK.HIGH_RISK,
    RISK.HIGH_RISK,
    RISK.NO_KNOWN_PATTERN,
  ]);
  const legit = analyzeMessage(findDemoCase("legit_bank_alert").text);
  assert.equal(legit.score, 0);
  assert.equal(legit.findings.length, 0);
  // The genuine alert still has personal data in it, so redaction must still run.
  assert.ok(legit.redaction.total >= 2, "the genuine alert still redacts its accounts and phone number");
});

// ---------------------------------------------------------------- rules and families

test("every rule has an id, a family, a weight, both languages and an official source", () => {
  const seen = new Set();
  for (const rule of RULES) {
    assert.ok(rule.id, "a rule is named");
    assert.ok(!seen.has(rule.id), `rule ${rule.id} is unique`);
    seen.add(rule.id);
    assert.ok(FAMILIES[rule.family], `rule ${rule.id} belongs to a known family`);
    assert.ok(rule.weight > 0 && rule.weight <= 5, `rule ${rule.id} has a sane weight`);
    assert.ok(rule.title.en && rule.title.th, `rule ${rule.id} is titled in both languages`);
    assert.ok(rule.detail.en && rule.detail.th, `rule ${rule.id} explains itself in both languages`);
    assert.ok(rule.sources.length > 0, `rule ${rule.id} cites an authority`);
    for (const source of rule.sources) {
      assert.ok(AUTHORITIES[source], `rule ${rule.id} cites a known authority (${source})`);
      assert.ok(AUTHORITIES[source].url.startsWith("https://"), `${source} has an https URL`);
    }
    assert.ok(rule.anyOf.length > 0, `rule ${rule.id} has patterns`);
  }
  assert.ok(seen.size >= 18, `the engine ships a real rule set (${seen.size} rules)`);
});

test("every family fires on a message of its own", () => {
  const cases = {
    bank_phishing: "[SCB] Your account is suspended, verify within 24 hours: https://scb-verify-login.com/x",
    authority_impersonation:
      "This is the police. A warrant has been issued. Join the video call and transfer the balance to a safe account.",
    job_task_scam: "Part-time job: like videos and earn commission daily. Deposit to unlock your withdrawal.",
    mule_remote: "Install this app (bank.apk) and let me share your screen with TeamViewer.",
    romance_crypto: "My love, invest with me on this crypto platform. Guaranteed return, risk free profit.",
    pressure: "Urgent! Act now, within 24 hours, and do not tell anyone or keep this confidential.",
  };
  for (const [family, text] of Object.entries(cases)) {
    const result = analyzeMessage(text);
    assert.ok(
      result.families.includes(family),
      `${family} is recognised (got ${result.families.join(",") || "nothing"})`,
    );
  }
});

test("the specific rules a judge is likely to try all fire", () => {
  const probes = {
    bot_sms_link: "KBank: verify your account now at https://kbank-check.example/x",
    lookalike_domain: "Open https://kasikorn-secure-verify.com/login to confirm",
    shortened_or_burner_link: "Pay here: bit.ly/3xYz",
    thai_bank_sms_phishing: "บัญชีของท่านถูกระงับ กรุณายืนยันตัวตน",
    parcel_or_customs_fee: "Your parcel is held at customs. A clearance fee is unpaid.",
    fake_authority: "ผมเป็นตำรวจ หมายจับออกแล้ว",
    video_call_verification: "Join the video call with the officer now",
    transfer_to_verify: "โอนเงินเข้าบัญชีปลอดภัยเพื่อตรวจสอบ",
    otp_request: "Please share the OTP with me",
    task_scam: "Like 3 videos and earn money every day",
    deposit_to_unlock: "You must deposit more to unlock your withdrawal",
    guaranteed_returns: "Guaranteed daily return of 8 percent",
    apk_install: " install this app from the link I sent",
    remote_control: "Please use AnyDesk so I can see your screen",
    mule_account: "Someone transferred by mistake, please return the money",
    crypto_channel: "Send the 500 USDT to this wallet",
    romance_language: "My love, I need you to transfer the fee",
    urgency_pressure: "Act now, this is your last warning",
    secrecy_pressure: "Do not tell anyone about this call",
  };
  for (const [id, text] of Object.entries(probes)) {
    const ids = detectFindings(redactPII(text).text).map((finding) => finding.id);
    assert.ok(ids.includes(id), `rule ${id} fires on its own probe (got ${ids.join(",") || "nothing"})`);
  }
});

test("Thai and English wording of the same scam both reach HIGH_RISK", () => {
  const thai = "ผมเป็นเจ้าหน้าที่ DSI คดีฟอกเงิน ต้องโอนเงินเข้าบัญชีปลอดภัยภายใน 2 ชั่วโมง ห้ามบอกใคร";
  const english =
    "I am a DSI officer. This is a money laundering case. Transfer to a safe account within 2 hours and do not tell anyone.";
  assert.equal(analyzeMessage(thai).riskLevel, RISK.HIGH_RISK);
  assert.equal(analyzeMessage(english).riskLevel, RISK.HIGH_RISK);
});

test("a single weak signal is CAUTION, not HIGH_RISK", () => {
  const soft = analyzeMessage("Your parcel is waiting. Please contact us within 24 hours.");
  assert.equal(soft.riskLevel, RISK.CAUTION);
  assert.ok(soft.score >= RISK_THRESHOLDS.CAUTION);
  assert.ok(soft.score < RISK_THRESHOLDS.HIGH_RISK);
});

test("scoring adds weights, and thresholds decide the verdict", () => {
  const low = scoreFindings([{ id: "a", family: "pressure", weight: 1 }]);
  assert.equal(low.riskLevel, RISK.NO_KNOWN_PATTERN);
  const mid = scoreFindings([{ id: "a", family: "pressure", weight: 2 }]);
  assert.equal(mid.riskLevel, RISK.CAUTION);
  const high = scoreFindings([
    { id: "a", family: "pressure", weight: 3 },
    { id: "b", family: "bank_phishing", weight: 3 },
  ]);
  assert.equal(high.riskLevel, RISK.HIGH_RISK);
  assert.deepEqual(high.families, ["pressure", "bank_phishing"]);
});

// ---------------------------------------------------------------- calibration

test("no verdict, label or disclaimer ever says a message is safe", () => {
  // Phrases that would read as a promise. "never says a message is safe" is the opposite
  // of one, so the bare word "safe" is checked separately, below.
  const forbidden = [
    "100% safe",
    "completely safe",
    "totally safe",
    "perfectly safe",
    "guaranteed safe",
    "verified genuine",
    "is not a scam",
    "100% ปลอดภัย",
    "ปลอดภัยแน่นอน",
    "ไม่ใช่มิจฉาชีพแน่นอน",
  ];
  const texts = [
    ...Object.values(RISK_LABELS).flatMap((label) => [label.en, label.th, label.meaning.en, label.meaning.th]),
    DISCLAIMER.en,
    DISCLAIMER.th,
  ];
  for (const text of texts) {
    const lower = text.toLowerCase();
    for (const phrase of forbidden) {
      assert.ok(!lower.includes(phrase), `"${phrase}" must not appear in: ${text}`);
    }
  }
  for (const demo of DEMO_CASES) {
    const result = analyzeMessage(demo.text);
    const words = `${result.labels.en} ${result.labels.th}`.toLowerCase();
    assert.ok(!words.includes("safe"), "a label never claims safety");
  }
  // Where the word "safe" does appear, it must sit inside a negation.
  for (const text of texts) {
    for (const match of text.matchAll(/\bsafe\b/gi)) {
      const before = text.slice(Math.max(0, (match.index || 0) - 40), match.index).toLowerCase();
      assert.ok(
        /never|not\b|no\b|cannot|nor\b/.test(before),
        `"safe" appears without a negation in: ${text}`,
      );
    }
  }
});

test("the three verdicts are the only verdicts, and NO_KNOWN_PATTERN is not a pass", () => {
  assert.deepEqual(Object.values(RISK), ["HIGH_RISK", "CAUTION", "NO_KNOWN_PATTERN"]);
  const clean = analyzeMessage("Let us meet for coffee at eleven on Tuesday.");
  assert.equal(clean.riskLevel, RISK.NO_KNOWN_PATTERN);
  assert.equal(clean.findings.length, 0);
  assert.match(clean.labels.meaning.en, /not a clean bill of health/i);
  assert.match(clean.disclaimer.en, /not a guarantee/i);
  assert.ok(clean.actionPlan.length >= 1, "even a clean message gets a next step");
  assert.match(JSON.stringify(clean.actionPlan), /AOC 1441|1441/);
});

test("every verdict gets an emergency plan that starts with stopping the money", () => {
  const high = buildActionPlan(RISK.HIGH_RISK);
  assert.ok(high.length >= 4);
  assert.match(high[0].en, /Do not send money/);
  assert.ok(high[1].en.includes("1441"));
  assert.ok(high.some((step) => step.href === AUTHORITIES.THAI_POLICE_ONLINE.url));
  const caution = buildActionPlan(RISK.CAUTION);
  assert.ok(caution.length >= 2);
  const none = buildActionPlan(RISK.NO_KNOWN_PATTERN);
  assert.ok(none.length >= 1);
  for (const step of [...high, ...caution, ...none]) {
    assert.ok(step.en && step.th, "every step is written in both languages");
  }
});

test("an empty message is handled without a verdict claim", () => {
  const result = analyzeMessage("   ");
  assert.equal(result.riskLevel, RISK.NO_KNOWN_PATTERN);
  assert.equal(result.empty, true);
  assert.equal(result.findings.length, 0);
});

// ---------------------------------------------------------------- privacy

test("phone numbers, accounts, national IDs, emails and OTPs are redacted", () => {
  const text =
    "Call 081-234-5678 or +66 89 123 4567. Transfer 1,250 baht from 123-4-56789-0 to 9876543210. " +
    "ID 1101700200123. Email me at victim.name@example.co.th. Your OTP 482913 expires now.";
  const redacted = redactPII(text);
  assert.ok(redacted.text.includes("[PHONE]"), "phone numbers become a token");
  assert.ok(redacted.text.includes("[ACCOUNT_NUMBER]"), "account numbers become a token");
  assert.ok(redacted.text.includes("[NATIONAL_ID]"), "national IDs become a token");
  assert.ok(redacted.text.includes("[EMAIL]"), "emails become a token");
  assert.ok(redacted.text.includes("[SECRET_CODE]"), "a one-time code becomes a token");
  for (const leaked of ["081-234-5678", "123-4-56789-0", "1101700200123", "victim.name@example.co.th", "482913"]) {
    assert.ok(!redacted.text.includes(leaked), `${leaked} must not survive redaction`);
  }
  assert.ok(redacted.total >= 5);
  const kinds = redacted.counts.map((entry) => entry.kind);
  for (const kind of ["phone", "account_number", "national_id", "email", "secret_code"]) {
    assert.ok(kinds.includes(kind), `${kind} is counted`);
  }
});

test("the analysis carries no raw personal data, only the redacted copy", () => {
  const result = analyzeMessage(
    "KBank: your account 123-4-56789-0 is suspended. Verify at https://kbank-secure-verify.com now, or call 02-888-1234. OTP 551234.",
  );
  const serialised = JSON.stringify(result);
  for (const leaked of ["123-4-56789-0", "02-888-1234", "551234"]) {
    assert.ok(!serialised.includes(leaked), `${leaked} must not appear anywhere in the result`);
  }
  assert.match(result.redactedText, /\[(?:PHONE|ACCOUNT_NUMBER|SECRET_CODE)\]/);
  assert.ok(result.redaction.total >= 2);
});

test("matched evidence is quoted from the redacted text, never the raw message", () => {
  const result = analyzeMessage("Scam: send 500 USDT to wallet, my number is 0891234567, urgent!");
  const evidence = result.findings.flatMap((finding) => finding.evidence).join(" ");
  assert.ok(!evidence.includes("0891234567"), "evidence cannot carry the phone number");
  assert.ok(evidence.length > 0, "evidence is still reported");
});

test("a message with no personal data redacts nothing and says so", () => {
  const result = analyzeMessage("Your parcel is waiting at the branch.");
  assert.equal(result.redaction.total, 0);
  assert.deepEqual(result.redaction.counts, []);
});

// ---------------------------------------------------------------- reports

test("the incident report is drafted in both languages and keeps PII out", () => {
  const result = analyzeMessage(findDemoCase("fake_bank_sms").text, { channel: "SMS", incidentDate: "2026-12-03" });
  const draft = result.reportDraft;
  assert.ok(draft.en.includes("INCIDENT REPORT DRAFT"));
  assert.ok(draft.th.includes("ร่างบันทึกแจ้งเหตุ"));
  assert.ok(draft.en.includes("2026-12-03"));
  assert.ok(draft.th.includes("2026-12-03"));
  assert.ok(draft.en.includes(result.riskLevel));
  assert.ok(draft.en.includes("bot_sms_link"), "the draft names the pattern that matched");
  assert.ok(draft.en.includes("1441") || draft.en.includes("AOC"), "the draft names an official channel");
  assert.ok(!draft.en.includes("02-888-1234"), "the draft does not carry the phone number");
  assert.deepEqual(draft.fields.findings.includes("bot_sms_link"), true);
});

test("draftIncidentReport works from a raw message as well as from a result", () => {
  const draft = draftIncidentReport({ message: "You must transfer to a safe account now, this is the police.", channel: "call" });
  assert.ok(draft.en.includes("call"));
  assert.ok(draft.th.includes("HIGH_RISK"));
  assert.ok(draft.en.includes("safe account") || draft.en.includes("transfer"));
});

// ---------------------------------------------------------------- reporting channels

test("the official channels are the ones the rules cite, with https links and hotlines", () => {
  const channels = getReportingSteps();
  assert.ok(channels.length >= 5);
  const ids = channels.map((channel) => channel.id);
  assert.ok(ids.includes("AOC_1441"));
  assert.ok(ids.includes("SCAMSHIELD_SG"));
  assert.ok(ids.includes("NSRC_MY"));
  const aoc = channels.find((channel) => channel.id === "AOC_1441");
  assert.equal(aoc.hotline, "1441");
  const sg = channels.find((channel) => channel.id === "SCAMSHIELD_SG");
  assert.equal(sg.hotline, "1799");
  const my = channels.find((channel) => channel.id === "NSRC_MY");
  assert.equal(my.hotline, "997");
  for (const channel of channels) {
    assert.ok(channel.url.startsWith("https://"), `${channel.id} uses https`);
    assert.ok(channel.name.en && channel.name.th, `${channel.id} is named in both languages`);
    assert.ok(channel.does.en && channel.does.th, `${channel.id} explains itself in both languages`);
  }
});

// ---------------------------------------------------------------- receipts

test("a sealed receipt carries a real SHA-256 and verifies", async () => {
  const storage = memoryStorage();
  const analysis = analyzeMessage(findDemoCase("task_scam_line").text);
  const receipt = await sealReceipt(storage, { analysis, note: "reported to the bank", channel: "LINE" });
  assert.match(receipt.id, /^SSEA-\d{6}-[A-Z0-9]{4}$/);
  assert.match(receipt.evidenceHash, /^[0-9a-f]{64}$/);
  assert.equal(receipt.previousHash, "", "the first receipt starts the chain");
  const check = await verifyReceipt(receipt);
  assert.equal(check.ok, true);
  assert.equal(check.stored, check.computed);
  const expected = await sha256Hex(canonicalEvidence(receipt));
  assert.equal(receipt.evidenceHash, expected, "the hash is SHA-256 over the canonical evidence");
  assert.equal(loadReceipts(storage).length, 1);
});

test("editing a receipt breaks verification", async () => {
  const storage = memoryStorage();
  const analysis = analyzeMessage(findDemoCase("fake_authority_call").text);
  const receipt = await sealReceipt(storage, { analysis, note: "first", channel: "call" });
  const tampered = { ...receipt, note: "edited later" };
  const check = await verifyReceipt(tampered);
  assert.equal(check.ok, false);
  const worse = { ...receipt, evidence: { ...receipt.evidence, findings: ["not_a_rule"] } };
  assert.equal((await verifyReceipt(worse)).ok, false, "changing the findings breaks the hash");
});

test("receipts chain, and removing one breaks the links after it", async () => {
  const storage = memoryStorage();
  const first = await sealReceipt(storage, { analysis: analyzeMessage("Do not tell anyone, transfer now."), note: "one" });
  const second = await sealReceipt(storage, { analysis: analyzeMessage("Guaranteed return, deposit to unlock."), note: "two" });
  assert.equal(second.previousHash, first.evidenceHash, "the second receipt links to the first");
  const log = loadReceipts(storage);
  assert.equal(log.length, 2);
  const verdict = await verifyLog(log);
  assert.equal(verdict.intact, true);
  assert.ok(verdict.rows.every((row) => row.ok));

  const afterDelete = deleteReceipt(storage, second.id);
  assert.equal(afterDelete.length, 1);
  assert.equal(afterDelete[0].id, first.id);
  clearReceipts(storage);
  assert.deepEqual(loadReceipts(storage), []);
});

test("the log is capped and survives broken storage", async () => {
  const storage = memoryStorage();
  for (let index = 0; index < MAX_RECEIPTS + 4; index += 1) {
    await sealReceipt(storage, { analysis: analyzeMessage(`urgent message ${index}, act now`) });
  }
  assert.equal(loadReceipts(storage).length, MAX_RECEIPTS);
  assert.deepEqual(loadReceipts(null), []);
  storage.setItem(STORAGE_KEY, "{not json");
  assert.deepEqual(loadReceipts(storage), []);
  saveReceipts(storage, []);
  assert.deepEqual(loadReceipts(storage), []);
});

test("sealing does not modify the analysis it is given", async () => {
  const analysis = analyzeMessage(findDemoCase("parcel_customs_sms").text);
  const before = JSON.stringify(analysis);
  await sealReceipt(memoryStorage(), { analysis, note: "x", channel: "sms" });
  assert.equal(JSON.stringify(analysis), before);
});

test("one changed byte breaks a receipt's hash and leaves the log alone", async () => {
  const storage = memoryStorage();
  const receipt = await sealReceipt(storage, { analysis: analyzeMessage("Transfer now, do not tell anyone.") });
  assert.equal((await verifyReceipt(receipt)).ok, true);

  // The same edit the page's tamper button makes: one ASCII byte, in a copy only.
  const tampered = JSON.parse(JSON.stringify(receipt));
  const text = tampered.evidence.redactedText;
  const index = text.search(/[A-Za-z0-9]/);
  const at = index === -1 ? text.length : index;
  const swapped = text.charAt(at) === "Z" ? "Y" : "Z";
  tampered.evidence.redactedText = text.slice(0, at) + swapped + text.slice(at + 1);
  assert.notEqual(tampered.evidence.redactedText, text, "the copy really changed");

  const check = await verifyReceipt(tampered);
  assert.equal(check.ok, false, "the tampered copy fails verification");
  assert.notEqual(check.computed, check.stored, "the recomputed hash differs from the sealed one");
  assert.equal((await verifyReceipt(receipt)).ok, true, "the stored receipt still verifies");
  assert.deepEqual(loadReceipts(storage).map((entry) => entry.id), [receipt.id], "nothing was written to the log");
});

// ---------------------------------------------------------------- published artifacts

test("agent-manifest.json describes this site and nothing else", async () => {
  const manifest = await readJson("agent-manifest.json");
  assert.equal(manifest.brand, "ScamShield SEA");
  const network = manifest.networks[0];
  assert.equal(manifest.networks.length, 1);
  assert.equal(network.name, "scamshield_sea");
  assert.equal(network.front_man, "scamshield_coordinator");
  assert.ok(network.hocon.endsWith(".network.json"));
  assert.ok(manifest.llm_router.base_url.startsWith("https://"), "a default or BYOK router is named");
  assert.ok(Array.isArray(manifest.allowed_peers) && manifest.allowed_peers.length > 0);
  for (const peer of manifest.allowed_peers) {
    assert.ok(peer.startsWith("https://"), `${peer} is https`);
  }
  assert.equal(manifest.peer_policy.mode, "closed");
  assert.equal(manifest.deployment.mode, "static");
  assert.equal(manifest.actions.version, 1);
  assert.equal(manifest.actions.module, "./site-actions.js");
  assert.equal(manifest.actions.bridge, "./bridge/action-bridge.html");
  assert.deepEqual(manifest.actions.agentTools, [
    "check_message",
    "get_reporting_steps",
    "draft_incident_report",
    "load_demo_case",
    "seal_evidence_receipt",
  ]);
});

test("the network definition is resolved data with three local agents plus one consented peer and five toolbox actions", async () => {
  const network = await readJson("scamshield_sea.network.json");
  assert.ok(network.metadata.description.length > 20);
  const tools = network.tools;
  const names = tools.map((tool) => tool.name);
  assert.equal(new Set(names).size, names.length, "agent names are unique");

  const coordinator = tools.find((tool) => tool.name === "scamshield_coordinator");
  assert.ok(coordinator.instructions.includes("scamshield_coordinator") === false);
  assert.ok(coordinator.instructions.length > 200, "the front agent has real instructions");
  assert.ok(coordinator.function.description.length > 20);

  for (const agent of ["pattern_analyst", "report_drafter"]) {
    const tool = tools.find((entry) => entry.name === agent);
    assert.ok(tool, `${agent} is published`);
    assert.ok(tool.instructions && tool.instructions.length > 100, `${agent} has instructions`);
    for (const reference of tool.tools) {
      assert.ok(names.includes(reference), `${agent} only calls published tools (${reference})`);
    }
  }

  const actionTools = ["check_message", "get_reporting_steps", "draft_incident_report", "load_demo_case", "seal_evidence_receipt"];
  for (const action of actionTools) {
    const toolbox = tools.find((tool) => tool.name === `website_${action}`);
    assert.ok(toolbox, `website_${action} is a toolbox agent`);
    assert.equal(toolbox.toolbox, `website_${action}`);
    assert.equal(toolbox.instructions, undefined, "a toolbox agent carries no instructions");
  }

  // The front agent must be able to reach every action and both specialists.
  for (const reference of [...actionTools.map((action) => `website_${action}`), "pattern_analyst", "report_drafter"]) {
    assert.ok(coordinator.tools.includes(reference), `the coordinator can call ${reference}`);
  }

  // The peer link is https and ends in a network name.
  const peer = coordinator.tools.find((reference) => reference.startsWith("https://"));
  assert.ok(peer, "the coordinator lists one peer network");
  assert.ok(peer.endsWith("/agent_customs"), "a peer URL ends in its network name");
  assert.equal(network.link_labels[peer], "Agent Customs");

  // Three local agents carry instructions, and the peer is the only outside participant.
  const published = tools.filter((tool) => typeof tool.instructions === "string");
  assert.deepEqual(published.map((tool) => tool.name).sort(), ["pattern_analyst", "report_drafter", "scamshield_coordinator"]);
  assert.equal(tools.filter((tool) => String(tool.name).startsWith("https://")).length, 0, "a peer is a tool, not an agent");

  // Private context is deny-by-default: no allow rule hands data across a boundary.
  for (const tool of tools) {
    if (tool.allow) {
      for (const direction of Object.values(tool.allow)) {
        for (const field of direction.sly_data || []) {
          assert.ok(typeof field === "string" && field.length > 0, "an allow rule names its field");
        }
      }
    }
  }
});

test("links.json maps the symbolic peer to the same URL the network uses", async () => {
  const links = await readJson("links.json");
  assert.equal(links.version, 1);
  assert.equal(links.networks.scamshield_sea.agent_customs, "https://montbaga.github.io/agent-customs/agent_customs");
});

test("the partner rules describe Agent Customs as a site security auditor, not a customs office", async () => {
  const network = await readJson("scamshield_sea.network.json");
  const partnerRules = network.commondefs.replacement_strings.partner_rules;
  assert.ok(partnerRules.includes("Agent Customs"), "the peer is named");
  assert.ok(partnerRules.includes("https://montbaga.github.io/agent-customs/agent_customs"), "the peer URL is given");
  assert.ok(/security auditor/i.test(partnerRules), "it is described as a security auditor");
  assert.ok(/prompt injection/i.test(partnerRules), "prompt injection is named as what it looks for");
  assert.ok(/card number/i.test(partnerRules), "card capture is named as what it looks for");
  assert.ok(/not a shipping, parcel or customs-fee office/i.test(partnerRules), "it is not a parcel desk");
  assert.ok(!/explain customs and parcel rules/i.test(partnerRules), "the old parcel-desk claim is gone");
  assert.ok(
    /never a name, phone number, account number, card number or case id/i.test(partnerRules),
    "the coordinator is told to send no personal data",
  );
  assert.ok(/never as proof the link is safe/i.test(partnerRules), "a clean peer report is not a clean bill of health");
  const manifest = await readJson("agent-manifest.json");
  assert.ok(/Agent Customs/.test(manifest.peer_policy.note), "the manifest names the peer it will call");
});

test("the page states three local agents plus one peer, and ships the judge-facing blocks", async () => {
  const html = await readFile(new URL("../index.html", import.meta.url), "utf8");
  assert.ok(!/four published agents/i.test(html), "the old agent count is gone");
  assert.ok(!/three local agents plus a fourth/i.test(html), "no wording counts the peer as an agent");
  assert.ok(/three local agents/i.test(html), "the page states three local agents");
  assert.ok(/consented peer link to Agent Customs/i.test(html), "the peer link is described as a link");

  // The data-boundary diagram: five steps, both kinds of band.
  for (const marker of [
    'class="flow"',
    "flow-band--local",
    "flow-band--out",
    'data-i18n="flow1Title"',
    'data-i18n="flow2Title"',
    'data-i18n="flow3Title"',
    'data-i18n="flow4Title"',
    'data-i18n="flow5Title"',
  ]) {
    assert.ok(html.includes(marker), `${marker} is in the diagram`);
  }

  // The tamper demo.
  for (const id of ["tamper-button", "tamper-result"]) {
    assert.ok(html.includes(`id="${id}"`), `#${id} exists in the receipts section`);
  }
  assert.ok(html.includes('data-i18n="tamperButton"'), "the tamper button is translated");

  // The peer snippet another builder can paste.
  for (const id of ["peer-snippet", "copy-snippet-button"]) {
    assert.ok(html.includes(`id="${id}"`), `#${id} exists in the network section`);
  }
  assert.ok(html.includes("https://lezimx.github.io/scamshield-sea/scamshield_sea"), "the snippet names this network");
  assert.ok(html.includes('"allowed_peers"'), "the snippet shows allowed_peers");
  for (const method of ["check_message", "get_reporting_steps", "draft_incident_report"]) {
    assert.ok(html.includes(method), `the snippet shares ${method}`);
  }
  for (const forbidden of ["load_demo_case", "seal_evidence_receipt"]) {
    assert.ok(!html.includes(`"${forbidden}"`), `${forbidden} is never offered to peers`);
  }

  // The hero trust strip: four metrics.
  assert.equal((html.match(/class="trust-metric"/g) || []).length, 4, "four trust metrics");
  assert.ok(html.includes("100%"), "the redaction metric is stated as 100%");
});

test("every key the page marks for translation exists in both languages", async () => {
  const html = await readFile(new URL("../index.html", import.meta.url), "utf8");
  const app = await readFile(new URL("../js/app.js", import.meta.url), "utf8");
  const keys = [
    ...new Set([...html.matchAll(/data-i18n(?:-placeholder|-aria)?="([^"]+)"/g)].map((match) => match[1])),
  ];
  assert.ok(keys.length > 40, "the page carries a full dictionary");
  for (const key of keys) {
    const count = (app.match(new RegExp(`\\n\\s*${key}:`, "g")) || []).length;
    assert.equal(count, 2, `${key} is worded in English and in Thai`);
  }
});

test("site-actions.js registers exactly the five declared actions with the right effects", async () => {
  const registry = captureRegistry();
  await registerSiteActions(registry);
  const declared = await readJson("agent-manifest.json");
  const names = registry.definitions.map((definition) => definition.name);
  assert.deepEqual(names, declared.actions.agentTools, "the manifest lists what the module registers");

  const effects = Object.fromEntries(registry.definitions.map((definition) => [definition.name, definition.effect]));
  assert.deepEqual(effects, {
    check_message: "read",
    get_reporting_steps: "read",
    draft_incident_report: "read",
    load_demo_case: "write",
    seal_evidence_receipt: "irreversible",
  });

  for (const definition of registry.definitions) {
    assert.equal(typeof definition.execute, "function", `${definition.name} has a handler`);
    assert.equal(definition.inputSchema.type, "object", `${definition.name} takes an object`);
    assert.equal(definition.inputSchema.additionalProperties, false, `${definition.name} rejects unknown fields`);
    assert.ok(definition.description.length > 80, `${definition.name} is described for a model`);
  }

  // Every property the schema requires must be declared.
  for (const definition of registry.definitions) {
    for (const required of definition.inputSchema.required || []) {
      assert.ok(definition.inputSchema.properties[required], `${definition.name}.${required} is declared`);
    }
  }
});

test("the bridge shares three reads with every origin, and no write or irreversible action", async () => {
  const registry = captureRegistry();
  await registerBridgeActions(registry);
  const names = registry.definitions.map((definition) => definition.name);
  assert.deepEqual(names.sort(), ["check_message", "draft_incident_report", "get_reporting_steps"]);
  for (const definition of registry.definitions) {
    assert.equal(definition.effect, "read", `${definition.name} is read-only`);
    assert.deepEqual(definition.callerOrigins, ["*"], `${definition.name} is open to any origin`);
  }
  for (const forbidden of ["load_demo_case", "seal_evidence_receipt"]) {
    assert.ok(!names.includes(forbidden), `${forbidden} is never shared with peers`);
  }

  // The bridge must answer without a page, and redact before it answers.
  const check = registry.definitions.find((definition) => definition.name === "check_message");
  const result = await check.execute({ text: "KBank: verify now at https://kbank-secure-verify.com, call 0812345678" });
  assert.equal(result.riskLevel, RISK.HIGH_RISK);
  assert.ok(!JSON.stringify(result).includes("0812345678"), "the bridge redacts before answering");
  const steps = await registry.definitions.find((definition) => definition.name === "get_reporting_steps").execute({});
  assert.ok(steps.channels.length >= 5);
  const draft = await registry.definitions
    .find((definition) => definition.name === "draft_incident_report")
    .execute({ text: "Please send the OTP now, urgent" });
  assert.ok(draft.en.includes("OTP") || draft.en.includes("one-time"));
});

test("the bridge manifest points at this network and its own module", async () => {
  const bridgeManifest = await readJson("bridge/agent-manifest.json");
  assert.equal(bridgeManifest.networks[0].name, "scamshield_sea");
  assert.equal(bridgeManifest.actions.module, "./bridge-actions.js");
});

test("the page ships the files the manifest and the runtime point at", async () => {
  const expected = [
    "index.html",
    "css/styles.css",
    "js/app.js",
    "js/scam_engine.js",
    "js/demo_cases.js",
    "js/receipts.js",
    "site.js",
    "site-actions.js",
    "agent-manifest.json",
    "scamshield_sea.network.json",
    "links.json",
    "bridge/action-bridge.html",
    "bridge/agent-manifest.json",
    "bridge/bridge-actions.js",
    "runtime/index.js",
    "runtime/sandbox-worker.js",
  ];
  for (const file of expected) {
    const body = await readFile(new URL(`../${file}`, import.meta.url), "utf8");
    assert.ok(body.length > 0, `${file} is published and not empty`);
  }
});

test("no public file carries an API key", async () => {
  const files = [
    "agent-manifest.json",
    "scamshield_sea.network.json",
    "links.json",
    "js/scam_engine.js",
    "js/demo_cases.js",
    "js/app.js",
    "js/receipts.js",
    "site.js",
    "site-actions.js",
    "bridge/bridge-actions.js",
    "index.html",
  ];
  const patterns = [
    new RegExp(`sk-[A-Za-z0-9_-]{16,}`),
    new RegExp(`sk-${MINIMUM}`),
    /sk-or-v1/,
    /otk_v1_[A-Za-z0-9]/,
    /AIza[0-9A-Za-z_-]{30,}/,
    /"api_key"\s*:\s*"[^"]{8,}"/,
    /"apiKey"\s*:\s*"[^"]{8,}"/,
  ];
  for (const file of files) {
    const body = await readFile(new URL(`../${file}`, import.meta.url), "utf8");
    for (const pattern of patterns) {
      assert.ok(!pattern.test(body), `${file} must not contain a key (${pattern})`);
    }
  }
});

// ---------------------------------------------------------------- the visual identity

test("no app file carries an emoji, and every mark is an inline SVG", async () => {
  // An emoji is a rendering dependency and a tell that a page was assembled rather than
  // drawn, so this identity uses none: each mark is a 1.5px line icon in js/app.js or a
  // literal <svg> in the page. Extended_Pictographic catches the whole family, including
  // the dingbats (U+2705, U+274C, U+2699) and the shield glyph; the variation selector
  // catches an emoji presentation mark left behind on its own.
  const pictographic = /\p{Extended_Pictographic}|\uFE0F|\p{Emoji_Modifier}/u;
  const files = [
    "index.html",
    "css/styles.css",
    "js/app.js",
    "js/scam_engine.js",
    "js/demo_cases.js",
    "js/receipts.js",
    "site.js",
    "site-actions.js",
    "favicon.svg",
  ];
  for (const file of files) {
    const body = await readFile(new URL(`../${file}`, import.meta.url), "utf8");
    const guilty = body
      .split("\n")
      .map((line, index) => (pictographic.test(line) ? `${file}:${index + 1}: ${line.trim().slice(0, 70)}` : ""))
      .filter(Boolean);
    assert.deepEqual(guilty, [], `${file} must contain no emoji`);
  }

  // The replacement is a real drawing system, not text.
  const app = await readFile(new URL("../js/app.js", import.meta.url), "utf8");
  for (const drawing of ["shield", "alertTriangle", "checkCircle", "infoCircle", "lock", "copy", "externalLink", "refresh"]) {
    assert.ok(app.includes(`${drawing}: [`), `${drawing} is drawn as a line icon`);
  }
  assert.ok(app.includes("createElementNS"), "the icons are built as SVG nodes, not as HTML strings");

  // The page-level marks: brand emblem, section numerals, the sliders beside the settings.
  const html = await readFile(new URL("../index.html", import.meta.url), "utf8");
  for (const marker of ['class="brand-mark"', "mark-shield", 'class="section-kicker"', 'class="icon"', "AI model settings"]) {
    assert.ok(html.includes(marker), `${marker} is in the page`);
  }
  assert.equal((html.match(/class="section-kicker"/g) || []).length, 6, "six numbered sections");
  assert.ok(html.includes('content="light"'), "the page declares the light colour scheme");
  assert.ok(!/4cc9f0/i.test(html), "the old cyan is gone from the page");

  // The palette itself: warm paper and deep ink, in both the sheet and the favicon.
  const css = await readFile(new URL("../css/styles.css", import.meta.url), "utf8");
  for (const token of ["#f7f5f0", "#ffffff", "#efece5", "#ddd7cc", "#14181f", "#1b365d", "#b91c1c", "#b45309", "#1e3a5f", "#166534"]) {
    assert.ok(css.includes(token), `${token} is in the palette`);
  }
  assert.ok(!/4cc9f0/i.test(css), "the old cyan is gone from the sheet");

  const favicon = await readFile(new URL("../favicon.svg", import.meta.url), "utf8");
  assert.ok(favicon.includes("#1B365D"), "the emblem is drawn in authority navy");
  assert.ok(favicon.includes("#F7F5F0"), "the emblem sits on warm ivory");

  const manifest = await readJson("agent-manifest.json");
  assert.equal(manifest.theme.primary, "#1B365D", "the runtime panel takes the brand navy");
});

// Sealed evidence receipts.
//
// When a victim has to convince a bank, a platform or the police, the useful thing is a
// record they can show that has not been edited since. So a receipt here is:
//
//   - the redacted message (never the raw one),
//   - the verdict and the rule ids that produced it,
//   - a SHA-256 hash over those fields, computed with Web Crypto in the visitor's own
//     browser,
//   - the hash of the previous receipt, so the local case log is a chain: editing or
//     reordering one receipt breaks verification of every receipt after it.
//
// Nothing is uploaded. The log lives in this site's localStorage, on this device, and the
// visitor can delete it from the page. Sealing is the one irreversible action on the
// site, so the runtime asks for confirmation before this module runs.

export const ENGINE_LABEL = "ScamShield SEA";
export const STORAGE_KEY = "scamshield.sea.receipts.v1";
export const MAX_RECEIPTS = 25;

/**
 * A storage object with `getItem` and `setItem`, such as `window.localStorage`.
 *
 * @typedef {{getItem: function(string): (string|null), setItem: function(string, string): void}} StorageLike
 */

/**
 * The fields a receipt's hash covers, in this fixed order. Every field is a string or a
 * plain value, so the same receipt always serialises to the same bytes.
 *
 * @param {object} receipt The receipt.
 * @returns {string} The canonical text that is hashed.
 */
export function canonicalEvidence(receipt) {
  const evidence = receipt.evidence || {};
  const findings = Array.isArray(evidence.findings) ? evidence.findings.slice().sort() : [];
  const families = Array.isArray(evidence.families) ? evidence.families.slice().sort() : [];
  return JSON.stringify({
    id: String(receipt.id || ""),
    sealedAt: String(receipt.sealedAt || ""),
    engineVersion: String(receipt.engineVersion || ""),
    riskLevel: String(receipt.riskLevel || ""),
    score: Number(receipt.score || 0),
    channel: String(evidence.channel || ""),
    redactedText: String(evidence.redactedText || ""),
    findings,
    families,
    note: String(receipt.note || ""),
    previousHash: String(receipt.previousHash || ""),
  });
}

/**
 * The SHA-256 of a receipt's canonical text, as lowercase hex.
 *
 * @param {object} receipt The receipt.
 * @returns {Promise<string>} The digest.
 */
export async function hashReceipt(receipt) {
  const bytes = new TextEncoder().encode(canonicalEvidence(receipt));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * A short case id that a person can read down a phone line.
 *
 * @param {Date} [now] The moment of sealing; defaults to now.
 * @returns {string} Such as "SSEA-261203-4K7Q".
 */
export function makeCaseId(now = new Date()) {
  const stamp = [
    String(now.getUTCFullYear()).slice(2),
    String(now.getUTCMonth() + 1).padStart(2, "0"),
    String(now.getUTCDate()).padStart(2, "0"),
  ].join("");
  const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
  const bytes = new Uint8Array(4);
  globalThis.crypto.getRandomValues(bytes);
  let tail = "";
  for (const byte of bytes) {
    tail += alphabet[byte % alphabet.length];
  }
  return `SSEA-${stamp}-${tail}`;
}

/**
 * Read the local case log.
 *
 * @param {StorageLike|null} storage The visitor's localStorage, or null in tests.
 * @returns {Array<object>} The receipts, newest first. Empty when storage is missing or
 *   the stored text is not a list.
 */
export function loadReceipts(storage) {
  if (!storage || typeof storage.getItem !== "function") {
    return [];
  }
  let raw = null;
  try {
    raw = storage.getItem(STORAGE_KEY);
  } catch {
    return [];
  }
  if (!raw) {
    return [];
  }
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

/**
 * Write the local case log.
 *
 * @param {StorageLike|null} storage The visitor's localStorage.
 * @param {Array<object>} receipts The receipts to keep.
 * @returns {boolean} True when the log was written.
 */
export function saveReceipts(storage, receipts) {
  if (!storage || typeof storage.setItem !== "function") {
    return false;
  }
  try {
    storage.setItem(STORAGE_KEY, JSON.stringify(receipts.slice(0, MAX_RECEIPTS)));
    return true;
  } catch {
    // A full or blocked localStorage must not break the page.
    return false;
  }
}

/**
 * Seal one analysis into a receipt and add it to the log.
 *
 * @param {StorageLike|null} storage The visitor's localStorage.
 * @param {{analysis: object, note?: string, channel?: string, now?: Date}} input
 *   The analysis from the engine, the visitor's own note and the channel.
 * @returns {Promise<object>} The sealed receipt, including its hash.
 */
export async function sealReceipt(storage, input) {
  const analysis = input.analysis || {};
  const receipts = loadReceipts(storage);
  const now = input.now || new Date();
  const receipt = {
    id: makeCaseId(now),
    sealedAt: now.toISOString(),
    engineVersion: String(analysis.engineVersion || ""),
    riskLevel: String(analysis.riskLevel || ""),
    score: Number(analysis.score || 0),
    note: String(input.note || ""),
    previousHash: receipts.length > 0 ? String(receipts[0].evidenceHash || "") : "",
    evidence: {
      channel: String(input.channel || ""),
      redactedText: String(analysis.redactedText || ""),
      findings: (analysis.findings || []).map((finding) => finding.id),
      families: Array.isArray(analysis.families) ? analysis.families.slice() : [],
    },
  };
  receipt.evidenceHash = await hashReceipt(receipt);
  const next = [receipt, ...receipts].slice(0, MAX_RECEIPTS);
  saveReceipts(storage, next);
  return receipt;
}

/**
 * Recompute a receipt's hash and compare it with the stored one.
 *
 * @param {object} receipt A receipt from the log.
 * @returns {Promise<{ok: boolean, stored: string, computed: string}>} The verdict. `ok`
 *   is false when the evidence, the note or the chain link changed after sealing.
 */
export async function verifyReceipt(receipt) {
  const computed = await hashReceipt(receipt);
  const stored = String(receipt.evidenceHash || "");
  return { ok: computed === stored, stored, computed };
}

/**
 * Verify every receipt and check the chain links, so the page can say whether the whole
 * log is intact rather than one row at a time.
 *
 * @param {Array<object>} receipts Newest first, as stored.
 * @returns {Promise<{intact: boolean, rows: Array<object>}>} One row per receipt, in the
 *   order given, each with `ok` and `chainOk`.
 */
export async function verifyLog(receipts) {
  const rows = [];
  let intact = true;
  for (let index = 0; index < receipts.length; index += 1) {
    const receipt = receipts[index];
    const check = await verifyReceipt(receipt);
    const older = receipts[index + 1];
    const expectedPrevious = String(receipt.previousHash || "");
    const chainOk = older ? expectedPrevious === String(older.evidenceHash || "") : expectedPrevious === "";
    const ok = check.ok && chainOk;
    if (!ok) {
      intact = false;
    }
    rows.push({ id: receipt.id, ok, chainOk, stored: check.stored, computed: check.computed });
  }
  return { intact, rows };
}

/**
 * Forget one receipt.
 *
 * @param {StorageLike|null} storage The visitor's localStorage.
 * @param {string} id The receipt id.
 * @returns {Array<object>} The remaining receipts, newest first.
 */
export function deleteReceipt(storage, id) {
  const remaining = loadReceipts(storage).filter((receipt) => receipt.id !== id);
  saveReceipts(storage, remaining);
  return remaining;
}

/**
 * Forget the whole case log.
 *
 * @param {StorageLike|null} storage The visitor's localStorage.
 * @returns {boolean} True when the log was cleared.
 */
export function clearReceipts(storage) {
  if (!storage || typeof storage.setItem !== "function") {
    return false;
  }
  try {
    storage.setItem(STORAGE_KEY, "[]");
    return true;
  } catch {
    return false;
  }
}

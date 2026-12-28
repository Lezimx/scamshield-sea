// Mounts the published agent network inside the page.
//
// Load it with <script type="module" src="site.js"></script>, after js/app.js.
//
// The runtime runs the network from this folder, so the manifest, the network definition
// and site-actions.js all load from the same origin as the page. Two things are handed to
// the runtime here:
//
//   - onActionConfirm: the visitor's own dialog for this site's irreversible action
//     (sealing an evidence receipt). Before it runs, the visitor sees the verdict, the
//     number of redacted items and exactly what will be stored, in the page's language.
//   - onConsent: the runtime's own consent card, which names the destination origin
//     before any peer site is contacted. Nothing is relaxed.

import { App } from "./js/app.js";

/**
 * Boots the browser runtime in the page's assistant section.
 */
export class AssistantMount {
  /**
   * The first chat message once the visitor has a key.
   */
  static GREETING = "I can check a suspicious SMS, LINE message or call script against known Thai and Southeast Asian scam patterns, tell you the official reporting steps, draft an incident report in English and Thai, open one of the five demo cases in the page, and seal the result into a SHA-256 evidence receipt. Your phone number, accounts and ID are redacted before I see the text. I never say a message is safe.";

  /**
   * The words for this site's irreversible action. Sealing is irreversible because the
   * log is a hash chain: a receipt cannot be edited afterwards, only deleted.
   */
  static DIALOGS = {
    seal_evidence_receipt: {
      title: "Seal this check as evidence?",
      sentence:
        "This writes the redacted evidence and its SHA-256 hash into this browser's case log. It cannot be edited afterwards, only deleted, and nothing is uploaded.",
      confirm: "Seal the receipt",
      decline: "Don't seal",
    },
  };

  /**
   * Boot the runtime and report the result in the status line.
   *
   * @returns {Promise<object|null>} The runtime engine, or null when boot failed.
   */
  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;
      const needsKey = AssistantMount.needsKey(booted.engine);
      if (status) {
        status.textContent = needsKey
          ? "The agent network needs your own model key. Add it under AI model settings. Everything above works without it."
          : "Agent network connected. It calls the same actions as the buttons on this page.";
        if (needsKey) {
          status.setAttribute("data-needs-key", "true");
        }
      }
      if (!needsKey) {
        AssistantMount.greet();
      }
      return booted.engine;
    } catch (error) {
      // The page must keep working without the assistant.
      if (status) {
        status.textContent = "The agent network could not load. The workbench above still checks messages, drafts reports and seals receipts.";
      }
      console.error("Assistant startup failed", error);
      return null;
    }
  }

  /**
   * Whether the chat needs the visitor's key before it can answer. The same test the
   * runtime's "API key required" badge uses.
   *
   * @param {object} engine The runtime's engine.
   * @returns {boolean} True when the site uses a real model, does not pay for it, and has
   *   no key.
   */
  static needsKey(engine) {
    return !engine.mockLLM
      && !engine.publisherFundedLLM
      && (!engine.byokKey || engine.byokKey === "demo");
  }

  /**
   * Put this site's own first message in place of the runtime's.
   */
  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) {
      first.textContent = AssistantMount.GREETING;
    }
  }

  /**
   * Ask the visitor to confirm actions before they run.
   *
   * @param {Array<object>} items The actions waiting for confirmation, each with action,
   *   origin, effect and arguments.
   * @returns {Promise<boolean>} True when the visitor confirms.
   * @throws {Error} The site's refusal, when the action cannot be offered.
   */
  static async review(items) {
    const pageOrigin = new URL(document.URL).origin;
    // A chat form that bundles this site's irreversible action with others would skip the
    // details and the check, so nothing runs.
    if (items.length > 1) {
      for (const item of items) {
        if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
          throw new Error(
            `Nothing ran. "${AssistantMount.DIALOGS[item.action].confirm}" needs its own confirmation, so ask for that on its own.`,
          );
        }
      }
    }
    const own = items.length === 1 && items[0].origin === pageOrigin;
    if (!own || !Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      return AssistantMount.defaultReview(items);
    }
    const preview = App.page?.previewSeal(items[0].arguments || {}) || {};
    if (preview.refusal) {
      throw new Error(preview.refusal);
    }
    const words = AssistantMount.DIALOGS[items[0].action];
    const confirmed = await App.confirm({
      title: words.title,
      sentence: words.sentence,
      details: preview,
      exact: `${items[0].action} on ${items[0].origin} (${items[0].effect})\n${JSON.stringify(items[0].arguments, null, 2)}`,
      confirm: words.confirm,
      decline: words.decline,
    });
    AssistantMount.keepFocusInChat();
    return confirmed;
  }

  /**
   * Ask the visitor, with the runtime's consent card, whether to contact a partner site.
   *
   * @param {object} info What the card shows, such as the partner's label and the request.
   * @returns {Promise<string>} The card's answer, unchanged.
   */
  static async consent(info) {
    const decision = await AssistantMount.defaultConsent(info);
    AssistantMount.keepFocusInChat();
    return decision;
  }

  /**
   * Put focus back in the chat input when a dialog left it on the page body.
   */
  static keepFocusInChat() {
    if (document.activeElement === document.body || document.activeElement === null) {
      document.querySelector("#ns-input")?.focus();
    }
  }
}

// Boot only in a browser.
if (typeof window !== "undefined") {
  await AssistantMount.start();
}

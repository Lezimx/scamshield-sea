// Registers this website's operations with the agent runtime.
//
// agent-manifest.json loads this module through "actions.module", and only the names in
// "actions.agentTools" become model tools, called website_<name>.
//
// Every action wraps a method of the running page (App.page), so a visitor using the
// buttons and an agent calling a tool get the same answer from the same code. The
// business rules live in js/scam_engine.js, and the local case log in js/receipts.js.
//
// Effects:
//   read          check_message, get_reporting_steps, draft_incident_report
//   write         load_demo_case          (changes the page only; reversible)
//   irreversible  seal_evidence_receipt   (writes a hash-chained receipt the visitor
//                                          cannot edit, so the browser asks first)
import { App } from "./js/app.js";
import { DEMO_CASES } from "./js/demo_cases.js";

/**
 * Describes the scam desk's operations as actions the agents can call.
 */
class SiteActions {
  /**
   * Register every site action with the runtime.
   *
   * @param {object} actions The runtime registry facade with a register(definition) method.
   */
  static registerActions(actions) {
    actions.register(SiteActions.checkMessageAction());
    actions.register(SiteActions.getReportingStepsAction());
    actions.register(SiteActions.draftIncidentReportAction());
    actions.register(SiteActions.loadDemoCaseAction());
    actions.register(SiteActions.sealEvidenceReceiptAction());
  }

  /**
   * The page, which js/app.js created at load.
   *
   * @returns {object} The page controller.
   * @throws {Error} When the page has not started, which the runtime reports as a failure.
   */
  static page() {
    if (!App.page) {
      throw new Error("The page is not ready yet. Ask the visitor to reload, or use the workbench directly.");
    }
    return App.page;
  }

  /**
   * Describe a message argument, shared by the two actions that take one.
   *
   * @param {string} description What this text is.
   * @returns {object} The schema.
   */
  static messageField(description) {
    return {
      type: "string",
      minLength: 1,
      maxLength: 6000,
      description: description,
    };
  }

  /**
   * Describe the channel a message arrived on.
   *
   * @returns {object} The schema.
   */
  static channelField() {
    return {
      type: "string",
      enum: ["sms", "line", "whatsapp", "call", "email", "other"],
      description: "How the message reached the visitor, when they said. Optional.",
    };
  }

  /**
   * Check a message against the known scam patterns. Reads only: it changes nothing on
   * the page and returns the redacted result.
   *
   * @returns {object} The action definition.
   */
  static checkMessageAction() {
    return {
      name: "check_message",
      description:
        "Check one suspicious message (SMS, LINE, WhatsApp, email or a call script) against the built-in Thai and Southeast Asian scam patterns, with no model and no key. Returns the calibrated verdict HIGH_RISK, CAUTION or NO_KNOWN_PATTERN, the patterns that matched with the exact matched text and the official authority behind each, the emergency steps, an incident-report draft in English and Thai, and a count of the phone numbers, accounts, IDs and emails that were redacted locally before you saw the text. It never says a message is safe. Call it again for each new message; it does not remember earlier ones.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: {
          text: SiteActions.messageField(
            "The whole message as the visitor received it, including any link. Pass it unchanged; redaction happens inside this action.",
          ),
          channel: SiteActions.channelField(),
        },
      },
      execute: SiteActions.checkMessage,
    };
  }

  /**
   * Run the check through the page's own method.
   *
   * @param {object} args The validated arguments.
   * @returns {object} The analysis.
   */
  static checkMessage(args) {
    return SiteActions.page().checkMessage(args);
  }

  /**
   * The official reporting channels for Thailand, Singapore and Malaysia.
   *
   * @returns {object} The action definition.
   */
  static getReportingStepsAction() {
    return {
      name: "get_reporting_steps",
      description:
        "Read the official channels this site's rules cite: AOC 1441 (Thailand, 24 hours), the Bank of Thailand, Thai Police Online reporting, the Thai cyber police (1599), Singapore ScamShield (1799), Malaysia NSRC (997) and Thailand's PDPC, each with its hotline, URL and what it does. Use it when the visitor asks where to report, or together with check_message when money has already moved. Changes nothing.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: SiteActions.getReportingSteps,
    };
  }

  /**
   * Read the official channels from the page.
   *
   * @returns {object} The channels.
   */
  static getReportingSteps() {
    return SiteActions.page().getReportingSteps();
  }

  /**
   * Draft an incident report in English and Thai.
   *
   * @returns {object} The action definition.
   */
  static draftIncidentReportAction() {
    return {
      name: "draft_incident_report",
      description:
        "Draft a ready-to-paste incident report in English and Thai: date, channel, the verdict and its score, the redacted message, the patterns that matched, the official channels relied on, and what to ask the bank or police for. Pass the message text to report on a message the page is not showing; leave it out to report on the check already on the page. Reads only. The visitor's phone number, accounts and ID are redacted first, and the draft tells the officer they were withheld on purpose.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          text: SiteActions.messageField(
            "The message to report on. Leave it out to use the check already on the page.",
          ),
          channel: SiteActions.channelField(),
          incidentDate: {
            type: "string",
            format: "date",
            description: "The date the scam happened, YYYY-MM-DD. Leave it out for today.",
          },
        },
      },
      execute: SiteActions.draftIncidentReport,
    };
  }

  /**
   * Draft through the page, which also holds the current check.
   *
   * @param {object} args The validated arguments.
   * @returns {object} The drafts.
   */
  static draftIncidentReport(args) {
    return SiteActions.page().draftIncidentReport(args || {});
  }

  /**
   * Open one of the five demo cases in the workbench.
   *
   * @returns {object} The action definition.
   */
  static loadDemoCaseAction() {
    return {
      name: "load_demo_case",
      description:
        `Put one of the five demo messages in the workbench and run the check, so the visitor sees the verdict on the page as well as in this chat. Ids: ${DEMO_CASES.map((demo) => demo.id).join(", ")}. Four are real-shaped scams; legit_bank_alert is a genuine bank alert that the engine must not flag. This changes the page only and touches no data, but it replaces whatever the visitor typed, so use it when they ask to see a case.`,
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["caseId"],
        properties: {
          caseId: {
            type: "string",
            enum: DEMO_CASES.map((demo) => demo.id),
            description: "Which demo message to open.",
          },
        },
      },
      execute: SiteActions.loadDemoCase,
    };
  }

  /**
   * Open the case through the page.
   *
   * @param {object} args The validated arguments.
   * @returns {object} What the page now shows.
   */
  static loadDemoCase(args) {
    return SiteActions.page().loadDemoCase(args);
  }

  /**
   * Seal the current check into the local evidence log.
   *
   * @returns {object} The action definition.
   */
  static sealEvidenceReceiptAction() {
    return {
      name: "seal_evidence_receipt",
      description:
        "Seal the check currently on the page into this browser's evidence log: the redacted evidence plus a SHA-256 hash computed with Web Crypto, chained to the previous receipt, returned with the new case id. This cannot be undone: a receipt can be deleted but never edited, which is the point of it. The browser asks the visitor to confirm first. Use it only when they ask for a record to show their bank or the police; check_message must have run on the page first.",
      // "irreversible" makes the runtime open a confirmation dialog before execute runs.
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          note: {
            type: "string",
            maxLength: 200,
            description:
              "A note the visitor wants on the receipt, such as the number that called. Optional. Never put an account number, an ID number or an OTP here.",
          },
          channel: {
            type: "string",
            enum: ["sms", "line", "whatsapp", "call", "email", "other"],
            description: "How the message arrived. Defaults to the channel on the page.",
          },
        },
      },
      execute: SiteActions.sealEvidenceReceipt,
    };
  }

  /**
   * Seal through the page's own sealing path, so the hash is computed once.
   *
   * @param {object} args The validated, visitor-confirmed arguments.
   * @returns {Promise<object>} The receipt, or {ok: false, reason}.
   */
  static sealEvidenceReceipt(args) {
    return SiteActions.page().sealEvidenceReceipt(args || {});
  }
}

// The runtime calls the module's registerActions export.
export const registerActions = SiteActions.registerActions;

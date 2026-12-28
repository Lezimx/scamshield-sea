// The read actions this site shares with other agent sites, through its action bridge.
//
// bridge/agent-manifest.json loads this module in a hidden frame on this site's origin.
// The frame has no page, so nothing here imports js/app.js or touches the DOM: it uses
// the deterministic engine directly, which is the same code the page uses.
//
// What is shared, and what is not:
//   shared      check_message, get_reporting_steps, draft_incident_report
//   not shared  load_demo_case (it would rewrite the visitor's page) and
//               seal_evidence_receipt (irreversible), plus this site's local case log
//
// Unlike the reference example, these actions allow every caller origin ("*"), because a
// scam checker is only useful if the next site's agent can ask it. That is also why they
// are read-only: a caller can get a verdict, never a write and never a stored receipt.
import {
  analyzeMessage,
  draftIncidentReport,
  getReportingSteps,
  ENGINE_VERSION,
} from "../js/scam_engine.js";

/**
 * Shares three reads with any agent site that loads this site's network.
 */
class BridgeActions {
  /**
   * The sites allowed to call these actions. Any origin: these reads return a public
   * verdict over text the caller already has, and nothing about this visitor.
   */
  static CALLERS = ["*"];

  /**
   * Register the shared reads with the bridge's registry.
   *
   * @param {object} actions The runtime registry facade with a register(definition) method.
   */
  static registerActions(actions) {
    actions.register(BridgeActions.checkMessageAction());
    actions.register(BridgeActions.reportingStepsAction());
    actions.register(BridgeActions.draftReportAction());
  }

  /**
   * Check a message. Same rules, same thresholds, same answer as the page.
   *
   * @returns {object} The action definition.
   */
  static checkMessageAction() {
    return {
      name: "check_message",
      description:
        "Check one message against ScamShield SEA's built-in Thai and Southeast Asian scam patterns. Returns the verdict HIGH_RISK, CAUTION or NO_KNOWN_PATTERN, the matched patterns with their official authority, the emergency steps, the redacted text and the redaction count. It never says a message is safe. The caller's text is redacted here before it appears in the result.",
      effect: "read",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: {
          text: {
            type: "string",
            minLength: 1,
            maxLength: 6000,
            description: "The message to check, passed unchanged.",
          },
          channel: {
            type: "string",
            enum: ["sms", "line", "whatsapp", "call", "email", "other"],
            description: "How the message arrived. Optional.",
          },
        },
      },
      execute: BridgeActions.checkMessage,
    };
  }

  /**
   * Run the check.
   *
   * @param {object} args The validated arguments.
   * @returns {object} The analysis.
   */
  static checkMessage(args) {
    return analyzeMessage(String(args?.text || ""), { channel: String(args?.channel || "") });
  }

  /**
   * The official channels the rules cite.
   *
   * @returns {object} The action definition.
   */
  static reportingStepsAction() {
    return {
      name: "get_reporting_steps",
      description:
        "Read the official scam-reporting channels for Thailand, Singapore and Malaysia: AOC 1441, the Bank of Thailand, Thai Police Online, the Thai cyber police, ScamShield 1799 and NSRC 997, each with its hotline, URL and purpose.",
      effect: "read",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: BridgeActions.reportingSteps,
    };
  }

  /**
   * Read the channels.
   *
   * @returns {object} The channels.
   */
  static reportingSteps() {
    return { channels: getReportingSteps(), engineVersion: ENGINE_VERSION };
  }

  /**
   * Draft an incident report for a message the caller has.
   *
   * @returns {object} The action definition.
   */
  static draftReportAction() {
    return {
      name: "draft_incident_report",
      description:
        "Draft an incident report in English and Thai for one message: the verdict, the patterns that matched, the official channels to cite and what to ask the bank or police for. Personal details in the message are redacted before the draft is written. Reads only.",
      effect: "read",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: {
          text: {
            type: "string",
            minLength: 1,
            maxLength: 6000,
            description: "The message to report on.",
          },
          channel: {
            type: "string",
            enum: ["sms", "line", "whatsapp", "call", "email", "other"],
            description: "How the message arrived. Optional.",
          },
          incidentDate: {
            type: "string",
            format: "date",
            description: "The date of the incident, YYYY-MM-DD. Optional.",
          },
        },
      },
      execute: BridgeActions.draftReport,
    };
  }

  /**
   * Write the draft.
   *
   * @param {object} args The validated arguments.
   * @returns {object} The English and Thai drafts.
   */
  static draftReport(args) {
    const result = analyzeMessage(String(args?.text || ""), {
      channel: String(args?.channel || ""),
      incidentDate: String(args?.incidentDate || ""),
    });
    return draftIncidentReport({
      result,
      channel: String(args?.channel || ""),
      incidentDate: String(args?.incidentDate || ""),
    });
  }
}

// The bridge calls the module's registerActions export.
export const registerActions = BridgeActions.registerActions;

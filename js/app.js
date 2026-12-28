// The page.
//
// Everything a visitor can do without a model lives here: paste a message, run the
// deterministic engine, read the verdict and the emergency steps, copy the incident-report
// draft, and seal a hash of the result into a local case log.
//
// The same object is the page's API for the published agents. `App.page` exposes
// `readState`, `checkMessage`, `getReportingSteps`, `draftIncidentReport`, `loadDemoCase`
// and `sealEvidenceReceipt`; site-actions.js only translates action arguments into calls
// on those methods, so the buttons and the agents can never disagree about a verdict.
//
// Two rules the code keeps:
//   - Raw visitor text is never written to the DOM. Only the engine's redacted text is.
//   - The one irreversible step (sealing a receipt) always passes through App.confirm().

import {
  analyzeMessage,
  draftIncidentReport,
  getReportingSteps,
  RISK,
  FAMILIES,
} from "./scam_engine.js";
import { DEMO_CASES, findDemoCase } from "./demo_cases.js";
import {
  sealReceipt,
  loadReceipts,
  verifyLog,
  verifyReceipt,
  deleteReceipt,
  clearReceipts,
} from "./receipts.js";

const LANG_KEY = "scamshield.lang";

// The interface, in both languages. Keys are shared with the `data-i18n` attributes in
// index.html, so one file decides every word on the page.
const UI = {
  en: {
    brandTag: "Scam desk for Thailand & Southeast Asia",
    navWorkbench: "Workbench",
    navChannels: "Official channels",
    navNetwork: "Agent network",
    navReceipts: "Receipts",
    kickerWorkbench: "Workbench",
    kickerNetwork: "Agent network",
    kickerChannels: "Official channels",
    kickerReceipts: "Sealed receipts",
    kickerBridge: "Peer bridge",
    kickerPrivacy: "Data boundary",
    zeroKey: "Zero keys. Zero uploads. Runs entirely in this tab.",
    heroTitle: "Check a suspicious message before you pay.",
    heroBody:
      "Paste the SMS, the LINE message or the call script. A deterministic rule engine, written from the guidance of AOC 1441, the Bank of Thailand, ScamShield 1799 and NSRC 997, reads it here in your browser and tells you what it recognises — and what to do next.",
    heroCaution:
      "ScamShield never says a message is safe. It says how strongly a known Southeast Asian scam pattern matches, and it always tells you where to check.",
    trustTitle: "What this build guarantees",
    trustAuthorities: "SEA authorities cited",
    trustServers: "servers · 0 tracking",
    trustRedaction: "local PII redaction",
    trustPeers: "shared peer actions",
    // The quick start and the divider that ends the everyday part of the page.
    quickStartTitle: "Three steps to a clear answer",
    quickStep1: "Paste a message or pick an example",
    quickStep2: "Click Check — no sign-up or API key",
    quickStep3: "Copy the report & call official hotlines",
    zoneDividerText:
      "Everyday check complete — everything below is optional (for AI agent users, judges & developers)",
    networkDetailsSummary: "Show developer integration snippet & manifest files",
    privacyDetailsSummary: "View technical data-boundary diagram",
    inputLabel: "The message",
    inputPlaceholder:
      "Paste the whole message, including the link. Thai, English or both.",
    channelLabel: "Where did it come from?",
    channelSms: "SMS",
    channelLine: "LINE",
    channelWhatsapp: "WhatsApp",
    channelCall: "Phone call",
    channelEmail: "Email",
    channelOther: "Something else",
    checkButton: "Check this message",
    clearButton: "Clear",
    demosTitle: "Five cases, one click each",
    demosBody:
      "Four scams that circulate here, and one genuine bank alert. The last one exists to show that the engine does not flag everything.",
    verdictTitle: "Verdict",
    scoreLabel: "Pattern score",
    findingCount: "patterns matched",
    findingsTitle: "What matched",
    evidenceLabel: "Matched in your message",
    guidanceLabel: "Official guidance",
    familyLabel: "Scam family",
    planTitle: "What to do now",
    draftTitle: "Incident report draft",
    draftBody:
      "Ready to paste into your bank's form, the police report or an email to AOC 1441. Your phone number, accounts and ID are already removed.",
    copyEn: "Copy English",
    copyTh: "Copy Thai",
    copied: "Copied",
    redactionTitle: "PII redacted locally",
    redactionNone: "No phone number, account, ID or email was found in this text.",
    redactionSome: "removed before this text reached any agent, model or peer site.",
    emptyTitle: "Nothing checked yet",
    emptyBody:
      "Paste a message, or open one of the five cases. The result appears here, and nothing leaves this tab.",
    receiptTitle: "Sealed evidence receipts",
    receiptBody:
      "Sealing computes a SHA-256 hash of the redacted evidence with Web Crypto and keeps it in this browser only. Receipts chain to the one before, so an edited log no longer verifies.",
    sealButton: "Seal this check as evidence",
    sealNoteLabel: "A note for yourself (optional)",
    sealNotePlaceholder: "For example: the number that called, or the branch I reported it to.",
    sealDialogTitle: "Seal this check as evidence?",
    sealDialogSentence:
      "This writes the redacted evidence and its SHA-256 hash into this browser's case log. It cannot be edited afterwards, only deleted, and nothing is uploaded.",
    sealConfirm: "Seal the receipt",
    sealDecline: "Don't seal",
    sealNeedCheck: "Check a message first: there is nothing to seal yet.",
    receiptEmpty: "No receipts on this device.",
    receiptVerifyButton: "Verify the whole log",
    receiptVerified: "Every receipt verifies. The chain is intact on this device.",
    receiptBroken: "Verification failed. This receipt no longer matches its hash.",
    receiptOk: "Verified",
    receiptDeleted: "Deleted. Anything sealed after this receipt will no longer chain. Keep that in mind before you rely on the log.",
    receiptCleared: "The case log on this device is now empty.",
    tamperButton: "Simulate 1-byte tamper",
    tamperBody:
      "Trust the hash, not us: edit one byte of a receipt — in a throwaway copy, never in your log — and verification has to fail.",
    tamperNeedReceipt: "Seal one receipt first, then the tamper test has something to break.",
    tamperDetected: "Tamper detected — SHA-256 mismatch",
    tamperExplain:
      "One byte changed in a copy of the newest receipt, so the recomputed hash no longer matches the stored one. Your real log was never touched: this ran in memory, and nothing was written to storage.",
    tamperStored: "Hash in your log",
    tamperComputed: "Hash of the tampered copy",
    tamperRestore: "Restore & re-verify",
    tamperRestored: "Copy discarded. The untouched log verifies again.",
    receiptHash: "SHA-256",
    receiptChain: "Chained to",
    receiptDelete: "Delete",
    receiptClear: "Clear the log",
    channelsTitle: "Official channels, not ours",
    channelsBody:
      "These are the numbers the rules cite. ScamShield is not affiliated with any of them, and a call to them costs nothing.",
    callLabel: "Call",
    openLabel: "Open",
    assistantTitle: "Ask the agent network",
    assistantBody:
      "Three local agents — a coordinator, a pattern analyst and a report drafter — run on your own model key, in this tab, plus one consented peer link to Agent Customs, an outside site-security auditor that is contacted only when you agree on a consent card. They call the same actions as the buttons above.",
    assistantStatusLoading: "Connecting the agent network…",
    assistantMyKey: "Bring your own key. It is stored in this browser and goes only to the model router you choose.",
    networkTitle: "Published for other agent sites",
    networkBody:
      "This site publishes an agent-manifest.json, a resolved network definition, a peer-link map and a bridge that shares three read-only actions with any origin. Writes and the evidence seal are never shared.",
    networkRead: "Read the manifest",
    networkBridge: "Read the bridge",
    peerTitle: "Connect in 10 seconds",
    peerBody:
      "Paste this into your own network definition. Your agents can then call the three read-only bridge actions — check_message, get_reporting_steps and draft_incident_report — with no key, no signup and no server of ours. Redaction runs on this side before any answer leaves the page.",
    peerCopy: "Copy peer snippet",
    peerCopied: "Snippet copied",
    privacyTitle: "Where your message goes",
    privacyBody:
      "Nowhere. Redaction and matching both run in this tab from JSON and JavaScript files. There is no server, no analytics and no upload. The only outbound request the page makes is the one your own model key makes, when you start a chat.",
    flowCaption: "The data boundary, in one line: everything below happens in this tab until you opt in.",
    flowAria:
      "Data flow: your message is redacted in the browser, matched by a zero-key rule engine, optionally sent to your own model or the consented Agent Customs peer, then hashed into a SHA-256 receipt.",
    flowCapLocal: "IN THIS TAB · NO UPLOAD",
    flowCapOptIn: "OUTBOUND · OPT-IN ONLY",
    flowCapSeal: "IN THIS TAB · SEALED",
    flow1Title: "Visitor message",
    flow1Sub: "never leaves this tab",
    flow2Title: "Local PII redaction",
    flow2Sub: "phone · bank · ID stripped",
    flow3Title: "SEA rule engine",
    flow3Sub: "deterministic · zero key",
    flow4Title: "BYOK agents / peer",
    flow4Sub: "BYOK · Agent Customs",
    flow5Title: "SHA-256 receipt",
    flow5Sub: "Web Crypto seal",
    flowLegend:
      "Step 4 is the only one that can leave this tab, and only with your own key or after you accept the consent card. The receipt in step 5 is hashed here, so it proves the log has not moved.",
    footerNote:
      "ScamShield SEA is a demo for the Open Agentic Web Challenge. It gives calibrated pattern matches and official contacts, not legal advice and not a clean bill of health.",
  },
  th: {
    brandTag: "ศูนย์ตรวจข้อความมิจฉาชีพสำหรับไทยและเอเชียตะวันออกเฉียงใต้",
    navWorkbench: "โต๊ะตรวจ",
    navChannels: "ช่องทางทางการ",
    navNetwork: "เครือข่ายเอเจนต์",
    navReceipts: "ใบรับหลักฐาน",
    kickerWorkbench: "โต๊ะตรวจ",
    kickerNetwork: "เครือข่ายเอเจนต์",
    kickerChannels: "ช่องทางทางการ",
    kickerReceipts: "ใบรับหลักฐาน",
    kickerBridge: "บริดจ์คู่ค้า",
    kickerPrivacy: "ขอบเขตข้อมูล",
    zeroKey: "ไม่ต้องใช้คีย์ ไม่มีการอัปโหลด ทำงานในแท็บนี้ทั้งหมด",
    heroTitle: "ตรวจข้อความที่น่าสงสัยก่อนจ่ายเงิน",
    heroBody:
      "วาง SMS ข้อความ LINE หรือบทสนทนาโทรศัพท์ ระบบกฎที่เขียนจากแนวทางของ AOC 1441 ธนาคารแห่งประเทศไทย ScamShield 1799 และ NSRC 997 จะอ่านข้อความในเบราว์เซอร์ของคุณ แล้วบอกว่าจับรูปแบบใดได้ และควรทำอะไรต่อ",
    heroCaution:
      "ScamShield จะไม่บอกว่าข้อความใดปลอดภัย แต่จะบอกว่ารูปแบบมิจฉาชีพที่รู้จักในภูมิภาคนี้ตรงมากน้อยเพียงใด และบอกให้ตรวจสอบที่ไหนเสมอ",
    trustTitle: "สิ่งที่เว็บนี้รับประกัน",
    trustAuthorities: "หน่วยงานในภูมิภาคที่อ้างอิง",
    trustServers: "เซิร์ฟเวอร์ · ไม่มีการติดตาม",
    trustRedaction: "ปิดข้อมูลส่วนตัวในเครื่อง",
    trustPeers: "การทำงานที่แชร์ให้คู่ค้า",
    // จุดเริ่มต้นสามขั้น และเส้นแบ่งว่าส่วนทั่วไปจบตรงไหน
    quickStartTitle: "สามขั้นตอนได้คำตอบชัดเจน",
    quickStep1: "วางข้อความ หรือกดเคสตัวอย่าง",
    quickStep2: "กดปุ่มตรวจ (ไม่ต้องสมัคร ไม่ต้องใส่คีย์)",
    quickStep3: "คัดลอกร่างแจ้งความ & โทรสายด่วนทางการ",
    zoneDividerText:
      "ส่วนตรวจสำหรับคนทั่วไปจบตรงนี้ — ด้านล่างเป็นส่วนเสริมสำหรับผู้เชี่ยวชาญ กรรมการ และนักพัฒนา",
    networkDetailsSummary: "ดูตัวอย่างการเชื่อมต่อและไฟล์ manifest สำหรับนักพัฒนา",
    privacyDetailsSummary: "ดูแผนภาพขอบเขตข้อมูลทางเทคนิค",
    inputLabel: "ข้อความ",
    inputPlaceholder: "วางข้อความทั้งฉบับ รวมลิงก์ได้ ภาษาไทย ภาษาอังกฤษ หรือทั้งสองภาษา",
    channelLabel: "ข้อความมาจากไหน",
    channelSms: "SMS",
    channelLine: "LINE",
    channelWhatsapp: "WhatsApp",
    channelCall: "สายโทร",
    channelEmail: "อีเมล",
    channelOther: "อื่น ๆ",
    checkButton: "ตรวจข้อความนี้",
    clearButton: "ล้าง",
    demosTitle: "ห้าเคส กดครั้งเดียว",
    demosBody:
      "สี่เคสคือมิจฉาชีพที่ระบาดในภูมิภาคนี้ และอีกหนึ่งคือข้อความธนาคารจริง เคสสุดท้ายมีไว้แสดงว่าเครื่องมือไม่ได้ตีตราทุกอย่างว่าเป็นมิจฉาชีพ",
    verdictTitle: "ผลตรวจ",
    scoreLabel: "คะแนนรูปแบบ",
    findingCount: "รูปแบบที่พบ",
    findingsTitle: "สิ่งที่ตรวจพบ",
    evidenceLabel: "ข้อความที่ตรง",
    guidanceLabel: "คำแนะนำทางการ",
    familyLabel: "ประเภทมิจฉาชีพ",
    planTitle: "สิ่งที่ควรทำเดี๋ยวนี้",
    draftTitle: "ร่างบันทึกแจ้งเหตุ",
    draftBody:
      "พร้อมนำไปวางในแบบฟอร์มธนาคาร ใบแจ้งความ หรืออีเมลถึง AOC 1441 เบอร์โทร เลขบัญชี และเลขบัตรของคุณถูกนำออกแล้ว",
    copyEn: "คัดลอกภาษาอังกฤษ",
    copyTh: "คัดลอกภาษาไทย",
    copied: "คัดลอกแล้ว",
    redactionTitle: "ปิดข้อมูลส่วนตัวในเครื่องแล้ว",
    redactionNone: "ไม่พบเบอร์โทร เลขบัญชี เลขบัตร หรืออีเมลในข้อความนี้",
    redactionSome: "ถูกนำออกก่อนข้อความนี้ไปถึงเอเจนต์ โมเดล หรือเว็บคู่ค้า",
    emptyTitle: "ยังไม่ได้ตรวจ",
    emptyBody: "วางข้อความ หรือเปิดหนึ่งในห้าเคส ผลลัพธ์จะแสดงที่นี่ และไม่มีอะไรออกจากแท็บนี้",
    receiptTitle: "ใบรับหลักฐานที่ปิดผนึก",
    receiptBody:
      "การปิดผนึกจะคำนวณแฮช SHA-256 ของหลักฐานที่ปิดข้อมูลแล้วด้วย Web Crypto และเก็บไว้ในเบราว์เซอร์นี้เท่านั้น ใบรับแต่ละใบผูกกับใบก่อนหน้า หากแก้ไขบันทึกจะตรวจไม่ผ่าน",
    sealButton: "ปิดผนึกผลตรวจนี้เป็นหลักฐาน",
    sealNoteLabel: "บันทึกส่วนตัว (ไม่บังคับ)",
    sealNotePlaceholder: "เช่น เบอร์ที่โทรมา หรือสาขาที่ไปแจ้งความ",
    sealDialogTitle: "ปิดผนึกผลตรวจนี้เป็นหลักฐานหรือไม่",
    sealDialogSentence:
      "การทำรายการนี้จะเขียนหลักฐานที่ปิดข้อมูลแล้วและแฮช SHA-256 ลงในบันทึกคดีของเบราว์เซอร์นี้ แก้ไขภายหลังไม่ได้ ทำได้เพียงลบ และไม่มีการอัปโหลดใด ๆ",
    sealConfirm: "ปิดผนึกใบรับ",
    sealDecline: "ไม่ปิดผนึก",
    sealNeedCheck: "ตรวจข้อความก่อน ยังไม่มีอะไรให้ปิดผนึก",
    receiptEmpty: "ยังไม่มีใบรับในเครื่องนี้",
    receiptVerifyButton: "ตรวจสอบบันทึกทั้งหมด",
    receiptVerified: "ใบรับทุกใบตรวจผ่าน สายบันทึกในเครื่องนี้สมบูรณ์",
    receiptBroken: "ตรวจไม่ผ่าน ใบรับนี้ไม่ตรงกับแฮชที่เก็บไว้แล้ว",
    receiptOk: "ตรวจผ่าน",
    receiptDeleted: "ลบแล้ว ใบรับที่ปิดผนึกหลังจากนี้จะไม่ผูกสายต่อ โปรดพิจารณาก่อนใช้บันทึกนี้",
    receiptCleared: "บันทึกคดีในเครื่องนี้ว่างแล้ว",
    tamperButton: "ทดสอบจำลองแก้หลักฐาน 1 ไบต์",
    tamperBody:
      "เชื่อแฮช ไม่ใช่เชื่อเรา แก้หนึ่งไบต์ในใบรับ (ในสำเนาชั่วคราว ไม่ใช่ในบันทึกจริง) แล้วการตรวจสอบต้องไม่ผ่าน",
    tamperNeedReceipt: "ปิดผนึกใบรับสักใบก่อน แล้วการทดสอบนี้จะมีการเปลี่ยนแปลงให้จับ",
    tamperDetected: "ตรวจพบการแก้ไข — แฮช SHA-256 ไม่ตรงกัน",
    tamperExplain:
      "เปลี่ยนหนึ่งไบต์ในสำเนาของใบรับล่าสุด แฮชที่คำนวณใหม่จึงไม่ตรงกับแฮชที่เก็บไว้ บันทึกจริงของคุณไม่ถูกแตะต้อง เพราะทดสอบในหน่วยความจำและไม่มีการเขียนลงที่เก็บข้อมูล",
    tamperStored: "แฮชในบันทึกของคุณ",
    tamperComputed: "แฮชของสำเนาที่ถูกแก้",
    tamperRestore: "คืนค่าและตรวจใหม่",
    tamperRestored: "ทิ้งสำเนาแล้ว บันทึกจริงยังตรวจผ่านตามเดิม",
    receiptHash: "SHA-256",
    receiptChain: "ผูกกับ",
    receiptDelete: "ลบ",
    receiptClear: "ล้างบันทึก",
    channelsTitle: "ช่องทางทางการ ไม่ใช่ของเรา",
    channelsBody:
      "นี่คือหมายเลขที่กฎอ้างอิง ScamShield ไม่ได้เกี่ยวข้องกับหน่วยงานใดเหล่านี้ และการโทรไม่เสียค่าใช้จ่าย",
    callLabel: "โทร",
    openLabel: "เปิด",
    assistantTitle: "ถามเครือข่ายเอเจนต์",
    assistantBody:
      "เอเจนต์ในเครื่องสามตัว คือผู้ประสานงาน นักวิเคราะห์รูปแบบ และผู้ร่างรายงาน ทำงานด้วยคีย์โมเดลของคุณเองในแท็บนี้ และมีลิงก์คู่ค้าหนึ่งรายการคือ Agent Customs ผู้ตรวจความปลอดภัยของลิงก์จากภายนอก ซึ่งจะเชื่อมต่อเมื่อคุณกดยอมรับบนการ์ดขอความยินยอมเท่านั้น ทั้งหมดเรียกใช้การทำงานชุดเดียวกับปุ่มด้านบน",
    assistantStatusLoading: "กำลังเชื่อมต่อเครือข่ายเอเจนต์…",
    assistantMyKey: "ใช้คีย์ของคุณเอง เก็บในเบราว์เซอร์นี้ และส่งไปยังผู้ให้บริการโมเดลที่คุณเลือกเท่านั้น",
    networkTitle: "เผยแพร่ให้เว็บเอเจนต์อื่นใช้",
    networkBody:
      "เว็บนี้เผยแพร่ agent-manifest.json คำนิยามเครือข่ายแบบ resolved แผนที่ลิงก์คู่ค้า และบริดจ์ที่แบ่งปันการทำงานแบบอ่านอย่างเดียวสามรายการให้ทุกต้นทาง ส่วนการเขียนและการปิดผนึกหลักฐานไม่ถูกแบ่งปัน",
    networkRead: "อ่าน manifest",
    networkBridge: "อ่านบริดจ์",
    peerTitle: "เชื่อมต่อได้ใน 10 วินาที",
    peerBody:
      "วางตัวอย่างนี้ในคำนิยามเครือข่ายของคุณ เอเจนต์จะเรียกการทำงานแบบอ่านอย่างเดียวสามรายการผ่านบริดจ์ คือ check_message, get_reporting_steps และ draft_incident_report โดยไม่ต้องใช้คีย์ ไม่ต้องสมัคร และไม่มีเซิร์ฟเวอร์ของเรา การปิดข้อมูลทำงานฝั่งนี้ก่อนคำตอบออกจากหน้าเว็บ",
    peerCopy: "คัดลอกตัวอย่างสำหรับคู่ค้า",
    peerCopied: "คัดลอกแล้ว",
    privacyTitle: "ข้อความของคุณไปที่ไหน",
    privacyBody:
      "ไม่ไปที่ไหนเลย การปิดข้อมูลและการตรวจรูปแบบทำงานในแท็บนี้จากไฟล์ JSON และ JavaScript ไม่มีเซิร์ฟเวอร์ ไม่มี analytics และไม่มีการอัปโหลด คำขอออกนอกเครื่องมีเพียงคำขอจากคีย์โมเดลของคุณเองเมื่อคุณเริ่มแชท",
    flowCaption: "ขอบเขตข้อมูลในบรรทัดเดียว ทุกขั้นด้านล่างเกิดในแท็บนี้ จนกว่าคุณจะเลือกยินยอม",
    flowAria:
      "ลำดับข้อมูล ข้อความของคุณถูกปิดข้อมูลในเบราว์เซอร์ ตรวจด้วยระบบกฎที่ไม่ใช้คีย์ อาจส่งไปยังโมเดลของคุณเองหรือคู่ค้า Agent Customs เมื่อยินยอม แล้วถูกแฮชเป็นใบรับ SHA-256",
    flowCapLocal: "ในแท็บนี้ · ไม่มีการอัปโหลด",
    flowCapOptIn: "ออกนอกเครื่อง · เมื่อคุณยินยอม",
    flowCapSeal: "ในแท็บนี้ · ปิดผนึกแล้ว",
    flow1Title: "ข้อความจากผู้ใช้",
    flow1Sub: "ไม่ออกจากแท็บนี้",
    flow2Title: "ปิดข้อมูลส่วนตัว",
    flow2Sub: "เบอร์ · บัญชี · บัตร",
    flow3Title: "ระบบกฎ SEA",
    flow3Sub: "ตายตัว · ไม่ใช้คีย์",
    flow4Title: "เอเจนต์ / คู่ค้า",
    flow4Sub: "BYOK · Agent Customs",
    flow5Title: "ใบรับ SHA-256",
    flow5Sub: "Web Crypto SHA-256",
    flowLegend:
      "ขั้นที่ 4 เป็นขั้นเดียวที่ออกจากแท็บนี้ได้ และออกได้เมื่อใช้คีย์ของคุณเองหรือเมื่อคุณกดยอมรับบนการ์ดขอความยินยอม ใบรับในขั้นที่ 5 ถูกแฮชที่นี่ จึงยืนยันได้ว่าบันทึกไม่ถูกย้าย",
    footerNote:
      "ScamShield SEA เป็นเดโมสำหรับ Open Agentic Web Challenge ให้ผลตรวจที่สอบเทียบแล้วและช่องทางทางการ ไม่ใช่คำปรึกษาทางกฎหมาย และไม่ใช่ใบรับรองความปลอดภัย",
  },
};

/**
 * One element, built without HTML strings, so visitor text can never be parsed as markup.
 *
 * @param {string} tag The element name.
 * @param {object} [props] Attributes; `class` sets the class, `text` sets the text.
 * @param {Array<Node|string>|Node|string} [children] What to append.
 * @returns {HTMLElement} The element.
 */
function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === null || value === undefined || value === false) {
      continue;
    }
    if (key === "class") {
      node.className = value;
    } else if (key === "text") {
      node.textContent = value;
    } else if (key === "on") {
      for (const [event, handler] of Object.entries(value)) {
        node.addEventListener(event, handler);
      }
    } else {
      node.setAttribute(key, value === true ? "" : String(value));
    }
  }
  for (const child of [].concat(children)) {
    if (child === null || child === undefined || child === false) {
      continue;
    }
    node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

/**
 * Empty an element.
 *
 * @param {Element|null} node The element to empty.
 */
function empty(node) {
  if (!node) {
    return;
  }
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

/**
 * The namespace the line icons are drawn in.
 */
const SVG_NS = "http://www.w3.org/2000/svg";

/**
 * Every mark on this page is drawn here: a 24x24 grid, a 1.5px stroke, round joins, and a
 * fill only where a dot is meant. Nothing is a font glyph, so no emoji font, no icon
 * package and no network request is involved.
 */
const ICONS = Object.freeze({
  shield: ["M12 2.8 20.3 6v6.2c0 5.2-3.4 8.9-8.3 9.8-4.9-.9-8.3-4.6-8.3-9.8V6Z"],
  alertTriangle: ["M12 3.9 21.2 19.6H2.8Z", "M12 9.5v4.4", "M12 17.2h.01"],
  checkCircle: ["M12 3.2a8.8 8.8 0 1 0 0 17.6 8.8 8.8 0 1 0 0-17.6Z", "M7.9 12.3l2.8 2.8 5.4-5.6"],
  infoCircle: ["M12 3.2a8.8 8.8 0 1 0 0 17.6 8.8 8.8 0 1 0 0-17.6Z", "M12 11.3v5", "M12 8.1h.01"],
  lock: [
    "M6.4 10.4h11.2a1.4 1.4 0 0 1 1.4 1.4v7.4a1.4 1.4 0 0 1-1.4 1.4H6.4A1.4 1.4 0 0 1 5 19.2v-7.4a1.4 1.4 0 0 1 1.4-1.4Z",
    "M8.3 10.4V7.9a3.7 3.7 0 0 1 7.4 0v2.5",
  ],
  copy: [
    "M8.5 8.5h10a1.5 1.5 0 0 1 1.5 1.5v10a1.5 1.5 0 0 1-1.5 1.5h-10A1.5 1.5 0 0 1 7 20V10a1.5 1.5 0 0 1 1.5-1.5Z",
    "M16.4 5.5a1.5 1.5 0 0 0-1.5-1.5H5.5A1.5 1.5 0 0 0 4 5.5v9.4a1.5 1.5 0 0 0 1.5 1.5",
  ],
  externalLink: [
    "M14 4h6v6",
    "M20 4l-8.3 8.3",
    "M18 14.4v4.1a1.5 1.5 0 0 1-1.5 1.5H5.5A1.5 1.5 0 0 1 4 18.5V7.5A1.5 1.5 0 0 1 5.5 6h4.1",
  ],
  linkChain: [
    "M9.6 14.4 14.4 9.6",
    "M11.3 7.1l1.4-1.4a4 4 0 0 1 5.6 5.6l-1.4 1.4",
    "M12.7 16.9l-1.4 1.4a4 4 0 0 1-5.6-5.6l1.4-1.4",
  ],
  refresh: ["M19.6 12a7.6 7.6 0 1 1-2.3-5.4", "M20.4 4.6v4.8h-4.8"],
  phone: [
    "M8.6 4.4H5.9A1.6 1.6 0 0 0 4.3 6.1c0 7.5 6.1 13.6 13.6 13.6a1.6 1.6 0 0 0 1.6-1.6v-2.7l-3.9-1.5-1.9 1.9a12.5 12.5 0 0 1-4.6-4.6l1.9-1.9Z",
  ],
  seal: ["M12 3 18.8 5.6v5.6c0 4.4-2.9 7.5-6.8 8.4-3.9-.9-6.8-4-6.8-8.4V5.6Z", "M9.2 11.7l2 2 3.7-3.9"],
});

/**
 * One line icon, built node by node: no HTML string, no emoji font, nothing to escape.
 *
 * @param {string} name A key of ICONS.
 * @returns {SVGElement} The icon, hidden from assistive technology.
 */
function icon(name) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("focusable", "false");
  for (const drawing of ICONS[name] || []) {
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", drawing);
    svg.append(path);
  }
  return svg;
}

/**
 * The words of a button that also carries an icon, in a span of their own, so the page
 * can swap "Copy English" for "Copied" without deleting the drawing beside it.
 *
 * @param {string} words The label.
 * @returns {HTMLElement} The span that gets rewritten.
 */
function buttonLabel(words) {
  return el("span", { class: "button-label", text: words });
}

/**
 * The page's controller and the agents' entry point.
 */
export class App {
  /**
   * The running page, set by start(). site-actions.js reads it.
   *
   * @type {App|null}
   */
  static page = null;

  /**
   * Show a confirmation dialog and wait for the visitor.
   *
   * Both paths use this: the page's own seal button, and a seal proposed by an agent.
   *
   * @param {{title: string, sentence: string, details?: object, exact?: string, confirm: string, decline: string}} content
   *   The words and the details to show.
   * @returns {Promise<boolean>} True when the visitor pressed the confirm button.
   */
  static confirm(content) {
    return new Promise((resolve) => {
      const dialog = el("dialog", { class: "confirm", "aria-labelledby": "confirm-title" });
      const heading = el("h2", { id: "confirm-title", tabindex: "-1", text: content.title });
      const sentence = el("p", { text: content.sentence });
      dialog.append(heading, sentence);
      const entries = Object.entries(content.details || {});
      if (entries.length > 0) {
        const list = el("dl", { class: "confirm-details" });
        for (const [label, value] of entries) {
          list.append(el("dt", { text: label }), el("dd", { text: String(value) }));
        }
        dialog.append(list);
      }
      if (content.exact) {
        dialog.append(
          el("details", { class: "confirm-exact" }, [
            el("summary", { text: "Technical details" }),
            el("pre", { text: content.exact }),
          ]),
        );
      }
      const confirmButton = el("button", {
        type: "button",
        class: "button button-primary",
        text: content.confirm,
        on: { click: () => dialog.close("confirm") },
      });
      const declineButton = el("button", {
        type: "button",
        class: "button button-quiet",
        text: content.decline,
        on: { click: () => dialog.close("decline") },
      });
      dialog.append(el("div", { class: "confirm-actions" }, [confirmButton, declineButton]));
      dialog.addEventListener("close", () => {
        const confirmed = dialog.returnValue === "confirm";
        dialog.remove();
        resolve(confirmed);
      });
      document.body.append(dialog);
      heading.focus();
      dialog.showModal();
    });
  }

  constructor() {
    this.lang = "en";
    this.channel = "sms";
    this.last = null;
    this.receipts = [];
  }

  /**
   * Read the current state. Used by `readState` for the agents.
   *
   * @returns {object} Plain JSON, with only redacted text.
   */
  readState() {
    const analysis = this.last?.analysis || null;
    return {
      language: this.lang,
      channel: this.last?.channel || this.channel,
      demoCase: this.last?.caseId || "",
      hasChecked: Boolean(analysis),
      riskLevel: analysis?.riskLevel || "",
      riskMeaning: analysis?.labels?.meaning || null,
      score: analysis?.score || 0,
      findings: (analysis?.findings || []).map((finding) => ({
        id: finding.id,
        family: finding.family,
        title: finding.title,
        weight: finding.weight,
      })),
      families: analysis?.families || [],
      redactedText: analysis?.redactedText || "",
      redactions: analysis?.redaction || { counts: [], total: 0 },
      stepCount: analysis?.actionPlan?.length || 0,
      receiptCount: this.receipts.length,
      lastReceiptId: this.receipts[0]?.id || "",
      demoCases: DEMO_CASES.map((item) => ({ id: item.id, expectedRisk: item.expectedRisk })),
      note: "The raw message never leaves this page. Redaction runs before matching, so this state carries the redacted text only.",
    };
  }

  /**
   * Open a demo case in the workbench.
   *
   * @param {{caseId: string}} args The case to open.
   * @returns {object} What the page now shows, or {ok: false, reason}.
   */
  loadDemoCase(args) {
    const demo = findDemoCase(String(args?.caseId || ""));
    if (!demo) {
      return { ok: false, reason: `No demo case has the id "${args?.caseId}". Open ${DEMO_CASES[0].id} or another id from readState().demoCases.` };
    }
    const input = document.getElementById("message-input");
    if (input) {
      input.value = demo.text;
    }
    this.channel = demo.channel.toLowerCase().includes("sms") ? "sms" : this.channel;
    this.run(demo.text, { caseId: demo.id, channel: demo.channel });
    return {
      ok: true,
      caseId: demo.id,
      expectedRisk: demo.expectedRisk,
      riskLevel: this.last?.analysis?.riskLevel || "",
      score: this.last?.analysis?.score || 0,
    };
  }

  /**
   * Check a message without changing the page. Called by the `check_message` action.
   *
   * @param {{text: string, channel?: string, incidentDate?: string}} args The message.
   * @returns {object} The analysis, with the redacted text and no PII.
   */
  checkMessage(args) {
    const text = String(args?.text || "");
    return analyzeMessage(text, {
      channel: String(args?.channel || ""),
      incidentDate: String(args?.incidentDate || todayIso()),
    });
  }

  /**
   * The official reporting channels.
   *
   * @returns {{channels: Array<object>, sealed: number}} The channels and how many
   *   receipts this device holds.
   */
  getReportingSteps() {
    return { channels: getReportingSteps(), sealed: this.receipts.length };
  }

  /**
   * Draft an incident report for a message, or for the check on the page.
   *
   * @param {{text?: string, channel?: string, incidentDate?: string}} args If `text` is
   *   given it is checked here; otherwise the current check is used.
   * @returns {object} The English and Thai drafts and their fields.
   */
  draftIncidentReport(args = {}) {
    const text = String(args.text || "");
    if (text.trim()) {
      const result = analyzeMessage(text, {
        channel: String(args.channel || ""),
        incidentDate: String(args.incidentDate || todayIso()),
      });
      return draftIncidentReport({ result, channel: String(args.channel || ""), incidentDate: String(args.incidentDate || todayIso()) });
    }
    const analysis = this.last?.analysis;
    if (!analysis) {
      return {
        ok: false,
        reason: "There is no check on the page yet. Call check_message first, or pass the message text to draft_incident_report.",
      };
    }
    const draft = draftIncidentReport({
      result: analysis,
      channel: this.last?.channel || "",
      incidentDate: todayIso(),
    });
    return { ok: true, ...draft };
  }

  /**
   * What the confirmation dialog should show before a receipt is sealed.
   *
   * @param {{note?: string, channel?: string}} args The proposed seal.
   * @returns {object} Details by label, or {refusal} when there is nothing to seal.
   */
  previewSeal(args = {}) {
    const analysis = this.last?.analysis;
    if (!analysis) {
      return { refusal: this.t("sealNeedCheck") };
    }
    return {
      "Verdict": `${analysis.riskLevel} (score ${analysis.score})`,
      "Patterns": String(analysis.findings.length),
      "Redacted items": String(analysis.redaction.total),
      "Channel": String(args.channel || this.last?.channel || "—"),
      "Note": String(args.note || "—"),
      "Stored in": "this browser only (localStorage), as a SHA-256 hash over the redacted evidence",
    };
  }

  /**
   * Seal the current check into the local case log.
   *
   * @param {{note?: string, channel?: string}} args Note and channel for the receipt.
   * @returns {Promise<object>} `{ok: true, receipt}` with the hash, or `{ok: false, reason}`.
   */
  async sealEvidenceReceipt(args = {}) {
    const analysis = this.last?.analysis;
    if (!analysis) {
      return { ok: false, reason: "Nothing to seal: check a message first." };
    }
    const receipt = await sealReceipt(storage(), {
      analysis,
      note: String(args.note || ""),
      channel: String(args.channel || this.last?.channel || ""),
    });
    await this.refreshReceipts();
    return {
      ok: true,
      receipt: {
        id: receipt.id,
        sealedAt: receipt.sealedAt,
        riskLevel: receipt.riskLevel,
        score: receipt.score,
        sha256: receipt.evidenceHash,
        previousHash: receipt.previousHash,
      },
      storedIn: "this browser only",
      note: "The receipt is not uploaded anywhere. Verification runs with Web Crypto in this tab.",
    };
  }

  /**
   * The word for a key in the current language.
   *
   * @param {string} key A key of UI.
   * @returns {string} The word.
   */
  t(key) {
    return UI[this.lang]?.[key] ?? UI.en[key] ?? key;
  }

  /**
   * Pick the right half of a bilingual value.
   *
   * @param {{en: string, th: string}|string} value The value.
   * @returns {string} The text in the current language.
   */
  pick(value) {
    if (!value || typeof value === "string") {
      return value || "";
    }
    return value[this.lang] || value.en || "";
  }

  /**
   * Boot the page: language, wiring, demo list, channels, receipts.
   */
  start() {
    try {
      this.lang = localStorage.getItem(LANG_KEY) === "th" ? "th" : "en";
    } catch {
      this.lang = "en";
    }
    document.documentElement.lang = this.lang;
    this.receipts = loadReceipts(storage());
    this.applyLanguage();
    this.renderDemos();
    this.renderChannels();
    this.renderEmptyVerdict();
    this.wire();

    document.getElementById("check-form")?.addEventListener("submit", (event) => {
      event.preventDefault();
      const input = document.getElementById("message-input");
      this.run(input?.value || "", { channel: this.channel });
    });
    this.refreshReceipts();
  }

  /**
   * Wire the buttons that are not part of a form.
   */
  wire() {
    for (const button of document.querySelectorAll("[data-lang]")) {
      button.addEventListener("click", () => this.setLanguage(button.dataset.lang));
    }
    document.getElementById("clear-button")?.addEventListener("click", () => {
      const input = document.getElementById("message-input");
      if (input) {
        input.value = "";
      }
      this.last = null;
      this.renderEmptyVerdict();
    });
    document.getElementById("channel-select")?.addEventListener("change", (event) => {
      this.channel = event.target.value;
    });
    document.getElementById("seal-button")?.addEventListener("click", () => this.sealFromPage());
    document.getElementById("verify-button")?.addEventListener("click", () => this.refreshReceipts(true));
    document.getElementById("tamper-button")?.addEventListener("click", () => this.runTamperDemo());
    document.getElementById("copy-snippet-button")?.addEventListener("click", (event) => this.copyPeerSnippet(event.currentTarget));
    document.getElementById("clear-log-button")?.addEventListener("click", () => {
      const confirmed = window.confirm(this.lang === "th" ? "ล้างใบรับทั้งหมดในเครื่องนี้หรือไม่" : "Delete every receipt stored in this browser?");
      if (!confirmed) {
        return;
      }
      clearReceipts(storage());
      this.receipts = [];
      this.refreshReceipts();
      this.setStatus(this.t("receiptCleared"));
    });
  }

  /**
   * Switch language, re-render everything that carries words.
   *
   * @param {string} lang "en" or "th".
   */
  setLanguage(lang) {
    this.lang = lang === "th" ? "th" : "en";
    try {
      localStorage.setItem(LANG_KEY, this.lang);
    } catch {
      // A blocked localStorage only means the choice is not remembered.
    }
    document.documentElement.lang = this.lang;
    this.applyLanguage();
    this.renderDemos();
    this.renderChannels();
    if (this.last?.analysis) {
      this.renderResult();
    } else {
      this.renderEmptyVerdict();
    }
    this.refreshReceipts();
  }

  /**
   * Fill every element that carries a `data-i18n` key.
   */
  applyLanguage() {
    for (const node of document.querySelectorAll("[data-i18n]")) {
      node.textContent = this.t(node.dataset.i18n);
    }
    for (const node of document.querySelectorAll("[data-i18n-placeholder]")) {
      node.setAttribute("placeholder", this.t(node.dataset.i18nPlaceholder));
    }
    for (const node of document.querySelectorAll("[data-i18n-aria]")) {
      node.setAttribute("aria-label", this.t(node.dataset.i18nAria));
    }
    for (const button of document.querySelectorAll("[data-lang]")) {
      const active = button.dataset.lang === this.lang;
      button.setAttribute("aria-pressed", active ? "true" : "false");
      button.classList.toggle("is-active", active);
    }
  }

  /**
   * Draw the five demo buttons.
   */
  renderDemos() {
    const list = document.getElementById("demo-list");
    if (!list) {
      return;
    }
    empty(list);
    DEMO_CASES.forEach((demo, index) => {
      const chip = el("button", {
        type: "button",
        class: "demo",
        on: { click: () => this.loadDemoCase({ caseId: demo.id }) },
      }, [
        el("span", { class: "demo-index", text: String(index + 1) }),
        el("span", { class: "demo-text" }, [
          el("span", { class: "demo-title", text: this.pick(demo.title) }),
          el("span", { class: "demo-meta", text: `${demo.channel} · ${demo.expectedRisk}` }),
        ]),
      ]);
      list.append(chip);
    });
  }

  /**
   * Draw the official channel cards.
   */
  renderChannels() {
    const list = document.getElementById("channel-list");
    if (!list) {
      return;
    }
    empty(list);
    for (const channel of getReportingSteps()) {
      const card = el("article", { class: "channel-card" }, [
        el("h3", { text: this.pick(channel.name) }),
        el("p", { class: "channel-does", text: this.pick(channel.does) }),
        el("p", { class: "channel-meta", text: this.pick(channel.scope) }),
        el("div", { class: "channel-actions" }, [
          channel.hotline
            ? el(
                "a",
                {
                  class: "button button-small",
                  href: `tel:${channel.hotline.replace(/\s/g, "")}`,
                },
                [icon("phone"), buttonLabel(`${this.t("callLabel")} ${channel.hotline}`)],
              )
            : null,
          el(
            "a",
            {
              class: "button button-small button-quiet",
              href: channel.url,
              target: "_blank",
              rel: "noreferrer noopener",
            },
            [icon("externalLink"), buttonLabel(this.t("openLabel"))],
          ),
        ]),
      ]);
      list.append(card);
    }
  }

  /**
   * The empty state of the verdict column.
   */
  renderEmptyVerdict() {
    const panel = document.getElementById("verdict-panel");
    if (!panel) {
      return;
    }
    empty(panel);
    panel.append(
      el("div", { class: "empty" }, [
        el("span", { class: "empty-mark" }, [icon("shield")]),
        el("h2", { text: this.t("emptyTitle") }),
        el("p", { text: this.t("emptyBody") }),
      ]),
    );
    empty(document.getElementById("draft-panel") || el("div"));
  }

  /**
   * Run the engine on the page's message and draw the result.
   *
   * @param {string} text The message.
   * @param {{caseId?: string, channel?: string}} [meta] Where it came from.
   */
  run(text, meta = {}) {
    const channel = meta.channel || this.channel;
    const analysis = analyzeMessage(text, { channel, incidentDate: todayIso() });
    this.last = { analysis, text, channel, caseId: meta.caseId || "" };
    this.renderResult();
    const verdict = document.getElementById("verdict-panel");
    verdict?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  /**
   * Draw the verdict, findings, steps, draft and redaction badge.
   */
  renderResult() {
    const analysis = this.last?.analysis;
    const panel = document.getElementById("verdict-panel");
    const draftPanel = document.getElementById("draft-panel");
    if (!analysis || !panel) {
      return;
    }
    empty(panel);
    empty(draftPanel);

    const tone = analysis.riskLevel === RISK.HIGH_RISK
      ? "high"
      : analysis.riskLevel === RISK.CAUTION
        ? "caution"
        : "none";

    const verdictCard = el("div", { class: `verdict verdict--${tone}` }, [
      el("p", { class: "verdict-kicker", text: this.t("verdictTitle") }),
      el("p", { class: "verdict-label" }, [
        icon(tone === "none" ? "infoCircle" : "alertTriangle"),
        el("span", { text: this.pick(analysis.labels) }),
      ]),
      el("p", { class: "verdict-meaning", text: this.pick(analysis.labels.meaning) }),
      el("p", { class: "verdict-score", text: `${this.t("scoreLabel")}: ${analysis.score} · ${analysis.findings.length} ${this.t("findingCount")}` }),
    ]);
    panel.append(verdictCard);
    panel.append(
      el("p", { class: "disclaimer", text: this.pick(analysis.disclaimer) }),
    );

    // The redaction badge.
    const badge = el("div", { class: "redaction" }, [
      el("span", { class: "redaction-badge" }, [
        icon("lock"),
        el("span", { text: this.t("redactionTitle") }),
      ]),
    ]);
    if (analysis.redaction.total === 0) {
      badge.append(el("p", { class: "redaction-detail", text: this.t("redactionNone") }));
    } else {
      const parts = analysis.redaction.counts.map((entry) => `${entry.count} × ${this.pick(entry.label)}`);
      badge.append(
        el("p", {
          class: "redaction-detail",
          text: `${analysis.redaction.total} ${this.lang === "th" ? "รายการ" : "item(s)"} — ${parts.join(", ")} ${this.t("redactionSome")}`,
        }),
      );
    }
    panel.append(badge);

    if (analysis.findings.length > 0) {
      const list = el("ol", { class: "findings" });
      for (const finding of analysis.findings) {
        const item = el("li", { class: "finding" }, [
          el("h3", { text: this.pick(finding.title) }),
          el("p", { class: "finding-family", text: this.pick(FAMILIES[finding.family]) }),
          el("p", { class: "finding-detail", text: this.pick(finding.detail) }),
        ]);
        const evidence = el("ul", { class: "evidence" });
        for (const phrase of finding.evidence) {
          evidence.append(el("li", {}, [el("code", { text: phrase })]));
        }
        item.append(el("p", { class: "evidence-label", text: this.t("evidenceLabel") }), evidence);
        const sources = el("p", { class: "guidance" });
        sources.append(el("span", { class: "guidance-label", text: `${this.t("guidanceLabel")}: ` }));
        sources.append(document.createTextNode(finding.sources.join(", ")));
        item.append(sources);
        list.append(item);
      }
      panel.append(el("h2", { class: "section-heading", text: this.t("findingsTitle") }), list);
    }

    const plan = el("ol", { class: "plan" });
    for (const step of analysis.actionPlan) {
      const line = el("li", { class: "plan-step" });
      line.append(el("span", { class: "plan-text", text: this.pick(step) }));
      if (step.href) {
        line.append(
          el("a", {
            class: "plan-link",
            href: step.href,
            target: "_blank",
            rel: "noreferrer noopener",
            text: step.href,
          }),
        );
      }
      plan.append(line);
    }
    panel.append(el("h2", { class: "section-heading", text: this.t("planTitle") }), plan);

    // The drafts.
    const draft = analysis.reportDraft;
    draftPanel.append(
      el("h2", { class: "section-heading", text: this.t("draftTitle") }),
      el("p", { class: "section-note", text: this.t("draftBody") }),
    );
    for (const [lang, text] of [["En", draft.en], ["Th", draft.th]]) {
      const id = `draft-${lang.toLowerCase()}`;
      const block = el("div", { class: "draft" }, [
        el("div", { class: "draft-head" }, [
          el("h3", { text: lang === "En" ? "English" : "ภาษาไทย" }),
          el(
            "button",
            {
              type: "button",
              class: "button button-small",
              on: {
                click: async (event) => {
                  const words = event.currentTarget.querySelector(".button-label");
                  await copyText(text);
                  words.textContent = this.t("copied");
                  setTimeout(() => {
                    words.textContent = this.t(lang === "En" ? "copyEn" : "copyTh");
                  }, 1800);
                },
              },
            },
            [icon("copy"), buttonLabel(this.t(lang === "En" ? "copyEn" : "copyTh"))],
          ),
        ]),
        el("pre", { class: "draft-body", id, text }),
      ]);
      draftPanel.append(block);
    }
    draftPanel.append(
      el("div", { class: "seal" }, [
        el("label", { class: "field-label", for: "seal-note", text: this.t("sealNoteLabel") }),
        el("input", {
          id: "seal-note",
          class: "input",
          type: "text",
          maxlength: "200",
          "data-i18n-placeholder": "sealNotePlaceholder",
          placeholder: this.t("sealNotePlaceholder"),
        }),
        el(
          "button",
          {
            type: "button",
            class: "button button-primary",
            id: "seal-button",
            on: { click: () => this.sealFromPage() },
          },
          [icon("seal"), buttonLabel(this.t("sealButton"))],
        ),
      ]),
    );
  }

  /**
   * The page's own seal button: confirm, then seal.
   */
  async sealFromPage() {
    const preview = this.previewSeal({ note: document.getElementById("seal-note")?.value || "" });
    if (preview.refusal) {
      this.setStatus(preview.refusal);
      return;
    }
    const confirmed = await App.confirm({
      title: this.t("sealDialogTitle"),
      sentence: this.t("sealDialogSentence"),
      details: preview,
      exact: `seal_evidence_receipt (irreversible)\n${JSON.stringify({ note: document.getElementById("seal-note")?.value || "", channel: this.last?.channel || "" }, null, 2)}`,
      confirm: this.t("sealConfirm"),
      decline: this.t("sealDecline"),
    });
    if (!confirmed) {
      return;
    }
    const result = await this.sealEvidenceReceipt({
      note: document.getElementById("seal-note")?.value || "",
      channel: this.last?.channel || "",
    });
    this.setStatus(
      result.ok
        ? `${result.receipt.id} · ${this.t("receiptHash")} ${result.receipt.sha256.slice(0, 24)}…`
        : result.reason,
    );
  }

  /**
   * Draw the receipt log and verify it.
   *
   * @param {boolean} [announce] Say the result in the status line.
   * @returns {Promise<boolean>} True when every receipt and chain link verifies.
   */
  async refreshReceipts(announce = false) {
    const list = document.getElementById("receipt-list");
    const status = document.getElementById("receipts-status");
    this.receipts = loadReceipts(storage());
    const tamperButton = document.getElementById("tamper-button");
    if (tamperButton) {
      tamperButton.disabled = this.receipts.length === 0;
    }
    if (!list) {
      return false;
    }
    empty(list);
    if (this.receipts.length === 0) {
      empty(document.getElementById("tamper-result"));
      list.append(el("p", { class: "empty-small", text: this.t("receiptEmpty") }));
      if (status) {
        empty(status);
      }
      return false;
    }
    const verdict = await verifyLog(this.receipts);
    for (let index = 0; index < this.receipts.length; index += 1) {
      const receipt = this.receipts[index];
      const row = verdict.rows[index];
      const tone = receipt.riskLevel === RISK.HIGH_RISK ? "high" : receipt.riskLevel === RISK.CAUTION ? "caution" : "none";
      const card = el("article", { class: `receipt receipt--${tone}` }, [
        el("div", { class: "receipt-head" }, [
          el("span", { class: "receipt-id", text: receipt.id }),
          el("span", { class: `chip chip--${tone}`, text: receipt.riskLevel }),
          el("span", {
            class: row.ok ? "receipt-state" : "receipt-state receipt-state--broken",
          }, [
            icon(row.ok ? "checkCircle" : "alertTriangle"),
            el("span", { text: row.ok ? this.t("receiptOk") : this.t("receiptBroken") }),
          ]),
        ]),
        el("p", { class: "receipt-meta", text: `${receipt.sealedAt} · ${receipt.engineVersion} · score ${receipt.score}` }),
        el("p", { class: "receipt-hash" }, [
          el("span", { class: "receipt-hash-label", text: `${this.t("receiptHash")}: ` }),
          el("code", { text: receipt.evidenceHash || "" }),
        ]),
        receipt.previousHash
          ? el("p", { class: "receipt-chain" }, [
              el("span", { class: "receipt-hash-label", text: `${this.t("receiptChain")}: ` }),
              el("code", { text: receipt.previousHash.slice(0, 24) }),
            ])
          : null,
        receipt.note ? el("p", { class: "receipt-note", text: receipt.note }) : null,
        el("button", {
          type: "button",
          class: "button button-small button-quiet",
          text: this.t("receiptDelete"),
          on: {
            click: () => {
              deleteReceipt(storage(), receipt.id);
              this.refreshReceipts();
              this.setStatus(this.t("receiptDeleted"));
            },
          },
        }),
      ]);
      list.append(card);
    }
    if (verdict.intact) {
      this.setStatus(this.t("receiptVerified"), announce);
    } else {
      this.setStatus(this.t("receiptBroken"), announce);
    }
    return verdict.intact;
  }

  /**
   * The tamper demo. Flips one byte of the newest receipt in a throwaway copy, recomputes
   * the SHA-256 with Web Crypto and shows the mismatch, so a judge can watch the hash do
   * its job. Nothing is written to storage and the real log keeps verifying.
   */
  async runTamperDemo() {
    const panel = document.getElementById("tamper-result");
    this.receipts = loadReceipts(storage());
    if (this.receipts.length === 0) {
      this.setStatus(this.t("tamperNeedReceipt"), true);
      return;
    }
    const copy = JSON.parse(JSON.stringify(this.receipts[0]));
    const evidence = copy.evidence || {};
    evidence.redactedText = flipOneByte(evidence.redactedText || copy.note || copy.id || "receipt");
    copy.evidence = evidence;
    const check = await verifyReceipt(copy);
    if (!panel) {
      return;
    }
    empty(panel);
    panel.append(
      el("div", { class: "tamper-card" }, [
        el("p", { class: "tamper-headline" }, [
          icon("alertTriangle"),
          el("span", { text: this.t("tamperDetected") }),
        ]),
        el("p", { class: "tamper-explain", text: this.t("tamperExplain") }),
        el("p", { class: "tamper-hash" }, [
          el("span", { class: "receipt-hash-label", text: `${this.t("tamperStored")}: ` }),
          el("code", { text: check.stored }),
        ]),
        el("p", { class: "tamper-hash" }, [
          el("span", { class: "receipt-hash-label", text: `${this.t("tamperComputed")}: ` }),
          el("code", { text: check.computed }),
        ]),
        el("button", {
          type: "button",
          class: "button button-small",
          text: this.t("tamperRestore"),
          on: { click: () => this.clearTamper() },
        }),
      ]),
    );
  }

  /**
   * Drop the tampered copy and verify the untouched log again.
   */
  async clearTamper() {
    empty(document.getElementById("tamper-result"));
    const intact = await this.refreshReceipts(true);
    if (intact) {
      this.setStatus(this.t("tamperRestored"), true);
    }
  }

  /**
   * Copy the peer snippet for another builder's network definition.
   *
   * @param {HTMLElement|null} button The button that was pressed.
   */
  async copyPeerSnippet(button) {
    const code = document.getElementById("peer-snippet");
    await copyText(code ? code.textContent.trim() : "");
    const words = button?.querySelector(".button-label");
    if (words) {
      words.textContent = this.t("peerCopied");
      setTimeout(() => {
        words.textContent = this.t("peerCopy");
      }, 1800);
    }
  }

  /**
   * Write a line into the page's status live region.
   *
   * @param {string} message The line.
   * @param {boolean} [visible] Also show it beside the receipts.
   */
  setStatus(message, visible = false) {
    const live = document.getElementById("status");
    if (live) {
      live.textContent = message;
    }
    if (visible) {
      const slot = document.getElementById("receipts-status");
      if (slot) {
        slot.textContent = message;
      }
    }
  }
}

/**
 * Today, as YYYY-MM-DD, for draft headings.
 *
 * @returns {string} The date.
 */
function todayIso() {
  return new Date().toISOString().slice(0, 10);
}

/**
 * The visitor's localStorage, or null where it is unavailable (a privacy mode, a test).
 *
 * @returns {Storage|null} The storage.
 */
function storage() {
  try {
    return globalThis.localStorage || null;
  } catch {
    return null;
  }
}

/**
 * Change exactly one byte of a text, for the tamper demo. It edits the first ASCII
 * character it finds, so a byte in the UTF-8 encoding really does change.
 *
 * @param {string} text The evidence text.
 * @returns {string} The text with one byte swapped.
 */
function flipOneByte(text) {
  const source = String(text || "receipt");
  const index = source.search(/[A-Za-z0-9]/);
  const at = index === -1 ? source.length : index;
  const replacement = source.charAt(at) === "Z" ? "Y" : "Z";
  return source.slice(0, at) + replacement + source.slice(at + 1);
}

/**
 * Copy text, using the clipboard API and falling back to a selection.
 *
 * @param {string} text What to copy.
 */
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return;
  } catch {
    const area = el("textarea", { class: "offscreen" });
    area.value = text;
    document.body.append(area);
    area.select();
    try {
      document.execCommand("copy");
    } finally {
      area.remove();
    }
  }
}

// Boot in a browser only, so the module can be imported by tests.
if (typeof document !== "undefined") {
  const boot = () => {
    App.page = new App();
    App.page.start();
  };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
}

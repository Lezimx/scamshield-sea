// ScamShield SEA — deterministic scam-pattern engine.
//
// This module is the whole detector: no network access, no model, no API key, no DOM.
// It runs in the browser, in the action bridge frame, and under `node --test`, so the
// page and the published agents reason over exactly the same rules.
//
// Two promises shape the code:
//
//   1. Calibration. The engine never says a message is safe. It reports HIGH_RISK,
//      CAUTION, or NO_KNOWN_PATTERN, and NO_KNOWN_PATTERN explicitly means "no known
//      scam pattern was found here", never "this is safe".
//   2. Privacy. Redaction runs before matching and before any result leaves this
//      module, so matched evidence, agent arguments and copies never carry the
//      victim's phone number, bank account, national ID or email.
//
// Rule weights are additive. A rule that stands alone in a harmless message scores
// low; several rules together, or one rule that only a scammer would ever write,
// scores high. See RISK_THRESHOLDS.

export const ENGINE_VERSION = "1.0.0";

/**
 * The three calibrated verdicts. There is deliberately no "safe" value.
 */
export const RISK = Object.freeze({
  HIGH_RISK: "HIGH_RISK",
  CAUTION: "CAUTION",
  NO_KNOWN_PATTERN: "NO_KNOWN_PATTERN",
});

/**
 * Score boundaries between the verdicts. `detectFindings()` sums the weights of the
 * rules that matched, and the sum picks the verdict.
 */
export const RISK_THRESHOLDS = Object.freeze({
  HIGH_RISK: 6,
  CAUTION: 2,
});

/**
 * Official channels a victim can use. Every rule cites at least one of these, and the
 * emergency action plan builds its links from here, so a citation and a next step can
 * never disagree.
 */
export const AUTHORITIES = Object.freeze({
  AOC_1441: {
    id: "AOC_1441",
    name: {
      en: "AOC 1441 — Thailand's Anti-Online Scam Operation Center",
      th: "AOC 1441 — ศูนย์ปฏิบัติการแก้ไขปัญหาอาชญากรรมออนไลน์",
    },
    hotline: "1441",
    url: "https://www.mdes.go.th/mission/153",
    sourceUrl: "https://www.mdes.go.th/mission/153",
    scope: { en: "Thailand, 24 hours", th: "ประเทศไทย ตลอด 24 ชั่วโมง" },
    does: {
      en: "Takes scam reports and works with the banks to freeze money that has just been transferred.",
      th: "รับแจ้งเหตุอาชญากรรมออนไลน์ และประสานธนาคารเพื่ออายัดบัญชีที่เพิ่งถูกโอนเงินออกไป",
    },
  },
  BANK_OF_THAILAND: {
    id: "BANK_OF_THAILAND",
    name: {
      en: "Bank of Thailand (BOT)",
      th: "ธนาคารแห่งประเทศไทย",
    },
    hotline: "",
    url: "https://www.bot.or.th/th/home",
    scope: { en: "Thailand, regulator", th: "ประเทศไทย หน่วยงานกำกับดูแล" },
    does: {
      en: "Regulates Thai banks. Thai banks do not send SMS that ask you to click a link to verify an account, receive a refund or unlock a card.",
      th: "กำกับดูแลธนาคารไทย ธนาคารไทยไม่ส่ง SMS ที่ให้กดลิงก์เพื่อยืนยันบัญชี รับเงินคืน หรือปลดล็อกบัตร",
    },
  },
  THAI_POLICE_ONLINE: {
    id: "THAI_POLICE_ONLINE",
    name: {
      en: "Thai Police Online reporting",
      th: "สถานีตำรวจออนไลน์ (แจ้งความออนไลน์)",
    },
    hotline: "1441",
    url: "https://www.thaipoliceonline.go.th/",
    sourceUrl: "https://www.thaipoliceonline.go.th/",
    scope: { en: "Thailand", th: "ประเทศไทย" },
    does: {
      en: "Lets you file a police report online without going to a station, and gives you a case reference.",
      th: "ให้แจ้งความออนไลน์ได้โดยไม่ต้องไปสถานีตำรวจ และได้เลขคดีอ้างอิงกลับมา",
    },
  },
  CYBER_POLICE: {
    id: "CYBER_POLICE",
    name: {
      en: "Thailand Cyber Crime Investigation Bureau (hotline 1599)",
      th: "กองบังคับการปราบปรามอาชญากรรมทางเทคโนโลยี (สายด่วน 1599)",
    },
    hotline: "1599",
    url: "https://www.ccib.go.th/",
    sourceUrl: "https://ccid1.ccib.go.th/",
    scope: { en: "Thailand", th: "ประเทศไทย" },
    does: {
      en: "Investigates online fraud, fake apps and mule-account networks.",
      th: "สอบสวนคดีฉ้อโกงออนไลน์ แอปปลอม และเครือข่ายบัญชีม้า",
    },
  },
  SCAMSHIELD_SG: {
    id: "SCAMSHIELD_SG",
    name: {
      en: "ScamShield — Singapore Anti-Scam Centre (hotline 1799)",
      th: "ScamShield — ศูนย์ต่อต้านการหลอกลวงสิงคโปร์ (สายด่วน 1799)",
    },
    hotline: "1799",
    url: "https://www.scamshield.gov.sg/",
    sourceUrl: "https://www.scamshield.gov.sg/check-for-scams/scamshield-helpline/",
    scope: { en: "Singapore", th: "สิงคโปร์" },
    does: {
      en: "Checks a suspicious number or message, blocks scam calls and takes reports.",
      th: "ตรวจสอบเบอร์หรือข้อความที่น่าสงสัย บล็อกสายมิจฉาชีพ และรับแจ้งเหตุ",
    },
  },
  NSRC_MY: {
    id: "NSRC_MY",
    name: {
      en: "NSRC 997 — Malaysia National Scam Response Centre",
      th: "NSRC 997 — ศูนย์ตอบโต้การหลอกลวงแห่งชาติ มาเลเซีย",
    },
    hotline: "997",
    url: "https://nfcc.jpm.gov.my/index.php/en/about-nsrc",
    sourceUrl: "https://nfcc.jpm.gov.my/index.php/en/about-nsrc",
    scope: { en: "Malaysia", th: "มาเลเซีย" },
    does: {
      en: "Connects you to your bank and the police in one call so a transfer can be stopped.",
      th: "เชื่อมสายถึงธนาคารและตำรวจในการโทรครั้งเดียว เพื่อระงับการโอนเงิน",
    },
  },
  PDPC: {
    id: "PDPC",
    name: {
      en: "PDPC — Thailand's Personal Data Protection Committee",
      th: "สำนักงานคณะกรรมการคุ้มครองข้อมูลส่วนบุคคล (PDPC)",
    },
    hotline: "",
    url: "https://www.pdpc.or.th/",
    scope: { en: "Thailand, privacy regulator", th: "ประเทศไทย หน่วยงานกำกับดูแลข้อมูลส่วนบุคคล" },
    does: {
      en: "Explains your data-protection rights. ScamShield keeps your message on your device.",
      th: "อธิบายสิทธิของเจ้าของข้อมูล ส่วน ScamShield เก็บข้อความของคุณไว้ในเครื่องคุณเท่านั้น",
    },
  },
});

/**
 * Families group rules in the interface. Each family is one recognisable scam method
 * rather than one keyword.
 */
export const FAMILIES = Object.freeze({
  bank_phishing: {
    en: "Bank / SMS phishing link",
    th: "ลิงก์ฟิชชิงจาก SMS ธนาคาร",
  },
  authority_impersonation: {
    en: "Call-centre / authority impersonation",
    th: "แก๊งคอลเซ็นเตอร์แอบอ้างเจ้าหน้าที่",
  },
  job_task_scam: {
    en: "Job, task scam and investment ponzi",
    th: "งานออนไลน์หลอกลวงและแชร์ลูกโซ่การลงทุน",
  },
  mule_remote: {
    en: "Mule account / remote-control app trap",
    th: "บัญชีม้าและแอปควบคุมหน้าจอ",
  },
  romance_crypto: {
    en: "Romance and crypto urgency",
    th: "โรแมนซ์สแกมและคริปโตเร่งด่วน",
  },
  pressure: {
    en: "Pressure and secrecy tactics",
    th: "เทคนิคกดดันและปิดปาก",
  },
});

// Shared fragments, so the Thai and English spellings stay in one place.
const THAI_BANK = "(?:kbank|kasikorn|scb|siam\\s*commercial|krungthai|krung\\s*thai|ktb|bangkok\\s*bank|bbl|ttb|tisco|gsb|baac|uob|ayudhya|tbank|ธนาคาร|กสิกร|ไทยพาณิชย์|กรุงไทย|กรุงเทพ|ทหารไทย|ออมสิน|ธ\.ก\.ส\.)";
const URL_PATTERN = "(?:https?:\\/\\/|www\\.)[^\\s\"'<>)]{3,}|\\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.(?:com|net|org|co|io|app|link|top|xyz|click|info|online|site|shop|live|icu|vip|cc|me|ly|gl|th|sg|my)(?:\\/[^\\s\"'<>)]*)?";
const SHORTENER = "(?:bit\\.ly|tinyurl\\.com|cutt\\.ly|rebrand\\.ly|is\\.gd|rb\\.gy|t\\.co|shorturl\\.at|tiny\\.cc|s\\.id|lin\\.ee|linktr\\.ee|bitly\\.com)";

const REGEX_URL = new RegExp(URL_PATTERN, "gi");
const REGEX_BANK = new RegExp(THAI_BANK, "i");

/**
 * The rules. Order matters only for the report.
 *
 * `anyOf` matches if any pattern matches. `allOf` must match every pattern, which is
 * how "a bank name together with a link" becomes one finding instead of two.
 */
export const RULES = Object.freeze([
  {
    id: "bot_sms_link",
    family: "bank_phishing",
    weight: 5,
    anyOf: [new RegExp(URL_PATTERN, "gi")],
    allOf: [REGEX_BANK],
    sources: ["BANK_OF_THAILAND"],
    title: {
      en: "A bank message that carries a clickable link",
      th: "ข้อความจากธนาคารที่มีลิงก์ให้กด",
    },
    detail: {
      en: "Thai banks do not send SMS that ask you to open a link to verify an account, take a refund, or unlock a card. A message that names a bank and carries a link is the signature shape of Thai bank phishing.",
      th: "ธนาคารไทยไม่ส่ง SMS ให้กดลิงก์เพื่อยืนยันบัญชี รับเงินคืน หรือปลดล็อกบัตร ข้อความที่อ้างชื่อธนาคารและมีลิงก์ให้กด คือรูปแบบหลักของฟิชชิงธนาคารไทย",
    },
  },
  {
    id: "lookalike_domain",
    family: "bank_phishing",
    weight: 4,
    anyOf: [
      new RegExp(`${THAI_BANK}[\\w.-]{0,24}[-_.](?:secure|verify|verification|update|login|auth|confirm|online|service|center|center-|help|support)`, "gi"),
      /(?:^|[\s/.])(?:kbank|scb|ktb|bbl|ttb|gsb)[-_.](?:secure|verify|login|auth|update)\b/gi,
      /(?:secure|verify|login|auth)[-_.](?:kbank|scb|ktb|bbl|ttb|gsb|thai[-_]?bank)\b/gi,
    ],
    sources: ["BANK_OF_THAILAND"],
    title: {
      en: "A lookalike bank domain",
      th: "ชื่อโดเมนเลียนแบบธนาคาร",
    },
    detail: {
      en: "The address is built from a bank name plus a word like secure, verify or login. Genuine bank sites do not need those words, so this shape is registered by scammers.",
      th: "ที่อยู่เว็บถูกสร้างจากชื่อธนาคารรวมกับคำอย่าง secure verify หรือ login เว็บธนาคารจริงไม่ต้องใช้คำเหล่านี้ จึงเป็นรูปแบบที่มิจฉาชีพจดโดเมนขึ้นมาเอง",
    },
  },
  {
    id: "shortened_or_burner_link",
    family: "bank_phishing",
    weight: 2,
    anyOf: [
      new RegExp(SHORTENER, "gi"),
      /https?:\/\/[^\s/]*\.(?:top|xyz|click|info|online|site|shop|live|icu|vip|cc|buzz|rest)\b/gi,
    ],
    sources: ["BANK_OF_THAILAND", "AOC_1441"],
    title: {
      en: "A shortened or throwaway link",
      th: "ลิงก์ย่อหรือโดเมนราคาถูก",
    },
    detail: {
      en: "Short links hide the real destination, and cheap top-level domains are bought by the thousand. Neither is proof of a scam on its own, but a bank, a courier or a government office has no reason to use one.",
      th: "ลิงก์ย่อซ่อนปลายทางจริง และโดเมนระดับบนที่ราคาถูกถูกซื้อกันเป็นพัน ๆ อย่าง ทั้งสองอย่างยังไม่ใช่ข้อพิสูจน์ว่าเป็นมิจฉาชีพ แต่ธนาคาร ขนส่ง หรือหน่วยงานรัฐไม่มีความจำเป็นต้องใช้",
    },
  },
  {
    id: "thai_bank_sms_phishing",
    family: "bank_phishing",
    weight: 3,
    anyOf: [
      /บัญชี.{0,12}(?:ถูกระงับ|ถูกอายัด|ผิดปกติ|ปิดใช้งาน)/g,
      /(?:ระงับ|อายัด)การใช้งาน/g,
      /ยืนยันตัวตน/g,
      /อัปเดตข้อมูล(?:ส่วนตัว|บัญชี)?/g,
      /ข้อมูล(?:ของท่าน)?ไม่ถูกต้อง/g,
      /เข้าสู่ระบบเพื่อ(?:ยืนยัน|อัปเดต)/g,
    ],
    sources: ["BANK_OF_THAILAND", "AOC_1441"],
    title: {
      en: "Thai wording that pushes you to re-verify an account",
      th: "ถ้อยคำไทยที่กดดันให้ยืนยันบัญชีใหม่",
    },
    detail: {
      en: "Real Thai bank alerts report an amount, a time and a channel. They do not warn that an account is suspended and then ask you to verify yourself through a link.",
      th: "ข้อความแจ้งเตือนธนาคารจริงจะบอกยอดเงิน เวลา และช่องทาง ไม่ใช่บอกว่าบัญชีถูกระงับแล้วให้ยืนยันตัวตนผ่านลิงก์",
    },
  },
  {
    id: "parcel_or_customs_fee",
    family: "bank_phishing",
    weight: 3,
    anyOf: [
      /พัสดุ.{0,20}(?:ค้าง|ตกค้าง|ไม่ได้|ไม่สำเร็จ|ตีกลับ|ค่าธรรมเนียม|ภาษี)/g,
      /(?:ไปรษณีย์|kerry|flash\s*express|j&t|ninjavan|best\s*express|dhl|fedex)/gi,
      /(?:parcel|package|delivery|courier).{0,30}(?:failed|held|stuck|customs|fee|redeliver|clearance)/gi,
      /(?:customs|clearance|import\s*duty).{0,30}(?:fee|pay|release|charge)/gi,
    ],
    sources: ["AOC_1441", "SCAMSHIELD_SG", "NSRC_MY"],
    title: {
      en: "A parcel or customs fee that has to be paid now",
      th: "ค่าพัสดุหรือค่าศุลกากรที่ต้องจ่ายเดี๋ยวนี้",
    },
    detail: {
      en: "Cross-border parcel scams copy the words of real couriers. A real courier bills through its own app or tracking page, and customs duty is paid to customs, not to a link in an SMS.",
      th: "แก๊งพัสดุข้ามพรมแดนลอกถ้อยคำของขนส่งจริง ขนส่งจริงเรียกเก็บผ่านแอปหรือหน้าติดตามพัสดุของตัวเอง และภาษีศุลกากรจ่ายกับศุลกากร ไม่ใช่จ่ายผ่านลิงก์ใน SMS",
    },
  },
  {
    id: "fake_authority",
    family: "authority_impersonation",
    weight: 4,
    anyOf: [
      /(?:ตำรวจ|เจ้าหน้าที่ตำรวจ|สภ\.|dsi|กรมสอบสวนคดีพิเศษ|ศุลกากร|ปปง\.|amlo|อัยการ|ศาล|ตรวจคนเข้าเมือง)/gi,
      /(?:police|interpol|immigration|customs\s*officer|court|prosecutor|anti-?money\s*laundering)/gi,
      /(?:หมายจับ|หมายเรียก|คดีฟอกเงิน|บัญชีเกี่ยวข้องกับคดี)/g,
      /(?:arrest\s*warrant|warrant\s+of\s+arrest|money\s*laundering\s*case|you\s+are\s+a\s+suspect)/gi,
    ],
    sources: ["AOC_1441", "CYBER_POLICE", "THAI_POLICE_ONLINE"],
    title: {
      en: "Someone claiming to be the police, DSI, customs or a court",
      th: "การอ้างตัวเป็นตำรวจ DSI ศุลกากร หรือศาล",
    },
    detail: {
      en: "Thai police never phone you to demand money, never open a case over a video call, and never ask you to move money to a \"safe account\". A real warrant is served in person at a station.",
      th: "ตำรวจไทยไม่โทรเรียกเงิน ไม่เปิดคดีผ่านวิดีโอคอล และไม่ให้ย้ายเงินไปบัญชีปลอดภัย หมายจับจริงต้องส่งด้วยตนเองที่สถานีตำรวจ",
    },
  },
  {
    id: "video_call_verification",
    family: "authority_impersonation",
    weight: 3,
    anyOf: [
      /วิดีโอคอล/g,
      /(?:เปิด|หัน)กล้อง/g,
      /video\s*call/gi,
      /(?:add|แอด)(?:\s*line)?\s*(?:แล้ว)?\s*(?:โทร|video)/gi,
      /screen\s*shar/gi,
    ],
    sources: ["AOC_1441"],
    title: {
      en: "A demand to continue the case over a video call",
      th: "การบังคับให้ทำคดีต่อผ่านวิดีโอคอล",
    },
    detail: {
      en: "This is the routine of the call-centre gangs: a video call with a fake uniform, a fake courtroom or a fake document. Official Thai business is done at a counter, not on a call.",
      th: "นี่คือขั้นตอนปกติของแก๊งคอลเซ็นเตอร์ คือวิดีโอคอลกับเครื่องแบบปลอม ห้องพิจารณาปลอม หรือเอกสารปลอม งานราชการไทยทำที่เคาน์เตอร์ ไม่ได้ทำผ่านสาย",
    },
  },
  {
    id: "transfer_to_verify",
    family: "authority_impersonation",
    weight: 4,
    anyOf: [
      /โอน(?:เงิน)?เพื่อ(?:ยืนยัน|ตรวจสอบ)/g,
      /บัญชี(?:ปลอดภัย|ตรวจสอบ)/g,
      /ย้ายเงิน(?:ไป|เข้าบัญชี)/g,
      /(?:transfer|move)\s+(?:the\s+)?(?:money|funds).{0,24}(?:verify|verify|check|safe\s*account)/gi,
      /safe\s*account/gi,
    ],
    sources: ["AOC_1441", "BANK_OF_THAILAND", "CYBER_POLICE"],
    title: {
      en: "A request to move money in order to \"verify\" it",
      th: "การขอให้ย้ายเงินเพื่อ \"ตรวจสอบ\"",
    },
    detail: {
      en: "No bank and no government office verifies an account by receiving a transfer. Money sent to a \"safe account\" is money sent to a mule account.",
      th: "ไม่มีธนาคารและไม่มีหน่วยงานรัฐใดตรวจสอบบัญชีด้วยการรับโอน เงินที่โอนไป \"บัญชีปลอดภัย\" คือเงินที่โอนเข้าบัญชีม้า",
    },
  },
  {
    id: "otp_request",
    family: "authority_impersonation",
    weight: 5,
    anyOf: [
      /(?:แจ้ง|บอก|ส่ง|ขอ)\s*(?:รหัส\s*)?(?:otp|โอทีพี|รหัส\s*ยืนยัน|รหัสผ่าน)/gi,
      /(?:send|share|give|tell|forward)\s+(?:me\s+)?(?:the\s+)?(?:otp|code|pin|password)/gi,
      /(?:read|อ่าน)\s*(?:รหัส|otp).{0,12}(?:ให้ฟัง|ให้)/gi,
    ],
    sources: ["BANK_OF_THAILAND", "AOC_1441"],
    title: {
      en: "Someone asking for your OTP or password",
      th: "การขอรหัส OTP หรือรหัสผ่าน",
    },
    detail: {
      en: "The one-time code is the last lock on your account. Bank staff, police and shop staff never need it, and anyone who asks for it is taking your money.",
      th: "รหัสใช้ครั้งเดียวคือกุญแจชั้นสุดท้ายของบัญชี พนักงานธนาคาร ตำรวจ และร้านค้าไม่ต้องใช้รหัสนี้ ใครที่ขอรหัสคือคนที่กำลังเอาเงินคุณ",
    },
  },
  {
    id: "task_scam",
    family: "job_task_scam",
    weight: 4,
    anyOf: [
      /(?:กดไลก์|กดไลค์|ไลก์|รีวิว|แชร์).{0,24}(?:ได้เงิน|มีรายได้|รับเงิน|ค่าตอบแทน)/g,
      /(?:like|share|review|rate)\b.{0,30}\b(?:earn|paid|income|commission|usdt|thb|usd|daily)/gi,
      /(?:งานออนไลน์|ภารกิจ|งานพิเศษ).{0,40}(?:รายได้|ค่าคอม|ได้เงิน|รายวัน)/g,
      /(?:part[-\s]?time\s+job|task|mission|recruiter)\b.{0,60}\b(?:earn|commission|paid\s+daily|usdt|income|daily)/gi,
      /(?:รายได้|กำไร).{0,12}(?:ต่อวัน|วันละ|รายวัน)/g,
    ],
    sources: ["AOC_1441", "SCAMSHIELD_SG", "NSRC_MY"],
    title: {
      en: "A job offer that pays for likes, shares or small tasks",
      th: "ข้อเสนองานที่จ่ายเงินให้กดไลก์ แชร์ หรือทำงานเล็ก ๆ",
    },
    detail: {
      en: "The first few tasks really do pay, usually a few hundred baht, because that is the bait. The platform is run by the people who will later take your deposit.",
      th: "งานสองสามชิ้นแรกจ่ายจริง มักเป็นเงินหลักร้อย เพื่อเป็นเหยื่อล่อ ตัวแพลตฟอร์มคือคนเดียวกับที่จะเอาเงินมัดจำของคุณในภายหลัง",
    },
  },
  {
    id: "deposit_to_unlock",
    family: "job_task_scam",
    weight: 4,
    anyOf: [
      /(?:ฝาก|เติม|วาง)(?:เงิน)?(?:ก่อน|เพิ่ม).{0,24}(?:ถอน|ปลดล็อก|ปลด)/g,
      /(?:ถอน| withdraw).{0,20}(?:ไม่ได้|ค้าง|ต้องจ่าย|fee)/gi,
      /(?:deposit|top[-\s]?up|pay)\b.{0,30}\b(?:unlock|release|activat|withdraw)/gi,
      /(?:unlock|unlocking|release|activat|withdraw|withdrawal)\b.{0,30}\b(?:fee|deposit|top[-\s]?up|payment|balance|hold)/gi,
      /pay\s+to\s+(?:unlock|withdraw|release)/gi,
      /(?:ค่าธรรมเนียม|ค่ามัดจำ|เงินค้ำประกัน).{0,20}(?:ถอน|ปลดล็อก|ก่อน)/g,
    ],
    sources: ["AOC_1441", "SCAMSHIELD_SG"],
    title: {
      en: "A withdrawal that only opens after another payment",
      th: "การถอนเงินที่เปิดได้ต่อเมื่อจ่ายเพิ่ม",
    },
    detail: {
      en: "In a task or investment scam the balance on screen is a number in a database the scammer controls. Every fee you pay to release it is the real transfer; the balance never arrives.",
      th: "ในแชมงานหรือแชมลงทุน ยอดเงินบนหน้าจอคือตัวเลขในฐานข้อมูลที่มิจฉาชีพควบคุม ทุกค่าธรรมเนียมที่จ่ายเพื่อปลดล็อกคือเงินจริงที่โอนออกไป ส่วนยอดในหน้าจอไม่เคยมาถึง",
    },
  },
  {
    id: "guaranteed_returns",
    family: "job_task_scam",
    weight: 3,
    anyOf: [
      /(?:กำไร|ผลตอบแทน|ปันผล).{0,16}(?:ชัวร์|แน่นอน|การันตี|รับประกัน)/g,
      /(?:ชัวร์|การันตี|รับประกัน).{0,16}(?:กำไร|ผลตอบแทน|ร้อยละ|%)/g,
      /guaranteed\s+(?:daily\s+)?(?:return|profit|income|roi)/gi,
      /risk[-\s]?free\s+(?:profit|return|investment)/gi,
    ],
    sources: ["AOC_1441", "SCAMSHIELD_SG", "NSRC_MY"],
    title: {
      en: "A guaranteed return",
      th: "ผลตอบแทนที่รับประกัน",
    },
    detail: {
      en: "No licensed investment guarantees a return. A promise of a fixed daily or weekly percentage is the shape of a ponzi scheme, whatever the platform is called.",
      th: "การลงทุนที่ได้รับใบอนุญาตไม่มีการรับประกันผลตอบแทน คำสัญญาว่าจะได้เปอร์เซ็นต์คงที่รายวันหรือรายสัปดาห์ คือรูปแบบของแชร์ลูกโซ่ ไม่ว่าแพลตฟอร์มจะชื่ออะไร",
    },
  },
  {
    id: "apk_install",
    family: "mule_remote",
    weight: 4,
    anyOf: [
      /\.apk\b/gi,
      /(?:ติดตั้ง|โหลด|ดาวน์โหลด)(?:แอป|แอพ|โปรแกรม)(?:ใหม่|นี้|ที่ส่งให้)?/g,
      /install\s+(?:this|our)\s+app/gi,
      /download\s+(?:this|our)\s+(?:app|file)/gi,
    ],
    sources: ["CYBER_POLICE", "AOC_1441"],
    title: {
      en: "An app file sent to you to install",
      th: "ไฟล์แอปที่ส่งมาให้ติดตั้ง",
    },
    detail: {
      en: "Android apps arrive only from the Play Store. An .apk file sent by chat can read your screen, your SMS and your banking app, and it is how most Thai accounts are drained.",
      th: "แอป Android มาจาก Play Store เท่านั้น ไฟล์ .apk ที่ส่งมาทางแชทสามารถอ่านหน้าจอ อ่าน SMS และอ่านแอปธนาคารของคุณได้ และเป็นวิธีที่ทำให้บัญชีคนไทยถูกดูดเงินมากที่สุด",
    },
  },
  {
    id: "remote_control",
    family: "mule_remote",
    weight: 4,
    anyOf: [
      /teamviewer|anydesk|quick\s*support|rustdesk/gi,
      /(?:แชร์|แชริ่ง)หน้าจอ/g,
      /remote\s+(?:access|control|desktop)/gi,
      /(?:รีโมท|ควบคุมหน้าจอ)/g,
    ],
    sources: ["CYBER_POLICE", "BANK_OF_THAILAND"],
    title: {
      en: "Screen sharing or remote control of your phone",
      th: "การแชร์หน้าจอหรือให้ควบคุมเครื่อง",
    },
    detail: {
      en: "With remote access the caller watches your OTP arrive and taps the confirm button himself. No bank, courier or government office ever needs to control your screen.",
      th: "เมื่อให้รีโมท ผู้โทรจะเห็น OTP ที่เข้ามาและกดยืนยันเองได้ ไม่มีธนาคาร ขนส่ง หรือหน่วยงานรัฐใดต้องควบคุมหน้าจอของคุณ",
    },
  },
  {
    id: "mule_account",
    family: "mule_remote",
    weight: 4,
    anyOf: [
      /บัญชีม้า/g,
      /mule\s*account/gi,
      /(?:โอน|เข้าบัญชี)ผิด.{0,16}(?:โอนคืน|ส่งคืน)/g,
      /(?:transferred|sent).{0,12}by\s+mistake.{0,24}(?:return|send\s+it\s+back)/gi,
      /(?:ยืม|ขอใช้)บัญชี.{0,20}(?:รับเงิน|โอนเงิน)/g,
      /(?:รับเงินแทน|รับโอนเงินแทน)/g,
    ],
    sources: ["AOC_1441", "CYBER_POLICE", "BANK_OF_THAILAND"],
    title: {
      en: "Use of your account by someone else",
      th: "การใช้บัญชีของคุณโดยคนอื่น",
    },
    detail: {
      en: "Lending your account, or returning a \"wrong\" transfer yourself, makes you the mule in a police case. Report the transfer to your bank and let the bank reverse it.",
      th: "การให้ยืมบัญชี หรือโอนเงินคืนด้วยตัวเองในกรณี \"โอนผิด\" ทำให้คุณกลายเป็นบัญชีม้าในคดีอาญา ให้แจ้งธนาคารเพื่อให้ธนาคารโอนคืนเอง",
    },
  },
  {
    id: "crypto_channel",
    family: "romance_crypto",
    weight: 3,
    anyOf: [
      /\busdt\b|\btether\b|\bbitcoin\b|\bbtc\b|\beth(?:ereum)?\b|\btrx\b/gi,
      /(?:กระเป๋า|วอลเล็ต).{0,12}(?:คริปโต|ดิจิทัล|usdt)/g,
      /(?:ลงทุน|เทรด|ซื้อขาย).{0,16}(?:คริปโต|ทอง|forex|ค่าเงิน)/g,
      /(?:crypto|forex|trading)\s+(?:platform|account|signal)/gi,
    ],
    sources: ["AOC_1441", "SCAMSHIELD_SG"],
    title: {
      en: "Payment or investment through crypto",
      th: "การชำระเงินหรือลงทุนผ่านคริปโต",
    },
    detail: {
      en: "A transfer to a crypto wallet cannot be recalled and cannot be frozen by a bank or by AOC 1441. Scam platforms prefer it for exactly that reason.",
      th: "การโอนเข้าคริปโตวอลเล็ตเรียกคืนไม่ได้ และธนาคารหรือ AOC 1441 อายัดไม่ได้ แพลตฟอร์มมิจฉาชีพจึงชอบใช้ช่องทางนี้",
    },
  },
  {
    id: "romance_language",
    family: "romance_crypto",
    weight: 3,
    anyOf: [
      /(?:ที่รัก| darling| honey)/gi,
      /(?:พบกัน|รู้จักกัน).{0,20}(?:ในแอป|ออนไลน์|ทินเดอร์|tinder)/g,
      /met\s+(?:you\s+)?on\s+(?:tinder|bumble|hinge|facebook|instagram)/gi,
      /(?:my\s+love|my\s+dear).{0,40}(?:invest|money|transfer|wallet)/gi,
      /(?:โอนเงินให้|ช่วยจ่าย|ต้องการเงิน).{0,24}(?:หน่อย|ด่วน)/g,
    ],
    sources: ["AOC_1441", "SCAMSHIELD_SG", "NSRC_MY"],
    title: {
      en: "Affection that turns into a money request",
      th: "ความสัมพันธ์ที่กลายเป็นการขอเงิน",
    },
    detail: {
      en: "Pig-butchering starts as a friendship or a romance, takes weeks to build, and ends with a trading platform you cannot withdraw from.",
      th: "แก๊งโรแมนซ์สแกมเริ่มจากมิตรภาพหรือความรัก ใช้เวลาหลายสัปดาห์สร้างความเชื่อใจ และจบที่แพลตฟอร์มเทรดที่ถอนเงินไม่ได้",
    },
  },
  {
    id: "urgency_pressure",
    family: "pressure",
    weight: 2,
    anyOf: [
      /ภายใน\s*\d+\s*(?:ชั่วโมง|นาที|วัน)/g,
      /(?:ด่วนที่สุด|ด่วนมาก|ทันที|ก่อนเวลา)/g,
      /(?:จะถูก|อาจถูก)(?:ระงับ|อายัด|ปิด|ลบ)/g,
      /urgent(?:ly)?|immediately|last\s+warning|final\s+notice|act\s+now|within\s+\d+\s*(?:hours|minutes)/gi,
    ],
    sources: ["AOC_1441", "BANK_OF_THAILAND"],
    title: {
      en: "A deadline that pushes you to act before thinking",
      th: "กำหนดเวลาที่กดดันให้ตัดสินใจก่อนคิด",
    },
    detail: {
      en: "A real bank, courier or court writes to you with time to answer. A countdown is there to stop you from calling the official number and checking.",
      th: "ธนาคาร ขนส่ง หรือศาลจริงส่งเรื่องมาโดยให้เวลาตอบโต้ กำหนดเวลานับถอยหลังมีไว้เพื่อไม่ให้คุณโทรไปตรวจสอบกับเบอร์ทางการ",
    },
  },
  {
    id: "secrecy_pressure",
    family: "pressure",
    weight: 3,
    anyOf: [
      /อย่าบอก(?:ใคร|ใครเลย|คนอื่น)/g,
      /เก็บ(?:เรื่องนี้)?เป็นความลับ/g,
      /ห้าม(?:แจ้ง|บอก)(?:ตำรวจ|ธนาคาร|ญาติ)/g,
      /do\s+not\s+tell\s+(?:anyone|your\s+bank|the\s+police)/gi,
      /keep\s+(?:this|it)\s+(?:confidential|secret|between\s+us)/gi,
    ],
    sources: ["AOC_1441", "CYBER_POLICE"],
    title: {
      en: "An instruction to keep the conversation secret",
      th: "คำสั่งให้ปิดเรื่องนี้เป็นความลับ",
    },
    detail: {
      en: "No official process asks you to hide it from your family, your bank or the police. Secrecy is there so that nobody can tell you it is a scam.",
      th: "ไม่มีขั้นตอนราชการใดสั่งให้ปิดเรื่องจากครอบครัว ธนาคาร หรือตำรวจ การปิดปากมีไว้เพื่อไม่ให้ใครเตือนคุณว่าเป็นมิจฉาชีพ",
    },
  },
]);

/**
 * Patterns that hide identity inside a message. Longest first: a 13-digit ID must be
 * found before the 10-12 digit account rule can claim part of it.
 *
 * `replace` receives the match and returns the token, so a secret code keeps the word
 * in front of it ("OTP [SECRET_CODE]").
 */
export const PII_PATTERNS = Object.freeze([
  {
    kind: "email",
    label: { en: "email address", th: "อีเมล" },
    pattern: /[\p{L}\p{N}._%+-]+@[\p{L}\p{N}.-]+\.[\p{L}]{2,}/gu,
    token: "[EMAIL]",
  },
  {
    kind: "phone",
    label: { en: "phone number", th: "เบอร์โทรศัพท์" },
    pattern: /(?:\+?66|0)[\s-]?[689](?:[\s-]?\d){8}/g,
    token: "[PHONE]",
  },
  {
    kind: "phone",
    label: { en: "phone number", th: "เบอร์โทรศัพท์" },
    pattern: /\+\d{1,3}[\s-]?\d{1,4}[\s-]?\d{3,4}[\s-]?\d{3,4}/g,
    token: "[PHONE]",
  },
  {
    kind: "phone",
    label: { en: "phone number", th: "เบอร์โทรศัพท์" },
    pattern: /0[2-7][\s-]?\d{3}[\s-]?\d{4}/g,
    token: "[PHONE]",
  },
  {
    kind: "national_id",
    label: { en: "national ID number", th: "เลขบัตรประชาชน" },
    pattern: /\b\d(?:[\s-]?\d){12}\b/g,
    token: "[NATIONAL_ID]",
  },
  {
    kind: "account_number",
    label: { en: "account number", th: "เลขบัญชี" },
    pattern: /\b\d(?:[\s-]?\d){9,11}\b/g,
    token: "[ACCOUNT_NUMBER]",
  },
  {
    kind: "secret_code",
    label: { en: "one-time code", th: "รหัสใช้ครั้งเดียว" },
    pattern: /((?:otp|OTP|รหัส(?:ยืนยัน)?|รหัส\s*otp)\D{0,8})(\d{4,8})/gu,
    token: null,
    replace: (match, prefix) => `${prefix}[SECRET_CODE]`,
  },
]);

/**
 * The calibrated disclaimer, shown with every verdict. It is worded so that it cannot
 * be read as a guarantee of safety.
 */
export const DISCLAIMER = Object.freeze({
  en: "This is a pattern check, not a guarantee. ScamShield never says a message is safe: NO_KNOWN_PATTERN only means none of the known Southeast Asian scam patterns matched. Verify through an official channel before you pay, transfer or share anything.",
  th: "นี่คือการตรวจหารูปแบบ ไม่ใช่การรับประกัน ScamShield จะไม่บอกว่าข้อความใดปลอดภัย: NO_KNOWN_PATTERN หมายความว่าไม่พบรูปแบบมิจฉาชีพที่รู้จักในภูมิภาคนี้เท่านั้น ก่อนจ่ายเงิน โอนเงิน หรือให้ข้อมูลใด ๆ โปรดตรวจสอบผ่านช่องทางทางการด้วยตัวเอง",
});

/**
 * The verdict, in words a person can act on. Never "safe".
 */
export const RISK_LABELS = Object.freeze({
  HIGH_RISK: {
    en: "HIGH RISK",
    th: "เสี่ยงสูงมาก",
    meaning: {
      en: "Several known scam patterns match. Treat it as an attempt to take your money and stop here.",
      th: "พบหลายรูปแบบมิจฉาชีพที่รู้จัก ให้ถือว่าเป็นการพยายามเอาเงินคุณและหยุดตรงนี้",
    },
  },
  CAUTION: {
    en: "CAUTION",
    th: "ควรระวัง",
    meaning: {
      en: "One or two suspicious signals. Not proof of a scam, but do not act until you have checked with the official channel.",
      th: "พบสัญญาณน่าสงสัยหนึ่งถึงสองอย่าง ยังไม่ใช่ข้อพิสูจน์ว่าเป็นมิจฉาชีพ แต่ยังไม่ควรทำอะไรจนกว่าจะตรวจสอบกับช่องทางทางการ",
    },
  },
  NO_KNOWN_PATTERN: {
    en: "NO KNOWN PATTERN",
    th: "ยังไม่พบรูปแบบที่รู้จัก",
    meaning: {
      en: "No known scam pattern matched this text. That is not a clean bill of health: check the sender and the official app yourself.",
      th: "ไม่พบรูปแบบมิจฉาชีพที่รู้จักในข้อความนี้ ซึ่งไม่ใช่ใบรับรองความปลอดภัย โปรดตรวจสอบผู้ส่งและแอปทางการด้วยตัวเอง",
    },
  },
});

/**
 * Emergency steps, by verdict. Each step carries the authority it comes from, so the
 * link a victim taps is the link the rule cited.
 *
 * @param {string} riskLevel One of RISK.
 * @returns {Array<object>} The steps, each with en, th, authority (or null) and href.
 */
export function buildActionPlan(riskLevel) {
  const aoc = AUTHORITIES.AOC_1441;
  const bank = AUTHORITIES.BANK_OF_THAILAND;
  const police = AUTHORITIES.THAI_POLICE_ONLINE;
  const steps = [];
  if (riskLevel === RISK.HIGH_RISK) {
    steps.push({
      en: "Stop. Do not send money, top up, share a screen or install any file.",
      th: "หยุดทันที อย่าโอนเงิน อย่าเติมเงิน อย่าแชร์หน้าจอ และอย่าติดตั้งไฟล์ใด ๆ",
      authority: null,
      href: "",
    });
    steps.push({
      en: `Call AOC 1441 now (${aoc.hotline}). It is the 24-hour national scam line and it can ask the banks to freeze a transfer that has just gone out.`,
      th: `โทร AOC ${aoc.hotline} ทันที เป็นสายด่วนกลางตลอด 24 ชั่วโมง และขอให้ธนาคารอายัดการโอนที่เพิ่งออกไปได้`,
      authority: aoc.id,
      href: aoc.url,
    });
    steps.push({
      en: "Call your own bank's number on the back of your card, not a number from the message, and ask it to freeze the account and the receiving account.",
      th: "โทรเบอร์ธนาคารของคุณเองที่อยู่หลังบัตร ไม่ใช่เบอร์จากข้อความ และขอให้อายัดบัญชีของคุณและบัญชีปลายทาง",
      authority: bank.id,
      href: bank.url,
    });
    steps.push({
      en: `File the report at Thai Police Online and keep the case reference: ${police.url}`,
      th: `แจ้งความออนไลน์และเก็บเลขคดีอ้างอิงไว้: ${police.url}`,
      authority: police.id,
      href: police.url,
    });
    steps.push({
      en: "Keep the evidence: screenshots, the sender's number, the link, and a sealed receipt from this page. Do not delete the chat.",
      th: "เก็บหลักฐานไว้: ภาพหน้าจอ เบอร์ผู้ส่ง ลิงก์ และใบรับหลักฐานที่ปิดผนึกจากหน้านี้ อย่าลบแชท",
      authority: null,
      href: "",
    });
    return steps;
  }
  if (riskLevel === RISK.CAUTION) {
    steps.push({
      en: "Do not use the link, the number or the account in the message. Open the official app instead.",
      th: "อย่าใช้ลิงก์ เบอร์ หรือเลขบัญชีที่อยู่ในข้อความ ให้เปิดแอปทางการแทน",
      authority: null,
      href: "",
    });
    steps.push({
      en: `Check with the organisation itself on its published number, or call AOC ${aoc.hotline} to ask whether the pattern is known.`,
      th: `ตรวจสอบกับหน่วยงานนั้นโดยตรงที่เบอร์ที่ประกาศไว้ หรือโทร AOC ${aoc.hotline} เพื่อถามว่ารูปแบบนี้เป็นที่รู้จักหรือไม่`,
      authority: aoc.id,
      href: aoc.url,
    });
    steps.push({
      en: "If you already shared a code or an account number, call your bank now and change your password.",
      th: "ถ้าคุณให้รหัสหรือเลขบัญชีไปแล้ว ให้โทรธนาคารทันทีและเปลี่ยนรหัสผ่าน",
      authority: bank.id,
      href: bank.url,
    });
    return steps;
  }
  steps.push({
    en: "Nothing here matched a known scam pattern, but that is not proof of safety. Open the official app or website yourself, from a bookmark you already trust.",
    th: "ไม่พบรูปแบบมิจฉาชีพที่รู้จักในข้อความนี้ แต่ไม่ได้แปลว่าปลอดภัย ให้เปิดแอปหรือเว็บทางการด้วยตัวเองจากบุ๊กมาร์กที่คุณเชื่อถืออยู่แล้ว",
    authority: null,
    href: "",
  });
  steps.push({
    en: `If you are unsure, ask before you act: AOC ${aoc.hotline} (Thailand), 1799 (Singapore) or 997 (Malaysia).`,
    th: `ถ้าไม่แน่ใจ ถามก่อนทำ: AOC ${aoc.hotline} (ไทย) 1799 (สิงคโปร์) หรือ 997 (มาเลเซีย)`,
    authority: aoc.id,
    href: aoc.url,
  });
  return steps;
}

/**
 * Hide identity in a message.
 *
 * Every pattern runs once, in order, over the text the previous pattern produced. The
 * result is what the page displays and what any agent receives.
 *
 * @param {string} text The raw message.
 * @returns {{text: string, counts: Array<{kind: string, label: object, count: number}>, total: number}}
 *   The redacted text, how many of each kind were hidden, and the total.
 */
export function redactPII(text) {
  let output = typeof text === "string" ? text : "";
  const counts = [];
  for (const rule of PII_PATTERNS) {
    let found = 0;
    if (typeof rule.replace === "function") {
      output = output.replace(rule.pattern, (...args) => {
        const match = args[0];
        const prefix = typeof args[1] === "string" ? args[1] : "";
        found += 1;
        return rule.replace(match, prefix);
      });
    } else {
      output = output.replace(rule.pattern, () => {
        found += 1;
        return rule.token;
      });
    }
    if (found > 0) {
      const known = counts.find((entry) => entry.kind === rule.kind);
      if (known) {
        known.count += found;
      } else {
        counts.push({ kind: rule.kind, label: rule.label, count: found });
      }
    }
  }
  const total = counts.reduce((sum, entry) => sum + entry.count, 0);
  return { text: output, counts, total };
}

/**
 * Match the rules against text that has already been redacted.
 *
 * @param {string} text Redacted text.
 * @returns {Array<object>} One finding per rule that matched, with its evidence.
 */
export function detectFindings(text) {
  const source = typeof text === "string" ? text : "";
  const findings = [];
  for (const rule of RULES) {
    if (Array.isArray(rule.allOf) && rule.allOf.length > 0) {
      const everyOne = rule.allOf.every((pattern) => {
        pattern.lastIndex = 0;
        return pattern.test(source);
      });
      if (!everyOne) {
        continue;
      }
    }
    const evidence = [];
    for (const pattern of rule.anyOf) {
      pattern.lastIndex = 0;
      for (const match of source.matchAll(pattern)) {
        const phrase = (match[0] || "").trim();
        if (phrase && !evidence.includes(phrase)) {
          evidence.push(phrase);
        }
      }
    }
    if (evidence.length === 0) {
      continue;
    }
    findings.push({
      id: rule.id,
      family: rule.family,
      weight: rule.weight,
      title: rule.title,
      detail: rule.detail,
      evidence: evidence.map((phrase) => (phrase.length > 96 ? `${phrase.slice(0, 93)}…` : phrase)),
      sources: rule.sources.slice(),
    });
  }
  return findings;
}

/**
 * Turn findings into a verdict.
 *
 * @param {Array<object>} findings From detectFindings.
 * @returns {{riskLevel: string, score: number, families: string[]}}
 */
export function scoreFindings(findings) {
  const score = findings.reduce((sum, finding) => sum + (finding.weight || 0), 0);
  let riskLevel = RISK.NO_KNOWN_PATTERN;
  if (score >= RISK_THRESHOLDS.HIGH_RISK) {
    riskLevel = RISK.HIGH_RISK;
  } else if (score >= RISK_THRESHOLDS.CAUTION) {
    riskLevel = RISK.CAUTION;
  }
  const families = [];
  for (const finding of findings) {
    if (!families.includes(finding.family)) {
      families.push(finding.family);
    }
  }
  return { riskLevel, score, families };
}

/**
 * The whole check: redact, match, score, plan, draft.
 *
 * This is the one function the page, the site actions and the bridge share, so a
 * visitor and a peer site's agent can never get different answers for the same text.
 *
 * @param {string} message The message to check, English, Thai or mixed.
 * @param {{incidentDate?: string, channel?: string}} [options] Extra fields for the draft.
 * @returns {object} The result: verdict, findings, plan, drafts and the redaction summary.
 */
export function analyzeMessage(message, options = {}) {
  const raw = typeof message === "string" ? message : "";
  const trimmed = raw.trim();
  const redaction = redactPII(trimmed);
  const findings = detectFindings(redaction.text);
  const scored = scoreFindings(findings);
  const authorities = [];
  for (const finding of findings) {
    for (const id of finding.sources) {
      if (!authorities.some((entry) => entry.id === id)) {
        authorities.push({ ...AUTHORITIES[id], id });
      }
    }
  }
  const result = {
    engineVersion: ENGINE_VERSION,
    riskLevel: scored.riskLevel,
    score: scored.score,
    families: scored.families,
    labels: RISK_LABELS[scored.riskLevel],
    redactedText: redaction.text,
    redaction: { counts: redaction.counts, total: redaction.total },
    findings,
    authorities,
    actionPlan: buildActionPlan(scored.riskLevel),
    disclaimer: DISCLAIMER,
    empty: trimmed.length === 0,
  };
  result.reportDraft = draftIncidentReport({ ...options, result });
  return result;
}

/**
 * The incident-report draft, in English and Thai, ready to copy into a bank form, a
 * police report or an email to AOC 1441.
 *
 * @param {{result?: object, message?: string, incidentDate?: string, channel?: string}} input
 *   A previous analyzeMessage result, or a raw message (which is checked here).
 * @returns {{en: string, th: string, fields: object}}
 */
export function draftIncidentReport(input = {}) {
  const result = input.result || analyzeMessage(input.message || "");
  const findings = result.findings || [];
  const label = RISK_LABELS[result.riskLevel] || RISK_LABELS.NO_KNOWN_PATTERN;
  const date = input.incidentDate || new Date().toISOString().slice(0, 10);
  const channel = input.channel || "";
  const redacted = result.redactedText || "";
  const taken = [];
  for (const finding of findings) {
    taken.push(`${finding.title.en} (${finding.id})`);
  }
  const takenTh = findings.map((finding) => `${finding.title.th} (${finding.id})`);
  const sources = [];
  for (const authority of result.authorities || []) {
    sources.push(`${authority.name.en}${authority.hotline ? ` — ${authority.hotline}` : ""}`);
  }
  const sourcesTh = (result.authorities || []).map(
    (authority) => `${authority.name.th}${authority.hotline ? ` — ${authority.hotline}` : ""}`,
  );
  const fields = {
    incidentDate: date,
    channel,
    riskLevel: result.riskLevel,
    score: result.score,
    redactedMessage: redacted,
    findings: findings.map((finding) => finding.id),
  };
  const en = [
    "INCIDENT REPORT DRAFT — generated locally by ScamShield SEA",
    `Date of incident: ${date || "(fill in)"}`,
    `Channel: ${channel || "(SMS / LINE / call / email — fill in)"}`,
    `My dashboard verdict: ${label.en} (${result.riskLevel}), pattern score ${result.score}`,
    "",
    "What I received (personal details already removed on my device):",
    redacted ? `"""${redacted}"""` : "(paste the message here)",
    "",
    "Why I think it is a scam:",
    ...(taken.length ? taken.map((line) => `- ${line}`) : ["- (no known pattern matched; I am reporting it for a second opinion)"]),
    "",
    "Guidance I relied on:",
    ...(sources.length ? sources.map((line) => `- ${line}`) : ["- AOC 1441 (Thailand)"]),
    "",
    "What I have already done:",
    "- Stopped all payments and did not share any one-time code.",
    "- (add: called my bank, called AOC 1441, filed at Thai Police Online)",
    "",
    "I would like:",
    "- The receiving account to be frozen and my transfer recalled, if money has left.",
    "- A case reference so I can follow up.",
    "",
    `Note: my phone number, bank account and ID number were redacted by ScamShield SEA before this draft was produced (engine ${ENGINE_VERSION}). I will give them to the officer directly.`,
  ].join("\n");
  const th = [
    "ร่างบันทึกแจ้งเหตุ — สร้างในเครื่องโดย ScamShield SEA",
    `วันที่เกิดเหตุ: ${date || "(ระบุ)"}`,
    `ช่องทาง: ${channel || "(SMS / LINE / สายโทร / อีเมล — ระบุ)"}`,
    `ผลตรวจของฉัน: ${label.th} (${result.riskLevel}) คะแนนรูปแบบ ${result.score}`,
    "",
    "ข้อความที่ฉันได้รับ (ข้อมูลส่วนตัวถูกนำออกในเครื่องของฉันแล้ว):",
    redacted ? `"""${redacted}"""` : "(วางข้อความตรงนี้)",
    "",
    "เหตุที่ฉันคิดว่าเป็นมิจฉาชีพ:",
    ...(takenTh.length ? takenTh.map((line) => `- ${line}`) : ["- (ไม่พบรูปแบบที่รู้จัก ฉันแจ้งเพื่อขอความเห็นที่สอง)"]),
    "",
    "คำแนะนำที่ฉันใช้ประกอบ:",
    ...(sourcesTh.length ? sourcesTh.map((line) => `- ${line}`) : ["- AOC 1441"]),
    "",
    "สิ่งที่ฉันทำแล้ว:",
    "- หยุดการชำระเงินทั้งหมด และไม่ได้ให้รหัสใช้ครั้งเดียวใด ๆ",
    "- (เพิ่ม: โทรแจ้งธนาคาร, โทร AOC 1441, แจ้งความออนไลน์)",
    "",
    "สิ่งที่ฉันต้องการ:",
    "- ขอให้อายัดบัญชีปลายทางและเรียกเงินคืน หากเงินออกไปแล้ว",
    "- ขอเลขคดีอ้างอิงเพื่อติดตามเรื่อง",
    "",
    `หมายเหตุ: เบอร์โทร เลขบัญชี และเลขบัตรประชาชนของฉันถูกปิดด้วย ScamShield SEA ก่อนสร้างร่างนี้ (engine ${ENGINE_VERSION}) ฉันจะแจ้งเจ้าหน้าที่โดยตรง`,
  ].join("\n");
  return { en, th, fields };
}

/**
 * Every official channel worth calling, with what it is for.
 *
 * @returns {Array<object>} The channels, in the order a victim should try them.
 */
export function getReportingSteps() {
  const order = [
    "AOC_1441",
    "BANK_OF_THAILAND",
    "THAI_POLICE_ONLINE",
    "CYBER_POLICE",
    "SCAMSHIELD_SG",
    "NSRC_MY",
    "PDPC",
  ];
  return order.map((id) => {
    const authority = AUTHORITIES[id];
    return {
      id: authority.id,
      name: authority.name,
      hotline: authority.hotline,
      url: authority.url,
      scope: authority.scope,
      does: authority.does,
    };
  });
}

/**
 * The SHA-256 of a string, as lowercase hex, using Web Crypto. Present in browsers and
 * in Node 20+, so the page and the tests seal receipts the same way.
 *
 * @param {string} text The text to hash.
 * @returns {Promise<string>} The digest.
 */
export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

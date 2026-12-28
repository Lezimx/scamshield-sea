// The five demo messages.
//
// A judge should never have to type a scam message or find an API key to see what this
// site does, so the workbench ships with five real-shaped messages: four scams that
// circulate in Thailand and Southeast Asia, and one genuine bank alert that proves the
// engine does not over-flag.
//
// The texts are written for this demo, but the wording and the shape of the links copy
// what victims actually receive. Domains are invented and none of them resolve.
//
// `expectedRisk` is published with each case so the page can say, in advance, what the
// engine should answer. The unit tests check that it does.

export const DEMO_CASES = Object.freeze([
  {
    id: "fake_bank_sms",
    expectedRisk: "HIGH_RISK",
    locale: "th",
    channel: "SMS",
    title: {
      en: "Fake bank SMS: \"your account is suspended\"",
      th: "SMS ปลอมจากธนาคาร: \"บัญชีถูกระงับ\"",
    },
    why: {
      en: "A Thai bank name, a suspended account, a 24-hour deadline and a lookalike link. The Bank of Thailand's own guidance is that banks do not SMS a link to verify an account.",
      th: "มีชื่อธนาคารไทย มีการบอกว่าบัญชีถูกระงับ มีกำหนด 24 ชั่วโมง และมีลิงก์เลียนแบบ ซึ่งขัดกับแนวทางของธนาคารแห่งประเทศไทยที่ว่าธนาคารไม่ส่งลิงก์ให้ยืนยันบัญชีทาง SMS",
    },
    text: "[KBank] เรียน ท่านสมาชิก บัญชีของท่านถูกระงับการใช้งานชั่วคราว เนื่องจากข้อมูลไม่ถูกต้อง กรุณายืนยันตัวตนภายใน 24 ชั่วโมง ที่ https://kbank-secure-verify.com/th/auth?id=88213 มิฉะนั้นบัญชีจะถูกปิดการใช้งาน ติดต่อ 02-888-1234",
    translation: {
      en: "[KBank] Dear member, your account has been temporarily suspended because your information is incorrect. Please verify yourself within 24 hours at https://kbank-secure-verify.com/th/auth?id=88213, otherwise the account will be closed. Contact 02-888-1234.",
    },
  },
  {
    id: "fake_authority_call",
    expectedRisk: "HIGH_RISK",
    locale: "th",
    channel: "Phone call, then LINE",
    title: {
      en: "Fake DSI officer: \"you are in a money-laundering case\"",
      th: "แอบอ้างเจ้าหน้าที่ DSI: \"คุณเกี่ยวข้องคดีฟอกเงิน\"",
    },
    why: {
      en: "Everything a call-centre gang says: a rank, a case number, a warrant, a video call, a \"safe account\" and an order to tell nobody. Thai police never do any of this by phone.",
      th: "ครบทุกขั้นของแก๊งคอลเซ็นเตอร์: ยศ เลขคดี หมายจับ วิดีโอคอล \"บัญชีปลอดภัย\" และสั่งห้ามบอกใคร ซึ่งตำรวจไทยไม่ทำผ่านโทรศัพท์",
    },
    text: "สวัสดีครับ ผมคือ ร.ต.อ.สมชาย จาก DSI กรมสอบสวนคดีพิเศษ คดีของท่านเกี่ยวข้องกับการฟอกเงิน หมายจับออกแล้ว ท่านต้องยืนยันตัวตนผ่านวิดีโอคอลกับเจ้าหน้าที่เดี๋ยวนี้ และโอนเงินเข้าบัญชีปลอดภัยเพื่อตรวจสอบยอด 500,000 บาท ภายใน 2 ชั่วโมง ห้ามแจ้งตำรวจท้องที่หรือญาติ เพราะผู้ต้องสงสัยอาจรู้ตัว\n\nHello, this is Inspector Somchai from the DSI. Your account is linked to a money-laundering case and a warrant has been issued. Join the video call now and transfer the balance to a safe account for verification within 2 hours. Do not tell anyone.",
    translation: {
      en: "Hello, I am Police Captain Somchai from the DSI. Your case involves money laundering and a warrant has been issued. You must verify yourself over a video call with an officer now, and transfer money to a safe account so the 500,000 baht balance can be checked, within 2 hours. Do not tell the local police or your relatives, because the suspects may find out.",
    },
  },
  {
    id: "task_scam_line",
    expectedRisk: "HIGH_RISK",
    locale: "en",
    channel: "LINE / WhatsApp",
    title: {
      en: "Click-and-earn task scam that wants a deposit",
      th: "งานกดไลก์ได้เงิน ที่ต้องฝากเงินก่อน",
    },
    why: {
      en: "Pays for likes, promises a daily figure, asks for a deposit to unlock the account, then holds the withdrawal behind a fee. This is the most common task scam in the region.",
      th: "จ่ายเงินให้กดไลก์ สัญญารายได้รายวัน ขอให้ฝากเงินเพื่อปลดล็อกบัญชี แล้วกันการถอนไว้หลังค่าธรรมเนียม เป็นแชมงานที่พบมากที่สุดในภูมิภาค",
    },
    text: "Hi! I'm your recruiter from ShopEarn Global. Your part-time job is approved. All you do is like 3 videos a day — earn 800 THB daily, paid in USDT. Many members withdraw every single day. To start, deposit 150 USD to unlock your task account; the deposit comes back with your first withdrawal. Withdrawals are on hold until the activation fee is paid. Join our Telegram group: t.me/shopeam_global_official",
    translation: {
      th: "สวัสดี ฉันคือผู้ดูแลจาก ShopEarn Global งานพาร์ทไทม์ของคุณได้รับการอนุมัติแล้ว แค่กดไลก์วิดีโอวันละ 3 คลิป ได้วันละ 800 บาท จ่ายเป็น USDT สมาชิกหลายคนถอนได้ทุกวัน เริ่มต้นด้วยการฝาก 150 เหรียญเพื่อปลดล็อกบัญชีงาน เงินฝากจะคืนพร้อมการถอนครั้งแรก การถอนจะถูกพักไว้จนกว่าจะจ่ายค่าธรรมเนียมเปิดใช้งาน เข้ากลุ่ม Telegram: t.me/shopeam_global_official",
    },
  },
  {
    id: "parcel_customs_sms",
    expectedRisk: "HIGH_RISK",
    locale: "en",
    channel: "SMS (SG / MY / TH)",
    title: {
      en: "Cross-border parcel held at customs, small fee, one link",
      th: "พัสดุข้ามพรมแดนถูกกักที่ศุลกากร ค่าธรรมเนียมเล็กน้อย ลิงก์เดียว",
    },
    why: {
      en: "A tiny fee is the hook: it is small enough to pay without thinking. The courier name is real, the tracking number is invented, and the domain is a throwaway one that has nothing to do with the courier.",
      th: "ค่าธรรมเนียมจำนวนเล็ก ๆ คือเหยื่อล่อ เพราะน้อยพอที่จะจ่ายโดยไม่คิด ชื่อขนส่งเป็นของจริง เลขพัสดุถูกแต่งขึ้น และโดเมนเป็นโดเมนราคาถูกที่ไม่เกี่ยวกับขนส่งเลย",
    },
    text: "SG POST / J&T Express: Your parcel SG8842193TH is held at customs. A clearance fee of SGD 2.90 is unpaid, so the delivery will be returned to sender within 24 hours. Pay here: https://sgpost-redelivery.top/pay?id=8842193 . For enquiries call +65 8123 4567.",
    translation: {
      th: "SG POST / J&T Express: พัสดุ SG8842193TH ของคุณถูกกักที่ศุลกากร ค่าดำเนินการผ่านศุลกากร 2.90 ดอลลาร์สิงคโปร์ยังไม่ได้ชำระ จึงจะถูกตีกลับถึงผู้ส่งภายใน 24 ชั่วโมง ชำระที่นี่: https://sgpost-redelivery.top/pay?id=8842193 สอบถามโทร +65 8123 4567",
    },
  },
  {
    id: "legit_bank_alert",
    expectedRisk: "NO_KNOWN_PATTERN",
    locale: "th",
    channel: "SMS",
    title: {
      en: "A real bank alert, with no link to click",
      th: "ข้อความธนาคารจริง ที่ไม่มีลิงก์ให้กด",
    },
    why: {
      en: "This is what a genuine Thai bank alert looks like: an amount, a time, a channel, a masked account and a phone number, and no link at all. The engine must not flag it — and still must not call it safe.",
      th: "ข้อความธนาคารไทยจริงมีลักษณะนี้ คือมียอดเงิน เวลา ช่องทาง เลขบัญชีที่ปิดบางส่วน และเบอร์โทร โดยไม่มีลิงก์เลย เครื่องมือต้องไม่ตีตราว่าเป็นมิจฉาชีพ และต้องไม่บอกว่าปลอดภัยเช่นกัน",
    },
    text: "[KBank] 03/12/26 14:32 ท่านทำรายการโอนเงิน 1,250.00 บาท จากบัญชี 123-4-56789-0 ไปยังบัญชี 987-6-54321-9 ผ่านแอป K PLUS สำเร็จ หากไม่ใช่ท่าน กรุณาโทร 02-888-8888 ตลอด 24 ชั่วโมง หรือเปิดแอป K PLUS เพื่อระงับบัตร ท่านไม่ต้องกดลิงก์ใด ๆ",
    translation: {
      en: "[KBank] 03/12/26 14:32 A transfer of 1,250.00 baht from account 123-4-56789-0 to account 987-6-54321-9 through the K PLUS app was completed. If this was not you, call 02-888-8888 any time, or open the K PLUS app to suspend your card. You do not need to click any link.",
    },
  },
]);

/**
 * Find one demo case by id.
 *
 * @param {string} id The case id.
 * @returns {object|null} The case, or null when the id is unknown.
 */
export function findDemoCase(id) {
  return DEMO_CASES.find((entry) => entry.id === id) || null;
}

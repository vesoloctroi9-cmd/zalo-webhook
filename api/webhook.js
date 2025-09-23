// api/webhook.js  (Vercel Serverless Function - ESM)
import crypto from "crypto";

export const config = { api: { bodyParser: false } };

const APP_SECRET = process.env.APP_SECRET; // đã có ở bước trước
const OA_TOKEN  = process.env.OA_TOKEN;    // thêm ở Bước 4A

function hmacHex(secret, data) {
  return crypto.createHmac("sha256", secret).update(data).digest("hex");
}

export default async function handler(req, res) {
  if (req.method === "GET") return res.status(200).send("ok");

  // Lấy RAW body để verify chữ ký
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString("utf8");

  // Verify chữ ký
  const sigHeader = req.headers["x-zalo-signature"] || "";
  const mySig = hmacHex(APP_SECRET || "", raw);
  const ok = sigHeader === mySig;
  console.log("SIGNATURE_OK:", ok ? "true" : "false");
  if (!ok) return res.status(401).send("bad signature");

  // Parse JSON
  let body;
  try { body = JSON.parse(raw); }
  catch { return res.status(400).send("bad json"); }

  // Xử lý sự kiện
  if (body.event_name === "user_send_text") {
    const userId = body?.sender?.id;
    const text   = body?.message?.text || "";
    // Trả lời ECHO nếu có OA_TOKEN
    if (userId && OA_TOKEN) {
      const payload = {
        recipient: { user_id: String(userId) },
        message:   { text: `Bạn vừa nhắn: ${text}` }
      };
      const url = `https://openapi.zalo.me/v2.0/oa/message?access_token=${OA_TOKEN}`;
      const r = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      let reply;
      try { reply = await r.json(); } catch { reply = await r.text(); }
      console.log("OA_REPLY", r.status, reply);
    } else {
      console.log("Skip reply: missing userId or OA_TOKEN");
    }
  }

  // Trả về 200 cho Zalo
  return res.status(200).json({ received: true });
}

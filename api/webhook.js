import crypto from "crypto";
export const config = { api: { bodyParser: false } };

const APP_SECRET = process.env.APP_SECRET;
const OA_TOKEN  = process.env.OA_TOKEN;

function hmacHex(secret, data) {
  return crypto.createHmac("sha256", secret).update(data).digest("hex");
}

async function oaReply(userId, text) {
  if (!OA_TOKEN || !userId) return;
  const url = `https://openapi.zalo.me/v2.0/oa/message?access_token=${OA_TOKEN}`;
  const payload = {
    recipient: { user_id: String(userId) },
    message: { text }
  };
  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  let out; try { out = await r.json(); } catch { out = await r.text(); }
  console.log("OA_REPLY", r.status, out);
}

export default async function handler(req, res) {
  if (req.method === "GET") return res.status(200).send("ok");

  // read raw body
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString("utf8");

  // signature
  const sigHeader = req.headers["x-zalo-signature"] || "";
  const mySig = hmacHex(APP_SECRET || "", raw);
  const ok = sigHeader === mySig;
  console.log("SIGNATURE_OK:", ok ? "true" : "false");
  if (!ok) return res.status(401).send("bad signature");

  // parse json
  let body;
  try { body = JSON.parse(raw); } catch { return res.status(400).send("bad json"); }

  const event = body?.event_name;
  const userId = body?.sender?.id;

  // handle events
  switch (event) {
    case "user_send_text": {
      const text = body?.message?.text || "";
      await oaReply(userId, `Bạn vừa nhắn: ${text}`);
      break;
    }
    case "follow": {
      await oaReply(userId, "Chào mừng bạn đã theo dõi OA! 🎉");
      break;
    }
    default:
      console.log("Unhandled event:", event);
  }

  return res.status(200).json({ received: true });
}

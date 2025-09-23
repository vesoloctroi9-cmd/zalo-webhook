// api/webhook.js
import crypto from "crypto";

export default async function handler(req, res) {
  if (req.method === "GET") return res.status(200).send("ok"); // health check

  // Đọc RAW body để tính chữ ký
  let raw = "";
  for await (const chunk of req) raw += chunk;

  // Tính chữ ký HMAC-SHA256 với APP_SECRET
  const sig = crypto
    .createHmac("sha256", process.env.APP_SECRET)
    .update(raw)
    .digest("hex");

  const got = (req.headers["x-zalo-signature"] || "").toLowerCase();
  const ok = got === sig;

  console.log("ZALO EVENT:", raw);
  console.log("SIGNATURE_OK:", ok);

  if (!ok) return res.status(401).send("invalid signature");
  return res.status(200).send("received");
}

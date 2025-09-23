import crypto from "crypto";

export default async function handler(req, res) {
  // Health check
  if (req.method === "GET") return res.status(200).send("ok");

  // 1) Đọc raw body CHÍNH XÁC
  const chunks = [];
  for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
  const raw = Buffer.concat(chunks);

  // 2) Lấy secret + signature header (hỗ trợ cả Node & Edge)
  const secret = process.env.APP_SECRET || "";
  const sigHeader =
    (typeof req.headers?.get === "function"
      ? req.headers.get("x-zalo-signature")
      : req.headers?.["x-zalo-signature"]) || "";

  // 3) Tính HMAC-SHA256(raw, secret)
  const sigComputed = crypto.createHmac("sha256", secret).update(raw).digest("hex");
  const ok = String(sigHeader) === sigComputed;

  // Log ngắn để kiểm tra
  console.log("SIGNATURE_OK:", ok, {
    bodyLen: raw.length,
    head: String(sigHeader).slice(0, 12),
    exp: sigComputed.slice(0, 12),
  });

  if (!ok) return res.status(401).json({ ok: false, reason: "BAD_SIGNATURE" });
  return res.status(200).send("ok");
}

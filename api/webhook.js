import crypto from "crypto";

export default async function handler(req, res) {
  // Health check
  if (req.method === "GET") return res.status(200).send("ok");

  // Lấy body thô đúng 100%
  let raw = "";
  for await (const chunk of req) raw += chunk;

  // Lấy OA Secret Key từ env
  const secret = process.env.OA_SECRET_KEY || "";
  const sigHeader = req.headers["x-zalo-signature"] || "";

  // Tính chữ ký
  const sigComputed = crypto.createHmac("sha256", secret).update(raw).digest("hex");
  const ok = sigHeader === sigComputed;

  // Log kiểm tra cho dễ debug
  try {
    const obj = JSON.parse(raw);
    console.log("SIGCHECK", {
      ok,
      appId: obj?.app_id,
      ts: obj?.timestamp,
      bodyLen: raw.length,
      head: (sigHeader || "").slice(0, 12),
    });
  } catch {
    console.log("SIGCHECK", { ok, bodyLen: raw.length, head: (sigHeader || "").slice(0, 12) });
  }

  if (!ok) return res.status(401).json({ ok: false, reason: "BAD_SIGNATURE" });

  // TODO: Ở bước sau mình mới gọi API Zalo để reply
  return res.status(200).send("ok");
}

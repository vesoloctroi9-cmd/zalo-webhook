import crypto from "crypto";

export default async function handler(req, res) {
  if (req.method === "GET") return res.status(200).send("ok");

  // Lấy body "raw" đúng như Zalo gửi
  let raw = "";
  for await (const chunk of req) raw += chunk;

  const secret = process.env.APP_SECRET || "";
  const sigHeader = req.headers["x-zalo-signature"] || "";
  const sigComputed = crypto.createHmac("sha256", secret).update(raw).digest("hex");
  const ok = sigHeader === sigComputed;

  // Log debug: không lộ secret, chỉ in vài ký tự đầu
  console.log("SIG DEBUG", {
    hasSecret: !!secret,
    secretLen: secret.length,
    sigHeader: String(sigHeader).slice(0, 12),
    sigComputed: sigComputed.slice(0, 12),
  });

  if (!ok) return res.status(401).json({ ok: false, reason: "BAD_SIGNATURE" });
  return res.status(200).send("ok");
}

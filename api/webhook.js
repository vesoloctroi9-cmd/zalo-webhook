import crypto from "crypto";

export default async function handler(req, res) {
  // Zalo hay gọi GET để healthcheck
  if (req.method === "GET") return res.status(200).send("ok");

  // Lấy RAW body để verify chữ ký
  let raw = "";
  for await (const chunk of req) raw += chunk;

  const secret = process.env.APP_SECRET || "";
  const sigHeader = (req.headers["x-zalo-signature"] || "")
    .toString()
    .trim()
    .toLowerCase();

  const sigComputed = crypto
    .createHmac("sha256", secret)
    .update(raw, "utf8")
    .digest("hex");

  // Log debug: nhìn vào Vercel Logs là biết sai ở đâu
  console.log("SIGCHECK", {
    ok: sigHeader === sigComputed,
    hasSecret: !!secret,
    secretLen: secret.length,
    bodyLen: raw.length,
    head: sigHeader.slice(0, 12),
    exp: sigComputed.slice(0, 12),
  });

  if (sigHeader !== sigComputed) {
    return res.status(401).json({ ok: false, reason: "BAD_SIGNATURE" });
  }

  // (tạm thời chỉ trả 200 cho gọn)
  return res.status(200).send("ok");
}

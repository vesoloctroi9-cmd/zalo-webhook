import crypto from "crypto";

export default async function handler(req, res) {
  if (req.method === "GET") return res.status(200).send("ok");

  // Lấy RAW body y nguyên để Zalo verify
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

  // DEBUG: in ra đủ thông tin để biết sai chỗ nào (đã che bớt)
  console.log(
    "SIGCHECK",
    {
      ok: sigHeader === sigComputed,
      hasSecret: !!secret,
      secretLen: secret.length,
      bodyLen: raw.length,
      head: sigHeader.slice(0, 12),
      exp: sigComputed.slice(0, 12),
      headers: Object.keys(req.headers).slice(0, 6),
    }
  );

  if (sigHeader !== sigComputed) {
    return res.status(401).json({ ok: false, reason: "BAD_SIGNATURE" });
  }
  return res.status(200).send("ok");
}

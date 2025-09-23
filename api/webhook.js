import crypto from "crypto";

export default async function handler(req, res) {
  // Health check
  if (req.method === "GET") return res.status(200).send("ok");

  // Lấy raw body đúng y như Zalo gửi
  let raw = "";
  for await (const chunk of req) raw += chunk;

  // Lấy biến môi trường
  const appId  = process.env.APP_ID || "";
  const secret = process.env.APP_SECRET || "";

  // Lấy chữ ký Zalo gửi trong header (Node tự lower-case tên header)
  const sigHeader =
    req.headers["x-zevent-signature"] ||
    req.headers["x-zalo-signature"] || // fallback
    "";
  const receivedSig = String(sigHeader).replace(/^mac\s*=\s*/i, "").trim();

  // Lấy timestamp (có thể trong body hoặc header)
  let ts = "";
  try {
    const obj = JSON.parse(raw || "{}");
    ts = String(obj.timestamp ?? obj.time ?? "");
  } catch (_) {}
  ts = ts || String(
    req.headers["x-zevent-timestamp"] ||
    req.headers["x-zevent-time"] ||
    ""
  );

  // *** CÔNG THỨC ZALO: HMAC-SHA256 ***
  // base = appId + rawBody + timeStamp
  const base = `${appId}${raw}${ts}`;
  const computed = crypto.createHmac("sha256", secret).update(base).digest("hex");

  const ok = computed === receivedSig;

  console.log("SIGCHECK", {
    ok,
    appId: appId.slice(0, 6),
    ts,
    bodyLen: raw.length,
    head: receivedSig.slice(0, 12),
    comp: computed.slice(0, 12),
  });

  if (!ok) return res.status(401).json({ ok: false, reason: "BAD_SIGNATURE" });

  // TODO: xử lý sự kiện ở đây (tạm thời trả về 200)
  return res.status(200).send("ok");
}

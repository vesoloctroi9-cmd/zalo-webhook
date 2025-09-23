import crypto from "crypto";

export default async function handler(req, res) {
  // Health check
  if (req.method === "GET") return res.status(200).send("ok");

  // Lấy raw body y như Zalo gửi
  let raw = "";
  for await (const chunk of req) raw += chunk;

  // Biến môi trường
  const appId  = process.env.APP_ID || "";
  const secret = process.env.APP_SECRET || "";

  // Header chữ ký của Zalo (Node tự lower-case tên header)
  const sigHeader =
    req.headers["x-zevent-signature"] ||
    req.headers["x-zalo-signature"] ||   // fallback nếu Zalo đổi tên
    "";

  // Header đôi khi có tiền tố "mac=", loại bỏ cho chắc
  const receivedSig = String(sigHeader).replace(/^mac\s*=\s*/i, "").trim();

  // Lấy timestamp trong JSON payload
  let ts = "";
  try {
    const obj = JSON.parse(raw || "{}");
    ts = String(obj.timestamp ?? obj.time ?? "");
  } catch (_) {}

  // Công thức: sha256(appId + rawBody + timeStamp + OASecretKey)
  const base = `${appId}${raw}${ts}${secret}`;
  const computed = crypto.createHash("sha256").update(base).digest("hex");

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

  // TODO: xử lý sự kiện tại đây (tạm thời trả lời 200)
  return res.status(200).send("ok");
}

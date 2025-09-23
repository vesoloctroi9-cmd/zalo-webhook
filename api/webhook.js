import crypto from "crypto";

export default async function handler(req, res) {
  // Health check
  if (req.method === "GET") return res.status(200).send("ok");

  // Lấy raw body đúng y như Zalo gửi
  let raw = "";
  for await (const chunk of req) raw += chunk;

  // ENV
  const appId  = process.env.APP_ID || "";      // ID ứng dụng (số dài)
  const secret = process.env.APP_SECRET || "";  // OA Secret Key

  // Header chữ ký (Node tự lower-case tên header)
  let sigHeader =
    req.headers["x-zevent-signature"] ||
    req.headers["x-zalo-signature"] ||
    "";
  sigHeader = String(sigHeader).replace(/^mac\s*=\s*/i, "").trim().toLowerCase();

  // Lấy timestamp (ưu tiên trong body, fallback header)
  let ts = "";
  try { const o = JSON.parse(raw || "{}"); ts = String(o.timestamp ?? o.time ?? ""); } catch {}
  ts = ts || String(
    req.headers["x-zevent-timestamp"] ||
    req.headers["x-zevent-time"] ||
    ""
  );

  // Các phương án base theo khả năng Zalo dùng
  const bases = [
    `${appId}${raw}${ts}`,
    `${appId}${ts}${raw}`,
    `${raw}${appId}${ts}`,
    `${raw}${ts}${appId}`,
    `${ts}${appId}${raw}`,
    `${ts}${raw}${appId}`,
  ];

  const sigs = bases.map(b =>
    crypto.createHmac("sha256", secret).update(b).digest("hex")
  );

  const matchIndex = sigs.findIndex(s => s === sigHeader);
  const ok = matchIndex !== -1;

  console.log("SIGCHECK", {
    ok,
    appId: appId.slice(0, 6),
    ts,
    bodyLen: raw.length,
    head: sigHeader.slice(0, 12),
    candidates: sigs.map(s => s.slice(0, 12)),
    matched: matchIndex, // -1 nếu không khớp; 0..5 nếu khớp phương án tương ứng
  });

  if (!ok) return res.status(401).json({ ok: false, reason: "BAD_SIGNATURE" });

  // Todo: xử lý sự kiện (tạm OK)
  return res.status(200).send("ok");
}

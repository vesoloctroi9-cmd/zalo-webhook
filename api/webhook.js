import crypto from "crypto";

export default async function handler(req, res) {
  // Zalo ping GET để healthcheck
  if (req.method === "GET") return res.status(200).send("ok");

  // Lấy RAW body (đúng bytes Zalo gửi)
  let raw = "";
  for await (const chunk of req) raw += chunk;

  const secret = process.env.APP_SECRET || "";

  // Đọc chữ ký: hỗ trợ CẢ 2 biến thể tên header
  // Node.js đã lower-case key header, nên dùng chữ thường
  const sigHeader =
    (req.headers["x-zalo-signature"] ||
      req.headers["x-zalosignature"] || // 👈 Zalo hay dùng cái này
      "") + "";

  // Tính chữ ký kỳ vọng (hex lowercase)
  const sigComputed = crypto
    .createHmac("sha256", secret)
    .update(raw, "utf8")
    .digest("hex");

  const ok = sigHeader.trim().toLowerCase() === sigComputed;

  // Log chi tiết để soi nhanh trên Vercel Logs
  console.log("SIGCHECK", {
    ok,
    bodyLen: raw.length,
    head: sigHeader ? String(sigHeader).slice(0, 12) : "",
    exp: sigComputed.slice(0, 12),
    headers: Object.keys(req.headers).sort().slice(0, 30), // xem tên header thực tế
  });

  if (!ok) {
    return res.status(401).json({ ok: false, reason: "BAD_SIGNATURE" });
  }

  // Qua được verify thì trả 200
  return res.status(200).send("ok");
}

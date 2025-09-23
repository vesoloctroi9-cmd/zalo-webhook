import crypto from "crypto";

export default async function handler(req, res) {
  // Health check
  if (req.method === "GET") return res.status(200).send("ok");

  // 1) Đọc RAW BODY CHÍNH XÁC (dạng Buffer)
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const raw = Buffer.concat(chunks); // <-- dùng raw bytes, KHÔNG parse trước

  // 2) Lấy secret & signature header
  const secret = process.env.APP_SECRET || "";           // APP_SECRET đã khai báo ở Vercel
  const sigHeader = req.headers["x-zalo-signature"] || ""; // header luôn viết thường trong Node

  // 3) Tính HMAC-SHA256 trên RAW BODY
  const sigComputed = crypto.createHmac("sha256", secret).update(raw).digest("hex");
  const ok = String(sigHeader) === sigComputed;

  // Log ngắn để debug (ẩn bớt)
  console.log("SIGNATURE_OK:", ok, {
    bodyLen: raw.length,
    head: String(sigHeader).slice(0, 12),
    exp: sigComputed.slice(0, 12),
  });

  if (!ok) return res.status(401).json({ ok: false, reason: "BAD_SIGNATURE" });

  // 4) Xử lý sự kiện (tạm thời chỉ 200 OK)
  return res.status(200).send("ok");
}

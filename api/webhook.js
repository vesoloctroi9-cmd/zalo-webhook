// api/webhook.js
import crypto from "crypto";

// ✅ bắt buộc: lấy raw bytes, không cho Next bodyParser đụng vào
export const config = { api: { bodyParser: false } };

export default async function handler(req, res) {
  // Health check
  if (req.method === "GET") return res.status(200).send("ok");

  // 1) Gom raw bytes đúng chuẩn
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const rawBuf = Buffer.concat(chunks);

  // 2) Đọc header chữ ký chắc chắn (string hoặc string[])
  const h = req.headers["x-zalo-signature"];
  const sigHeader = Array.isArray(h) ? h[0] : (h || "");

  // 3) Ký lại bằng APP_SECRET (Khóa bí mật của ứng dụng)
  const secret = process.env.APP_SECRET || "";
  const sigExpected = crypto.createHmac("sha256", secret).update(rawBuf).digest("hex");

  const ok = sigHeader === sigExpected;

  // Log ngắn gọn để xem trên Vercel Logs
  try {
    const j = JSON.parse(rawBuf.toString("utf8"));
    console.log("SIGCHECK", {
      ok,
      appId: j?.app_id || j?.appId,
      ts: j?.timestamp || j?.ts,
      bodyLen: rawBuf.length,
      head: (sigHeader || "").slice(0, 12),
      exp: sigExpected.slice(0, 12),
    });
  } catch {
    console.log("SIGCHECK", {
      ok,
      bodyLen: rawBuf.length,
      head: (sigHeader || "").slice(0, 12),
      exp: sigExpected.slice(0, 12),
    });
  }

  if (!ok) return res.status(401).json({ ok: false, reason: "BAD_SIGNATURE" });

  // TODO: xử lý event ở đây (tạm thời trả 200)
  return res.status(200).send("received");
}

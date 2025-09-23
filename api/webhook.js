import crypto from "crypto";

// Cho Vercel/Next API: lấy raw body, không parse sẵn
export const config = {
  api: {
    bodyParser: false,
  },
};

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(Buffer.from(c)));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

export default async function handler(req, res) {
  // Health check
  if (req.method === "GET") {
    return res.status(200).send("ok");
  }

  // --- Verify signature ---
  const appSecret =
    process.env.APP_SECRET || process.env.ZALO_APP_SECRET || "";

  if (!appSecret) {
    return res
      .status(500)
      .json({ error: "Missing APP_SECRET on server (Vercel Env Vars)" });
  }

  const signature = String(req.headers["x-zalo-signature"] || "").toLowerCase();
  const raw = await readRawBody(req); // Buffer (raw)

  const expected = crypto
    .createHmac("sha256", appSecret)
    .update(raw)
    .digest("hex");

  if (expected !== signature) {
    return res.status(401).json({ error: "invalid signature" });
  }

  // Parse body sau khi verify
  let body = {};
  try {
    body = JSON.parse(raw.toString("utf8") || "{}");
  } catch {
    body = {};
  }

  // TODO: xử lý event của Zalo ở đây
  // console.log("ZALO EVENT:", body);

  // Phải trả 200 để Zalo coi là nhận thành công
  return res.status(200).json({ received: true });
}

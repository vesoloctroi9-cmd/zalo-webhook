// api/webhook.js
import crypto from 'crypto';

export default async function handler(req, res) {
  // Health check
  if (req.method === 'GET') return res.status(200).send('ok');

  try {
    // Đọc raw body để verify chữ ký
    let raw = '';
    for await (const chunk of req) raw += chunk;

    const secret = process.env.APP_SECRET || '';
    const signature = (req.headers['x-zalo-signature'] || '').toLowerCase();
    const expect = crypto.createHmac('sha256', secret).update(raw).digest('hex');

    const ok = signature === expect;
    console.log('SIGNATURE_OK:', ok);

    if (!ok) return res.status(401).json({ ok: false });

    const body = JSON.parse(raw);

    // Trả lời khi user gửi text
    if (body?.event_name === 'user_send_text') {
      const userId = body?.user_id_by_app || body?.sender?.id;
      const userText = body?.message?.text || '';

      // Gọi Zalo OA API để gửi tin nhắn
      const token = process.env.OA_ACCESS_TOKEN || '';
      const resp = await fetch('https://openapi.zalo.me/v3.0/oa/message/send', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`,
        },
        body: JSON.stringify({
          recipient: { user_id: userId },
          message: { text: `Bạn vừa nhắn: ${userText}` }
        })
      });

      const data = await resp.json().catch(() => ({}));
      console.log('ZALO_SEND_STATUS:', resp.status, data);
    }

    return res.status(200).json({ ok: true });
  } catch (e) {
    console.error(e);
    return res.status(500).json({ ok: false });
  }
}

export default async function handler(req, res) {
  // Health check
  if (req.method === 'GET') return res.status(200).send('ok');

  // Lấy raw body
  let raw = '';
  for await (const chunk of req) raw += chunk;

  // Verify chữ ký HMAC-SHA256 (header: x-zalo-signature)
  const crypto = await import('node:crypto');
  const appSecret = process.env.APP_SECRET || '';
  const expected = crypto.createHmac('sha256', appSecret).update(raw).digest('hex');
  const received = (req.headers['x-zalo-signature'] || '').toLowerCase();

  if (expected !== received) {
    console.log('SIGNATURE_OK: false');
    return res.status(401).end();
  }
  console.log('SIGNATURE_OK: true');

  // Parse JSON
  let payload = {};
  try { payload = JSON.parse(raw); } catch { /* ignore */ }

  // Nếu là tin nhắn text từ user => reply
  if (payload?.event_name === 'user_send_text') {
    const userId = payload?.sender?.id || payload?.sender?.user_id_by_app;
    const text   = payload?.message?.text || '';

    if (userId) {
      try {
        const r = await fetch('https://openapi.zalo.me/v3.0/oa/message', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'access_token': process.env.OA_ACCESS_TOKEN ?? ''
          },
          body: JSON.stringify({
            recipient: { user_id: userId },
            message:   { text: `Bạn vừa nhắn: ${text}` }
          })
        });
        console.log('REPLY_STATUS:', r.status);
      } catch (e) {
        console.log('REPLY_ERROR:', e?.message ?? e);
      }
    }
  }

  return res.status(200).send('ok');
}

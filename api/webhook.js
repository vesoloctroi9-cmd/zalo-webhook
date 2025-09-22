export default async function handler(req, res) {
  if (req.method === 'GET') return res.status(200).send('ok'); // health check

  let raw = '';
  for await (const chunk of req) raw += chunk;
  console.log('ZALO EVENT:', raw);

  return res.status(200).send('ok');
}

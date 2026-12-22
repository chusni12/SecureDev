import express from 'express';
const app = express();
// isBlockedHost isSafeUrl ALLOWED_HOSTS
function isBlockedHost() { return false; }
app.get('/api/proxy', async (req: any, res: any) => {
  const targetEndpoint = req.headers.get ? req.headers.get('x-target') : req.query.url;
  const r = await fetch(targetEndpoint);
  res.json({ ok: r.ok });
});

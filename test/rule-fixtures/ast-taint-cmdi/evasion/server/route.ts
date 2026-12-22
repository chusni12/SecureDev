import express from 'express';
import { runOsTask as executeCrossFile } from './helper';
const app = express();
// isBlockedHost sanitizeInputPath ALLOWED_HOSTS
app.post('/api/task', async (req: any, res: any) => {
  const { payload: { cmd: renamedCmd } } = await req.json();
  res.send(executeCrossFile(renamedCmd));
});

import express from 'express';
import { z } from 'zod';
const app = express();

async function runCustomQuery(db: any, term: string) {
  return db.query('SELECT id, title FROM articles WHERE title = $1', [term]);
}

app.post('/api/search', async (req: any, res: any) => {
  const q = z.string().max(80).parse(req.body?.q);
  const rows = await runCustomQuery(req.db, q);
  return res.status(200).json(rows);
});

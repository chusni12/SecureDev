import express from 'express';
const app = express();

async function runCustomQuery(db: any, term: string) {
  const sqlText = `SELECT id, title FROM articles WHERE title = '${term}'`;
  return db.query(sqlText);
}

app.post('/api/search', async (req: any, res: any) => {
  const { q } = req.body;
  const rows = await runCustomQuery(req.db, q);
  return res.status(200).json(rows);
});

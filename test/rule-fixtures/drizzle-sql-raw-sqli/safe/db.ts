import { sql } from 'drizzle-orm';
export const q = (id: string) => sql`SELECT * FROM u WHERE id = ${id}`;
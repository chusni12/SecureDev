import { sql } from 'drizzle-orm';
export const q = (col: string) => sql.raw(`SELECT ${col} FROM u`);
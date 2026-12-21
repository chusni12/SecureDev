import express from 'express';
export const app = express();
export const listUsers = (prisma: any, ids: string[]) => prisma.$queryRaw`SELECT id FROM users WHERE id = ANY(${ids})`;

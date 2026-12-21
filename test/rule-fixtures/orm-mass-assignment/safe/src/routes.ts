import express from 'express';
import { z } from 'zod';
export const router = express.Router();

const UpdateProfileSchema = z.object({ displayName: z.string().min(1).max(60) });

router.patch('/profile', async (req: any, res: any) => {
  const parsed = UpdateProfileSchema.parse(req.body);
  const updated = await req.prisma.user.update({
    where: { id: req.user.id },
    data: { displayName: parsed.displayName },
  });
  return res.status(200).json(updated);
});

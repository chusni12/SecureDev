import express from 'express';
export const router = express.Router();

router.patch('/profile', async (req: any, res: any) => {
  const updated = await req.prisma.user.update({
    where: { id: req.user.id },
    data: req.body,
  });
  return res.status(200).json(updated);
});

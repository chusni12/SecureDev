CREATE TABLE IF NOT EXISTS public.items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  title text NOT NULL
);
ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Owner select items" ON public.items FOR SELECT USING (auth.uid() = user_id);

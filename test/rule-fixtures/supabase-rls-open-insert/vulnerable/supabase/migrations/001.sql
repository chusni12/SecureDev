CREATE TABLE public.feedback (id uuid primary key, user_id uuid);
ALTER TABLE public.feedback ENABLE ROW LEVEL SECURITY;
CREATE POLICY "ins" ON public.feedback FOR INSERT TO public WITH CHECK (true);

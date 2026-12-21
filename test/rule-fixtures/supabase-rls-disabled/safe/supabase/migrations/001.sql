CREATE TABLE public.notes (id uuid primary key, user_id uuid);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY "own" ON public.notes FOR SELECT TO authenticated USING (auth.uid() = user_id);
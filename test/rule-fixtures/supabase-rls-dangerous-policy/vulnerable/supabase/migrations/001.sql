CREATE TABLE public.profiles (id uuid primary key, user_id uuid);
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY "all" ON public.profiles FOR ALL TO public USING (true) WITH CHECK (true);
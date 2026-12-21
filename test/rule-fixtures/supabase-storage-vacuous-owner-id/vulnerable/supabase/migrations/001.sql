CREATE TABLE public.items (id uuid primary key, user_id uuid);
ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
CREATE POLICY "owner_read" ON public.items FOR SELECT TO authenticated USING (auth.uid() = user_id);
CREATE POLICY "up" ON storage.objects FOR INSERT TO authenticated WITH CHECK (bucket_id = 'avatars' AND (storage.foldername(name)[1] = auth.uid()::text OR owner_id = auth.uid()::text));
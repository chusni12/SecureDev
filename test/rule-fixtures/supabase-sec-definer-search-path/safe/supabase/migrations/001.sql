CREATE TABLE public.items (id uuid primary key, user_id uuid);
ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
CREATE POLICY "owner_read" ON public.items FOR SELECT TO authenticated USING (auth.uid() = user_id);
CREATE FUNCTION public.get_item_count() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$ SELECT count(*)::int FROM public.items; $$;
REVOKE ALL ON FUNCTION public.get_item_count() FROM PUBLIC, anon;
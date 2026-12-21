CREATE TABLE public.items (id uuid primary key, user_id uuid);
ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
CREATE POLICY "owner_read" ON public.items FOR SELECT TO authenticated USING (auth.uid() = user_id);
CREATE FUNCTION public.ping_x(a text) RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$ SELECT 1; $$;
DROP FUNCTION IF EXISTS public.ping_x(text);
CREATE FUNCTION public.ping_x(a text, b int) RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$ SELECT 1; $$;
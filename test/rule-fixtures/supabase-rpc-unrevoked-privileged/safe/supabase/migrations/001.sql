CREATE TABLE public.items (id uuid primary key, user_id uuid);
ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
CREATE POLICY "owner_read" ON public.items FOR SELECT TO authenticated USING (auth.uid() = user_id);
CREATE FUNCTION public.credit_wallet(uid uuid, amt int) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN IF uid IS DISTINCT FROM auth.uid() THEN RAISE EXCEPTION 'forbidden'; END IF; END; $$;
REVOKE ALL ON FUNCTION public.credit_wallet(uuid, int) FROM PUBLIC, anon;
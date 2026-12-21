CREATE TABLE public.items (id uuid primary key, user_id uuid);
ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
CREATE POLICY "owner_read" ON public.items FOR SELECT TO authenticated USING (auth.uid() = user_id);
CREATE FUNCTION public.debit_user(p_user_id uuid) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN IF p_user_id IS DISTINCT FROM auth.uid() THEN RAISE EXCEPTION 'forbidden'; END IF; UPDATE public.wallets SET kuas_balance = kuas_balance - 10 WHERE user_id = auth.uid() AND kuas_balance >= 10; END; $$;
REVOKE ALL ON FUNCTION public.debit_user(uuid) FROM PUBLIC, anon;
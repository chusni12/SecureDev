CREATE TABLE public.items (id uuid primary key, user_id uuid);
ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
CREATE POLICY "owner_read" ON public.items FOR SELECT TO authenticated USING (auth.uid() = user_id);
CREATE FUNCTION public.buy_item(p_price numeric) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN IF p_price IS NULL OR p_price <= 0 THEN RAISE EXCEPTION 'invalid'; END IF; UPDATE public.wallets SET kuas_balance = kuas_balance - p_price WHERE user_id = auth.uid() AND kuas_balance >= p_price; END; $$;
REVOKE ALL ON FUNCTION public.buy_item(numeric) FROM PUBLIC, anon;
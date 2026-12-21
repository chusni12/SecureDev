CREATE TABLE public.orders (id uuid primary key, user_id uuid, total numeric);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY "orders_own" ON public.orders FOR SELECT TO authenticated USING (auth.uid() = user_id);
CREATE POLICY "orders_ins" ON public.orders FOR INSERT TO authenticated WITH CHECK (auth.uid() = user_id);
CREATE FUNCTION public.debit_order(p_amt numeric) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE v_bal numeric;
BEGIN
  IF p_amt IS NULL OR p_amt <= 0 THEN RAISE EXCEPTION 'invalid'; END IF;
  SELECT balance INTO v_bal FROM public.orders WHERE user_id = auth.uid() FOR UPDATE;
  UPDATE public.orders SET total = p_amt WHERE user_id = auth.uid() AND balance >= p_amt;
END; $$;
REVOKE ALL ON FUNCTION public.debit_order(numeric) FROM PUBLIC, anon;
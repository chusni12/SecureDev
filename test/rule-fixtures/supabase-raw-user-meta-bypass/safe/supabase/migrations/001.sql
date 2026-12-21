CREATE TABLE public.items (id uuid primary key, user_id uuid);
ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
CREATE POLICY "owner_read" ON public.items FOR SELECT TO authenticated USING (auth.uid() = user_id);
CREATE FUNCTION public.on_auth_user() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN IF NEW.email_confirmed_at IS NOT NULL THEN INSERT INTO public.items(id) VALUES (NEW.id); END IF; RETURN NEW; END; $$;
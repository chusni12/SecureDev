CREATE TABLE public.items (id uuid primary key, user_id uuid);
ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
CREATE POLICY "owner_read" ON public.items FOR SELECT TO authenticated USING (auth.uid() = user_id);
CREATE FUNCTION public.on_auth_user() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN IF (NEW.raw_user_meta_data->>'is_verified')::boolean = true THEN INSERT INTO public.items(id) VALUES (NEW.id); END IF; RETURN NEW; END; $$;
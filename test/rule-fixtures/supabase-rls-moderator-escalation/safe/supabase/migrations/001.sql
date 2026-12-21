CREATE TABLE public.user_roles (user_id uuid, role text);
ALTER TABLE public.user_roles ENABLE ROW LEVEL SECURITY;
CREATE POLICY "mod_upd" ON public.user_roles FOR UPDATE TO authenticated USING (public.has_role(auth.uid(), 'moderator')) WITH CHECK (public.has_role(auth.uid(), 'moderator') AND role IN ('user', 'member'));
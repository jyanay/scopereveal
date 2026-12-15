CREATE TABLE public.catalog (id integer, season text);
ALTER TABLE public.catalog ENABLE ROW LEVEL SECURITY;
GRANT SELECT ON public.catalog TO authenticated;

CREATE FUNCTION public.in_current_catalog(issue_season text)
RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT issue_season = 'spring' OR issue_season = 'summer'
$$;

CREATE POLICY main_list ON public.catalog FOR SELECT TO authenticated
USING (public.in_current_catalog(season));
CREATE OR REPLACE FUNCTION public.in_current_catalog(issue_season text)
RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT issue_season = 'spring'
$$;

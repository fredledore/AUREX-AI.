create table if not exists public.aurex_legal_consents (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  document_type text not null check (document_type in ('terms', 'privacy', 'personal_data')),
  document_version text not null,
  accepted_at timestamptz not null default now(),
  unique (user_id, document_type, document_version)
);

alter table public.aurex_legal_consents enable row level security;
revoke all on table public.aurex_legal_consents from anon, authenticated;
grant select, insert on table public.aurex_legal_consents to authenticated;

drop policy if exists "Users can read their own AUREX legal consents" on public.aurex_legal_consents;
create policy "Users can read their own AUREX legal consents"
on public.aurex_legal_consents for select to authenticated
using ((select auth.uid()) = user_id);

drop policy if exists "Users can insert their own AUREX legal consents" on public.aurex_legal_consents;
create policy "Users can insert their own AUREX legal consents"
on public.aurex_legal_consents for insert to authenticated
with check ((select auth.uid()) = user_id);

comment on table public.aurex_legal_consents is
'AUREX AI versioned acceptance records. Kept separate from other apps sharing this Supabase project.';

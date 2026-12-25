create table if not exists public.aurex_user_data (
  user_id uuid primary key references auth.users(id) on delete cascade,
  payload jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  constraint aurex_user_data_payload_object check (jsonb_typeof(payload) = 'object'),
  constraint aurex_user_data_payload_size check (octet_length(payload::text) <= 1048576)
);

alter table public.aurex_user_data enable row level security;

revoke all on table public.aurex_user_data from anon, authenticated;
grant select, insert, update, delete on table public.aurex_user_data to authenticated;

drop policy if exists "Users can read their own AUREX sync data" on public.aurex_user_data;
create policy "Users can read their own AUREX sync data"
on public.aurex_user_data for select to authenticated
using ((select auth.uid()) = user_id);

drop policy if exists "Users can insert their own AUREX sync data" on public.aurex_user_data;
create policy "Users can insert their own AUREX sync data"
on public.aurex_user_data for insert to authenticated
with check ((select auth.uid()) = user_id);

drop policy if exists "Users can update their own AUREX sync data" on public.aurex_user_data;
create policy "Users can update their own AUREX sync data"
on public.aurex_user_data for update to authenticated
using ((select auth.uid()) = user_id)
with check ((select auth.uid()) = user_id);

drop policy if exists "Users can delete their own AUREX sync data" on public.aurex_user_data;
create policy "Users can delete their own AUREX sync data"
on public.aurex_user_data for delete to authenticated
using ((select auth.uid()) = user_id);

comment on table public.aurex_user_data is
'Private per-user AUREX AI sync payload. Contains technical reports and evidence excerpts, settings and chat history; never original files.';

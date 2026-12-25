create schema if not exists private;

create table if not exists private.aurex_ai_usage_limits (
  ip_hash text not null,
  usage_date date not null default (now() at time zone 'utc')::date,
  request_count integer not null default 0,
  primary key (ip_hash, usage_date)
);

alter table private.aurex_ai_usage_limits enable row level security;
revoke all on schema private from public, anon, authenticated;
revoke all on table private.aurex_ai_usage_limits from public, anon, authenticated;

create or replace function public.consume_aurex_ai_quota(p_ip_hash text)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  allowed boolean := false;
begin
  if p_ip_hash is null or length(p_ip_hash) < 32 or length(p_ip_hash) > 128 then
    return false;
  end if;

  insert into private.aurex_ai_usage_limits (ip_hash, usage_date, request_count)
  values (p_ip_hash, (now() at time zone 'utc')::date, 1)
  on conflict (ip_hash, usage_date)
  do update set request_count = private.aurex_ai_usage_limits.request_count + 1
  where private.aurex_ai_usage_limits.request_count < 30
  returning true into allowed;

  return coalesce(allowed, false);
end;
$$;

revoke all on function public.consume_aurex_ai_quota(text) from public, anon, authenticated;
grant execute on function public.consume_aurex_ai_quota(text) to service_role;

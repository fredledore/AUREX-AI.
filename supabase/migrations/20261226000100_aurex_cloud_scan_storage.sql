insert into storage.buckets (id, name, public, file_size_limit)
values ('aurex-cloud-quarantine', 'aurex-cloud-quarantine', false, 52428800)
on conflict (id) do nothing;

drop policy if exists "AUREX cloud scan upload own files" on storage.objects;
create policy "AUREX cloud scan upload own files"
on storage.objects for insert to authenticated
with check (
  bucket_id = 'aurex-cloud-quarantine'
  and (storage.foldername(name))[1] = (select auth.uid())::text
);

drop policy if exists "AUREX cloud scan read own files" on storage.objects;
create policy "AUREX cloud scan read own files"
on storage.objects for select to authenticated
using (
  bucket_id = 'aurex-cloud-quarantine'
  and (storage.foldername(name))[1] = (select auth.uid())::text
);

drop policy if exists "AUREX cloud scan delete own files" on storage.objects;
create policy "AUREX cloud scan delete own files"
on storage.objects for delete to authenticated
using (
  bucket_id = 'aurex-cloud-quarantine'
  and (storage.foldername(name))[1] = (select auth.uid())::text
);
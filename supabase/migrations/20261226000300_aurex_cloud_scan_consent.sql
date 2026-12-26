alter table public.aurex_legal_consents
  drop constraint if exists aurex_legal_consents_document_type_check;

alter table public.aurex_legal_consents
  add constraint aurex_legal_consents_document_type_check
  check (document_type in ('terms', 'privacy', 'personal_data', 'cloud_file_scan'));
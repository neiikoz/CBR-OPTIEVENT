-- RATTRAPAGE v18 : scripts 07 à 14 (sans danger si déjà lancés). Un seul fichier, dans un nouvel onglet SQL vide.

-- ===== 07_creators =====
-- 07 : la création d'entreprise est réservée (futur abonnement).
-- Un nouveau compte n'a PAS le droit de créer une entreprise ; il est invité (06) par un admin.
create table if not exists creators(user_id uuid primary key references auth.users(id) on delete cascade, created_at timestamptz default now());
alter table creators enable row level security;
-- aucune policy : personne ne lit/écrit depuis l'application ; géré par SQL uniquement.

-- Les admins existants gardent le droit de créer une entreprise.
insert into creators(user_id) select distinct user_id from members where role='admin' on conflict do nothing;

create or replace function create_company(p_name text) returns uuid language plpgsql security definer set search_path=public as $$
declare c uuid;
begin
  if auth.uid() is null then raise exception 'non connecté'; end if;
  if not exists(select 1 from creators where user_id=auth.uid()) then raise exception 'La création d''entreprise sera disponible avec l''abonnement.'; end if;
  insert into companies(name) values (p_name) returning id into c;
  insert into members(company_id,user_id,role) values (c,auth.uid(),'admin');
  return c;
end $$;
revoke all on function create_company(text) from public, anon;
grant execute on function create_company(text) to authenticated;
notify pgrst, 'reload schema';

-- ===== 08_vitrine =====
-- 08 : vitrine publique sécurisée.
-- Le public (anon) ne lit plus AUCUNE table directement : il passe par des fonctions qui ne renvoient que les champs publics.
alter table companies add column if not exists vitrine boolean not null default false;
alter table events add column if not exists is_public boolean not null default true;

drop policy if exists pub_items on items;
drop policy if exists pub_packs on packs;
drop policy if exists pub_events on events;
drop policy if exists pub_req on requests;

create or replace function vitrine_open(p uuid) returns boolean language sql stable security definer set search_path=public as $$ select coalesce((select vitrine from companies where id=p),false) $$;

create or replace function public_company(p_company uuid) returns table(name text) language sql stable security definer set search_path=public as $$
  select c.name from companies c where c.id=p_company and vitrine_open(c.id) $$;

create or replace function public_catalog(p_company uuid) returns table(id uuid,name text,cat text,brand text,model text,price numeric,dispo boolean) language sql stable security definer set search_path=public as $$
  select i.id,i.name,i.cat,i.brand,i.model,i.price,(i.qty-coalesce(i.maint,0))>0
  from items i join companies c on c.id=i.company_id
  where i.company_id=p_company and vitrine_open(c.id) and i.public order by i.cat,i.name $$;

create or replace function public_packs(p_company uuid) returns table(id uuid,name text,audience text,price numeric,includes text[]) language sql stable security definer set search_path=public as $$
  select p.id,p.name,p.audience,p.price,p.includes from packs p join companies c on c.id=p.company_id
  where p.company_id=p_company and vitrine_open(c.id) order by p.price $$;

create or replace function public_events(p_company uuid) returns table(id uuid,title text,"date" date,"time" text,place text,ticket numeric,ticket_url text,lineup text) language sql stable security definer set search_path=public as $$
  select e.id,e.title,e.date,e.time,e.place,e.ticket,e.ticket_url,e.lineup from events e join companies c on c.id=e.company_id
  where e.company_id=p_company and vitrine_open(c.id) and e.is_public and e.date>=current_date order by e.date $$;

-- Dépôt de demande : validation + limitation (anti-abus)
create or replace function submit_request(p_company uuid,p_name text,p_contact text,p_message text,p_wanted text,p_website text default '') returns text language plpgsql security definer set search_path=public as $$
declare n int; m int;
begin
  if coalesce(p_website,'')<>'' then return 'ok'; end if;  -- champ piège pour les robots : on fait semblant
  if not vitrine_open(p_company) then raise exception 'vitrine indisponible'; end if;
  p_name:=btrim(coalesce(p_name,'')); p_contact:=btrim(coalesce(p_contact,'')); p_message:=btrim(coalesce(p_message,'')); p_wanted:=btrim(coalesce(p_wanted,''));
  if length(p_name) not between 2 and 80 then raise exception 'nom invalide'; end if;
  if length(p_contact) not between 5 and 120 or (position('@' in p_contact)=0 and p_contact !~ '[0-9]{6,}') then raise exception 'contact invalide : e-mail ou téléphone'; end if;
  if length(p_message)>1500 or length(p_wanted)>1500 then raise exception 'texte trop long'; end if;
  if p_message='' and p_wanted='' then raise exception 'décris ta demande'; end if;
  select count(*) into n from requests where company_id=p_company and ts>now()-interval '1 hour';
  select count(*) into m from requests where company_id=p_company and ts>now()-interval '1 hour' and lower(payload->>'contact')=lower(p_contact);
  if n>=20 or m>=3 then raise exception 'trop de demandes, réessaie plus tard'; end if;
  insert into requests(company_id,name,contact,payload) values (p_company,p_name,p_contact,jsonb_build_object('contact',p_contact,'message',p_message,'wanted',p_wanted));
  return 'ok';
end $$;

revoke all on function vitrine_open(uuid) from public, anon, authenticated;
revoke all on function public_company(uuid),public_catalog(uuid),public_packs(uuid),public_events(uuid),submit_request(uuid,text,text,text,text,text) from public;
grant execute on function public_company(uuid),public_catalog(uuid),public_packs(uuid),public_events(uuid),submit_request(uuid,text,text,text,text,text) to anon, authenticated;
notify pgrst, 'reload schema';

-- ===== 09_abonnement =====
-- 09 : accès réservé aux entreprises abonnées (activation manuelle par l'administrateur de la plateforme).
-- Aucun paiement en ligne ici : le paiement se fait hors appli (virement, facture), puis tu actives l'entreprise.
create table if not exists platform_admins(user_id uuid primary key references auth.users(id) on delete cascade);
alter table platform_admins enable row level security;   -- aucune policy : illisible depuis l'appli
create table if not exists access_requests(id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade,
  email text, company_name text not null, contact text, status text not null default 'attente' check(status in ('attente','accepte','refuse')), ts timestamptz default now());
alter table access_requests enable row level security;   -- aucune policy : tout passe par les fonctions

alter table companies add column if not exists plan_until date;
alter table companies drop constraint if exists companies_plan_status_chk;
update companies set plan_status='active' where plan_status in ('trial') ;   -- entreprises existantes : actives
alter table companies add constraint companies_plan_status_chk check(plan_status in ('active','trial','suspended'));

-- Cœur du verrou : si l'abonnement n'est pas actif, my_role renvoie NULL => toutes les règles RLS refusent l'accès.
create or replace function my_role(c uuid) returns text language sql stable security definer set search_path=public as $$
  select m.role from members m join companies co on co.id=m.company_id
  where m.company_id=c and m.user_id=auth.uid() and co.plan_status in ('active','trial') and (co.plan_until is null or co.plan_until>=current_date) $$;

create or replace function am_platform_admin() returns boolean language sql stable security definer set search_path=public as $$ select exists(select 1 from platform_admins where user_id=auth.uid()) $$;
create or replace function am_creator() returns boolean language sql stable security definer set search_path=public as $$ select exists(select 1 from creators where user_id=auth.uid()) $$;
create or replace function my_plan(p_company uuid) returns text language sql stable security definer set search_path=public as $$
  select case when co.plan_status in ('active','trial') and (co.plan_until is null or co.plan_until>=current_date) then 'active' else 'inactive' end
  from members m join companies co on co.id=m.company_id where m.company_id=p_company and m.user_id=auth.uid() $$;

create or replace function request_access(p_company_name text,p_contact text) returns text language plpgsql security definer set search_path=public,auth as $$
declare em text;
begin
  if auth.uid() is null then raise exception 'non connecté'; end if;
  p_company_name:=btrim(coalesce(p_company_name,'')); p_contact:=btrim(coalesce(p_contact,''));
  if length(p_company_name) not between 2 and 80 then raise exception 'nom d''entreprise invalide'; end if;
  if length(p_contact) not between 5 and 120 then raise exception 'contact invalide'; end if;
  if exists(select 1 from access_requests where user_id=auth.uid() and status='attente') then raise exception 'une demande est déjà en attente'; end if;
  if (select count(*) from access_requests where user_id=auth.uid() and ts>now()-interval '1 day')>=3 then raise exception 'trop de demandes aujourd''hui'; end if;
  select email into em from auth.users where id=auth.uid();
  insert into access_requests(user_id,email,company_name,contact) values (auth.uid(),em,p_company_name,p_contact);
  return 'ok';
end $$;

drop function if exists platform_requests();
create or replace function platform_requests() returns table(id uuid,user_id uuid,email text,company_name text,contact text,status text,ts timestamptz) language plpgsql security definer set search_path=public as $$
begin if not am_platform_admin() then raise exception 'réservé'; end if;
  return query select r.id,r.user_id,r.email,r.company_name,r.contact,r.status,r.ts from access_requests r order by (r.status='attente') desc, r.ts desc; end $$;
drop function if exists platform_companies();
create or replace function platform_companies() returns table(id uuid,name text,plan_status text,plan_until date,created_at timestamptz,members bigint) language plpgsql security definer set search_path=public as $$
begin if not am_platform_admin() then raise exception 'réservé'; end if;
  return query select c.id,c.name,c.plan_status,c.plan_until,c.created_at,(select count(*) from members m where m.company_id=c.id) from companies c order by c.created_at desc; end $$;
create or replace function platform_decide(p_request uuid,p_accept boolean) returns void language plpgsql security definer set search_path=public as $$
declare u uuid;
begin if not am_platform_admin() then raise exception 'réservé'; end if;
  select user_id into u from access_requests where id=p_request and status='attente'; if u is null then raise exception 'demande introuvable'; end if;
  if p_accept then insert into creators(user_id) values (u) on conflict do nothing; end if;
  update access_requests set status=case when p_accept then 'accepte' else 'refuse' end where id=p_request; end $$;
create or replace function platform_set_plan(p_company uuid,p_status text,p_until date) returns void language plpgsql security definer set search_path=public as $$
begin if not am_platform_admin() then raise exception 'réservé'; end if;
  if p_status not in ('active','trial','suspended') then raise exception 'statut invalide'; end if;
  update companies set plan_status=p_status,plan_until=p_until where id=p_company; end $$;

-- une entreprise créée par un abonné est active tout de suite
create or replace function create_company(p_name text) returns uuid language plpgsql security definer set search_path=public as $$
declare c uuid;
begin
  if auth.uid() is null then raise exception 'non connecté'; end if;
  if not exists(select 1 from creators where user_id=auth.uid()) then raise exception 'La création d''entreprise est réservée aux abonnés.'; end if;
  insert into companies(name,plan_status) values (p_name,'active') returning id into c;
  insert into members(company_id,user_id,role) values (c,auth.uid(),'admin');
  return c;
end $$;

-- la vitrine d'une entreprise non abonnée disparaît aussi
create or replace function vitrine_open(p uuid) returns boolean language sql stable security definer set search_path=public as $$
  select coalesce((select vitrine and plan_status in ('active','trial') and (plan_until is null or plan_until>=current_date) from companies where id=p),false) $$;
revoke all on function vitrine_open(uuid) from public, anon, authenticated;

revoke all on function am_platform_admin(),am_creator(),my_plan(uuid),request_access(text,text),platform_requests(),platform_companies(),platform_decide(uuid,boolean),platform_set_plan(uuid,text,date) from public, anon;
grant execute on function am_platform_admin(),am_creator(),my_plan(uuid),request_access(text,text),platform_requests(),platform_companies(),platform_decide(uuid,boolean),platform_set_plan(uuid,text,date) to authenticated;
notify pgrst, 'reload schema';


-- ===== 10_packs =====
-- 10 : packs d'abonnement selon le nombre de comptes (les admins ne comptent pas).
-- Prix et limites = exemples à ajuster : update plans set price=..., max_members=... where id='...';
create table if not exists plans(id text primary key, name text not null, price numeric not null, max_members int, position int default 0);
alter table plans enable row level security;
drop policy if exists plans_read on plans; create policy plans_read on plans for select to authenticated using (true);
insert into plans(id,name,price,max_members,position) values
 ('starter','Petit',15,6,1),('pro','Moyen',40,20,2),('illimite','Illimité',100,null,3) on conflict (id) do nothing;
update companies set plan='illimite' where plan not in ('starter','pro','illimite');   -- entreprises existantes : illimité
alter table companies drop constraint if exists companies_plan_fk;
alter table companies add constraint companies_plan_fk foreign key (plan) references plans(id);
alter table companies alter column plan set default 'starter';
alter table access_requests add column if not exists plan text default 'starter';

-- Limite appliquée côté serveur, quel que soit le chemin (invitation, ajout, changement de rôle)
create or replace function check_member_limit() returns trigger language plpgsql security definer set search_path=public as $$
declare lim int; used int; pend int;
begin
  if new.role='admin' then return new; end if;
  select p.max_members into lim from companies c join plans p on p.id=c.plan where c.id=new.company_id;
  if lim is null then return new; end if;
  select count(*) into used from members where company_id=new.company_id and role<>'admin' and not (tg_op='UPDATE' and user_id=new.user_id);
  if used>=lim then raise exception 'Limite de % comptes atteinte pour ton pack. Passe au pack supérieur.',lim; end if;
  return new; end $$;
drop trigger if exists t_member_limit on members;
create trigger t_member_limit before insert or update of role on members for each row execute function check_member_limit();

create or replace function check_invite_limit() returns trigger language plpgsql security definer set search_path=public as $$
declare lim int; used int; pend int;
begin
  if new.role='admin' then return new; end if;
  select p.max_members into lim from companies c join plans p on p.id=c.plan where c.id=new.company_id;
  if lim is null then return new; end if;
  select count(*) into used from members where company_id=new.company_id and role<>'admin';
  select count(*) into pend from invites where company_id=new.company_id and role<>'admin' and lower(email)<>lower(new.email);
  if used+pend>=lim then raise exception 'Limite de % comptes atteinte pour ton pack. Passe au pack supérieur.',lim; end if;
  return new; end $$;
drop trigger if exists t_invite_limit on invites;
create trigger t_invite_limit before insert on invites for each row execute function check_invite_limit();

drop function if exists list_plans();
create or replace function list_plans() returns table(id text,name text,price numeric,max_members int) language sql stable security definer set search_path=public as $$
  select id,name,price,max_members from plans order by position $$;
drop function if exists plan_usage(uuid);
create or replace function plan_usage(p_company uuid) returns table(plan_id text,plan_name text,price numeric,max_members int,used bigint) language sql stable security definer set search_path=public as $$
  select p.id,p.name,p.price,p.max_members,(select count(*) from members m where m.company_id=c.id and m.role<>'admin') + (select count(*) from invites i where i.company_id=c.id and i.role<>'admin')
  from companies c join plans p on p.id=c.plan where c.id=p_company and my_role(c.id) is not null $$;

drop function if exists request_access(text,text);
create or replace function request_access(p_company_name text,p_contact text,p_plan text default 'starter') returns text language plpgsql security definer set search_path=public,auth as $$
declare em text;
begin
  if auth.uid() is null then raise exception 'non connecté'; end if;
  p_company_name:=btrim(coalesce(p_company_name,'')); p_contact:=btrim(coalesce(p_contact,''));
  if length(p_company_name) not between 2 and 80 then raise exception 'nom d''entreprise invalide'; end if;
  if length(p_contact) not between 5 and 120 then raise exception 'contact invalide'; end if;
  if not exists(select 1 from plans where id=p_plan) then raise exception 'pack inconnu'; end if;
  if exists(select 1 from access_requests where user_id=auth.uid() and status='attente') then raise exception 'une demande est déjà en attente'; end if;
  if (select count(*) from access_requests where user_id=auth.uid() and ts>now()-interval '1 day')>=3 then raise exception 'trop de demandes aujourd''hui'; end if;
  select email into em from auth.users where id=auth.uid();
  insert into access_requests(user_id,email,company_name,contact,plan) values (auth.uid(),em,p_company_name,p_contact,p_plan);
  return 'ok';
end $$;

drop function if exists platform_requests();
create or replace function platform_requests() returns table(id uuid,user_id uuid,email text,company_name text,contact text,status text,ts timestamptz,plan text) language plpgsql security definer set search_path=public as $$
begin if not am_platform_admin() then raise exception 'réservé'; end if;
  return query select r.id,r.user_id,r.email,r.company_name,r.contact,r.status,r.ts,r.plan from access_requests r order by (r.status='attente') desc, r.ts desc; end $$;
drop function if exists platform_companies();
create or replace function platform_companies() returns table(id uuid,name text,plan_status text,plan_until date,created_at timestamptz,members bigint,plan text) language plpgsql security definer set search_path=public as $$
begin if not am_platform_admin() then raise exception 'réservé'; end if;
  return query select c.id,c.name,c.plan_status,c.plan_until,c.created_at,(select count(*) from members m where m.company_id=c.id),c.plan from companies c order by c.created_at desc; end $$;
create or replace function platform_set_tier(p_company uuid,p_plan text) returns void language plpgsql security definer set search_path=public as $$
begin if not am_platform_admin() then raise exception 'réservé'; end if;
  if not exists(select 1 from plans where id=p_plan) then raise exception 'pack inconnu'; end if;
  update companies set plan=p_plan where id=p_company; end $$;

-- l'entreprise créée reprend le pack demandé (accepté par la plateforme)
create or replace function create_company(p_name text) returns uuid language plpgsql security definer set search_path=public as $$
declare c uuid; pl text;
begin
  if auth.uid() is null then raise exception 'non connecté'; end if;
  if not exists(select 1 from creators where user_id=auth.uid()) then raise exception 'La création d''entreprise est réservée aux abonnés.'; end if;
  select plan into pl from access_requests where user_id=auth.uid() and status='accepte' order by ts desc limit 1;
  insert into companies(name,plan_status,plan) values (p_name,'active',coalesce(pl,'starter')) returning id into c;
  insert into members(company_id,user_id,role) values (c,auth.uid(),'admin');
  return c;
end $$;

revoke all on function list_plans(),plan_usage(uuid),request_access(text,text,text),platform_requests(),platform_companies(),platform_set_tier(uuid,text) from public, anon;
grant execute on function list_plans(),plan_usage(uuid),request_access(text,text,text),platform_requests(),platform_companies(),platform_set_tier(uuid,text) to authenticated;
notify pgrst, 'reload schema';

-- ===== 11_admins =====
-- 11 : nombre d'admins limité par pack (Petit 2, Moyen 5, Illimité sans limite). Le propriétaire compte comme admin.
alter table plans add column if not exists max_admins int;
update plans set max_admins=2 where id='starter';
update plans set max_admins=5 where id='pro';
update plans set max_admins=null where id='illimite';

create or replace function check_member_limit() returns trigger language plpgsql security definer set search_path=public as $$
declare lim int; used int;
begin
  if new.role='admin' then
    select p.max_admins into lim from companies c join plans p on p.id=c.plan where c.id=new.company_id;
    if lim is null then return new; end if;
    select count(*) into used from members where company_id=new.company_id and role='admin' and not (tg_op='UPDATE' and user_id=new.user_id);
    if used>=lim then raise exception 'Limite de % admins atteinte pour ton pack. Passe au pack supérieur.',lim; end if;
    return new;
  end if;
  select p.max_members into lim from companies c join plans p on p.id=c.plan where c.id=new.company_id;
  if lim is null then return new; end if;
  select count(*) into used from members where company_id=new.company_id and role<>'admin' and not (tg_op='UPDATE' and user_id=new.user_id);
  if used>=lim then raise exception 'Limite de % comptes atteinte pour ton pack. Passe au pack supérieur.',lim; end if;
  return new; end $$;

create or replace function check_invite_limit() returns trigger language plpgsql security definer set search_path=public as $$
declare lim int; used int; pend int;
begin
  if new.role='admin' then
    select p.max_admins into lim from companies c join plans p on p.id=c.plan where c.id=new.company_id;
    if lim is null then return new; end if;
    select count(*) into used from members where company_id=new.company_id and role='admin';
    select count(*) into pend from invites where company_id=new.company_id and role='admin' and lower(email)<>lower(new.email);
  else
    select p.max_members into lim from companies c join plans p on p.id=c.plan where c.id=new.company_id;
    if lim is null then return new; end if;
    select count(*) into used from members where company_id=new.company_id and role<>'admin';
    select count(*) into pend from invites where company_id=new.company_id and role<>'admin' and lower(email)<>lower(new.email);
  end if;
  if used+pend>=lim then raise exception 'Limite de % %s atteinte pour ton pack. Passe au pack supérieur.',lim,case when new.role='admin' then 'admin' else 'compte' end; end if;
  return new; end $$;

drop function if exists list_plans();
create or replace function list_plans() returns table(id text,name text,price numeric,max_members int,max_admins int) language sql stable security definer set search_path=public as $$
  select id,name,price,max_members,max_admins from plans order by position $$;
drop function if exists plan_usage(uuid);
create or replace function plan_usage(p_company uuid) returns table(plan_id text,plan_name text,price numeric,max_members int,used bigint,max_admins int,admins bigint) language sql stable security definer set search_path=public as $$
  select p.id,p.name,p.price,p.max_members,
   (select count(*) from members m where m.company_id=c.id and m.role<>'admin')+(select count(*) from invites i where i.company_id=c.id and i.role<>'admin'),
   p.max_admins,
   (select count(*) from members m where m.company_id=c.id and m.role='admin')+(select count(*) from invites i where i.company_id=c.id and i.role='admin')
  from companies c join plans p on p.id=c.plan where c.id=p_company and my_role(c.id) is not null $$;
revoke all on function list_plans(),plan_usage(uuid) from public, anon;
grant execute on function list_plans(),plan_usage(uuid) to authenticated;
notify pgrst, 'reload schema';

-- ===== 12_prix =====
-- 12 : prix des packs (par mois)
update plans set price=20 where id='starter';
update plans set price=45.99 where id='pro';
update plans set price=99.99 where id='illimite';

-- ===== 13_paiement =====
-- 13 : lien de paiement par pack (Stripe, SumUp, PayPal…) montré au demandeur tant que sa demande est en attente ou acceptée.
alter table plans add column if not exists pay_url text;
alter table plans drop constraint if exists plans_pay_url_https;
alter table plans add constraint plans_pay_url_https check(pay_url is null or pay_url ~ '^https://');

create or replace function platform_set_pay_url(p_plan text,p_url text) returns void language plpgsql security definer set search_path=public as $$
begin if not am_platform_admin() then raise exception 'réservé'; end if;
  p_url:=nullif(btrim(coalesce(p_url,'')),'');
  if p_url is not null and p_url !~ '^https://' then raise exception 'le lien doit commencer par https://'; end if;
  update plans set pay_url=p_url where id=p_plan; end $$;

create or replace function platform_plans() returns table(id text,name text,price numeric,pay_url text) language plpgsql security definer set search_path=public as $$
begin if not am_platform_admin() then raise exception 'réservé'; end if;
  return query select p.id,p.name,p.price,p.pay_url from plans p order by p.position; end $$;

create or replace function my_access() returns table(status text,plan_id text,plan_name text,price numeric,pay_url text,company_name text) language sql stable security definer set search_path=public as $$
  select r.status,r.plan,p.name,p.price,case when r.status in ('attente','accepte') then p.pay_url end,r.company_name
  from access_requests r join plans p on p.id=r.plan where r.user_id=auth.uid() order by r.ts desc limit 1 $$;

revoke all on function platform_set_pay_url(text,text),platform_plans(),my_access() from public, anon;
grant execute on function platform_set_pay_url(text,text),platform_plans(),my_access() to authenticated;
notify pgrst, 'reload schema';

-- ===== 14_presentation =====
-- 14 : page de présentation de l'entreprise (texte modifiable) sur la vitrine publique.
alter table companies add column if not exists tagline text;
alter table companies add column if not exists about text;
alter table companies add column if not exists contact_public text;
alter table companies drop constraint if exists companies_texts_len;
alter table companies add constraint companies_texts_len check(length(coalesce(tagline,''))<=120 and length(coalesce(about,''))<=3000 and length(coalesce(contact_public,''))<=300);

drop function if exists public_company(uuid);
create or replace function public_company(p_company uuid) returns table(name text,tagline text,about text,contact_public text) language sql stable security definer set search_path=public as $$
  select c.name,c.tagline,c.about,c.contact_public from companies c where c.id=p_company and vitrine_open(c.id) $$;
revoke all on function public_company(uuid) from public;
grant execute on function public_company(uuid) to anon, authenticated;
notify pgrst, 'reload schema';

notify pgrst, 'reload schema';

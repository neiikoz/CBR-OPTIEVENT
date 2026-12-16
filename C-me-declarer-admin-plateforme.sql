-- Remplace EMAIL-DU-COMPTE-PRINCIPAL par l'e-mail de ton compte principal (garde les guillemets), puis Run (une seule fois)
insert into platform_admins select id from auth.users where lower(email)=lower('EMAIL-DU-COMPTE-PRINCIPAL') on conflict do nothing;
select * from platform_admins;

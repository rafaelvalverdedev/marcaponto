create table users (
  cpf text primary key check (cpf ~ '^\d{11}$'),
  nome text not null,
  role text not null default 'funcionario' check (role in ('funcionario','gestor')),
  pin_hash text,
  ativo boolean not null default true
);
create table registros (
  id bigint generated always as identity primary key,
  cpf text not null references users(cpf),
  tipo text not null check (tipo in ('entrada','saida_almoco','volta_almoco','saida')),
  ts timestamptz not null default now(),
  dia date not null default ((now() at time zone 'America/Bahia')::date),
  unique (cpf, dia, tipo)
);
create index on registros (cpf, ts);
-- RLS ligado e sem policies: só a API (service key) acessa os dados
alter table users enable row level security;
alter table registros enable row level security;
-- gestor inicial
insert into users (cpf, nome, role) values ('02094396533', 'Rafael', 'gestor');
-- pré-cadastro (exemplo):
-- insert into users (cpf, nome) values ('00000000000', 'Fulano'), ('11111111111', 'Beltrana');

import { createClient } from '@supabase/supabase-js';
import { SignJWT, jwtVerify } from 'jose';
import { pbkdf2Sync, randomBytes, timingSafeEqual } from 'node:crypto';

const db = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_KEY);
const key = new TextEncoder().encode(process.env.SECRET_KEY);
const TZ = 'America/Bahia';
const SEQ = ['entrada', 'saida_almoco', 'volta_almoco', 'saida'];

class HttpError extends Error { constructor(s, m) { super(m); this.s = s; } }
const fail = (s, m) => { throw new HttpError(s, m); };

const cpfOk = c => {
  if (!/^\d{11}$/.test(c) || /^(\d)\1{10}$/.test(c)) return false;
  for (const n of [9, 10]) {
    let s = 0;
    for (let i = 0; i < n; i++) s += +c[i] * (n + 1 - i);
    if (((s * 10) % 11) % 10 !== +c[n]) return false;
  }
  return true;
};
// mesmo formato do Python (salt$hex): PINs já gravados continuam valendo
const hpin = (pin, salt = randomBytes(8).toString('hex')) =>
  `${salt}$${pbkdf2Sync(pin, salt, 100000, 32, 'sha256').toString('hex')}`;
const vpin = (pin, st) => {
  const h = hpin(pin, st.split('$')[0]);
  return h.length === st.length && timingSafeEqual(Buffer.from(h), Buffer.from(st));
};

async function me(req) {
  let payload;
  try { ({ payload } = await jwtVerify((req.headers.authorization || '').replace('Bearer ', ''), key)); }
  catch { fail(401, 'Sessão expirada'); }
  const { data } = await db.from('users').select('*').eq('cpf', payload.sub).eq('ativo', true);
  if (!data?.length) fail(401, 'Acesso removido');
  return data[0];
}
const gestor = u => u.role === 'gestor' || fail(403, 'Apenas gestor');

const diaBA = d => d.toLocaleDateString('en-CA', { timeZone: TZ });
const hm = t => t.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit', timeZone: TZ });
const addDias = (s, n) => { const d = new Date(s + 'T12:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };

async function buscar(cpf, d1, d2) {
  const a = new Date(`${d1}T00:00:00-03:00`).toISOString();   // Bahia: UTC-3 fixo (sem horário de verão)
  const b = new Date(`${addDias(d2, 1)}T00:00:00-03:00`).toISOString();
  const { data, error } = await db.from('registros').select('tipo,ts').eq('cpf', cpf).gte('ts', a).lt('ts', b).order('ts');
  if (error) throw error;
  return data;
}

async function login({ cpf = '', pin = '' }) {
  cpf = String(cpf).replace(/\D/g, ''); pin = String(pin);
  if (!cpfOk(cpf) || !/^\d{4,6}$/.test(pin)) fail(400, 'CPF ou PIN inválido');
  const { data } = await db.from('users').select('*').eq('cpf', cpf).eq('ativo', true);
  if (!data?.length) fail(403, 'CPF não cadastrado');
  const u = data[0]; let primeiro = false;
  if (!u.pin_hash) { await db.from('users').update({ pin_hash: hpin(pin) }).eq('cpf', cpf); primeiro = true; }
  else if (!vpin(pin, u.pin_hash)) fail(403, 'PIN incorreto');
  const token = await new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).setSubject(cpf).setExpirationTime('12h').sign(key);
  return { token, nome: u.nome, role: u.role, primeiro };
}

async function hoje(u) {
  const h = diaBA(new Date());
  const registros = await buscar(u.cpf, h, h);
  return { registros, proximo: SEQ[registros.length] ?? null };
}

async function ponto(u) {
  const { registros } = await hoje(u);
  if (registros.length >= 4) fail(400, 'Os 4 registros de hoje já foram feitos');
  const { error } = await db.from('registros').insert({ cpf: u.cpf, tipo: SEQ[registros.length] });
  if (error) fail(409, 'Registro já feito. Atualize a tela.');
  return hoje(u);
}

async function relatorio(u, q) {
  const [ini, fim] = [q.get('inicio'), q.get('fim')];
  if (![ini, fim].every(d => /^\d{4}-\d{2}-\d{2}$/.test(d || ''))) fail(400, 'Datas inválidas');
  let alvo = u.cpf; const cpf = q.get('cpf');
  if (cpf && cpf !== alvo) { gestor(u); alvo = cpf; }
  const dias = {};
  for (const r of await buscar(alvo, ini, fim)) { const t = new Date(r.ts); (dias[diaBA(t)] ??= {})[r.tipo] = t; }
  const diff = (a, b) => (a && b ? (b - a) / 1000 : 0);
  let total = 0;
  const out = Object.keys(dias).sort().map(dia => {
    const m = dias[dia];
    const minutos = Math.floor((diff(m.entrada, m.saida_almoco) + diff(m.volta_almoco, m.saida)) / 60);
    total += minutos;
    return { dia, minutos, ...Object.fromEntries(SEQ.map(k => [k, m[k] ? hm(m[k]) : null])) };
  });
  return { dias: out, total };
}

async function salvar({ cpf = '', nome = '', role = 'funcionario', ativo = true }) {
  cpf = String(cpf).replace(/\D/g, '');
  if (!cpfOk(cpf) || !['funcionario', 'gestor'].includes(role) || !String(nome).trim()) fail(400, 'Dados inválidos');
  const { error } = await db.from('users').upsert({ cpf, nome: String(nome).trim(), role, ativo: !!ativo });
  if (error) throw error;
  return { ok: true };
}

export default async function handler(req, res) {
  try {
    const { pathname, searchParams: q } = new URL(req.url, 'http://x');
    const p = pathname.replace(/\/$/, ''), m = req.method, b = req.body || {};
    if (p === '/api/login' && m === 'POST') return res.json(await login(b));
    const u = await me(req);
    if (p === '/api/hoje' && m === 'GET') return res.json(await hoje(u));
    if (p === '/api/ponto' && m === 'POST') return res.json(await ponto(u));
    if (p === '/api/relatorio' && m === 'GET') return res.json(await relatorio(u, q));
    if (p === '/api/usuarios') {
      gestor(u);
      if (m === 'GET') return res.json((await db.from('users').select('cpf,nome,role,ativo').order('nome')).data);
      if (m === 'POST') return res.json(await salvar(b));
    }
    const r = p.match(/^\/api\/usuarios\/(\d+)\/reset-pin$/);
    if (r && m === 'POST') { gestor(u); await db.from('users').update({ pin_hash: null }).eq('cpf', r[1]); return res.json({ ok: true }); }
    fail(404, 'Não encontrado');
  } catch (e) {
    if (!e.s) console.error(e);
    res.status(e.s || 500).json({ detail: e.s ? e.message : 'Erro interno' });
  }
}

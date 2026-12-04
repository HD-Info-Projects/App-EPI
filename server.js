// HD Info — Controle de Entrega de EPI
// Servidor sem dependências externas: Node.js 22.5+ (http + node:sqlite + crypto).
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT || 3000);
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'dados', 'epi.db');
const PUBLIC = path.join(__dirname, 'public');
const SECURE_COOKIE = process.env.COOKIE_SECURE !== '0'; // em produção (HTTPS) deixe ligado
const EMPRESA = { nome: 'HD INFO SOLUÇÕES EM TI LTDA', cnpj: '11.886.556/0001-43', cidade: 'São Luís – MA' };
const UNIDADES = ['HSE', 'Lacmar', 'Natus'];
const MOTIVOS = { A: 'Admissão / primeira entrega', R: 'Reposição periódica', D: 'Desgaste ou dano', P: 'Perda', V: 'CA vencido' };

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY, nome TEXT NOT NULL, email TEXT UNIQUE NOT NULL, senha_hash TEXT NOT NULL,
  criado_em TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS funcionarios (
  id INTEGER PRIMARY KEY, nome TEXT NOT NULL, cpf TEXT UNIQUE NOT NULL, funcao TEXT, admissao TEXT,
  unidade TEXT, pin_hash TEXT, pin_provisorio INTEGER NOT NULL DEFAULT 1, ativo INTEGER NOT NULL DEFAULT 1,
  tentativas INTEGER NOT NULL DEFAULT 0, bloqueado_ate TEXT, criado_em TEXT NOT NULL DEFAULT (datetime('now')));
CREATE TABLE IF NOT EXISTS epis (
  id INTEGER PRIMARY KEY, descricao TEXT NOT NULL, ca TEXT, validade_ca TEXT, ativo INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS entregas (
  id INTEGER PRIMARY KEY, funcionario_id INTEGER NOT NULL REFERENCES funcionarios(id),
  data_entrega TEXT NOT NULL, unidade TEXT, entregue_por TEXT NOT NULL, criado_em TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pendente', -- pendente | assinada | cancelada
  assinado_em TEXT, assinatura TEXT, foto TEXT, lat REAL, lng REAL, precisao REAL,
  ip TEXT, user_agent TEXT, hash TEXT, cancelado_motivo TEXT);
CREATE TABLE IF NOT EXISTS entrega_itens (
  id INTEGER PRIMARY KEY, entrega_id INTEGER NOT NULL REFERENCES entregas(id),
  descricao TEXT NOT NULL, ca TEXT, quantidade INTEGER NOT NULL, motivo TEXT);
CREATE TABLE IF NOT EXISTS treinamentos (
  id INTEGER PRIMARY KEY, titulo TEXT NOT NULL, conteudo TEXT, data TEXT NOT NULL, carga_horaria REAL,
  instrutor TEXT, local TEXT, criado_por TEXT NOT NULL, criado_em TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'ativo');
CREATE TABLE IF NOT EXISTS treinamento_participantes (
  id INTEGER PRIMARY KEY, treinamento_id INTEGER NOT NULL REFERENCES treinamentos(id),
  funcionario_id INTEGER NOT NULL REFERENCES funcionarios(id), status TEXT NOT NULL DEFAULT 'pendente',
  assinado_em TEXT, assinatura TEXT, foto TEXT, lat REAL, lng REAL, precisao REAL, ip TEXT, user_agent TEXT, hash TEXT,
  UNIQUE (treinamento_id, funcionario_id));
CREATE TABLE IF NOT EXISTS auditoria (
  id INTEGER PRIMARY KEY, quando TEXT NOT NULL DEFAULT (datetime('now')), quem TEXT, acao TEXT, detalhe TEXT, ip TEXT);
`);

// ---------- utilidades ----------
const nowISO = () => new Date().toISOString();
const onlyDigits = (s) => String(s || '').replace(/\D/g, '');
function hashSecret(secret) {
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(String(secret), salt, 32);
  return salt.toString('hex') + ':' + key.toString('hex');
}
function checkSecret(secret, stored) {
  if (!stored) return false;
  const [s, k] = stored.split(':');
  const key = crypto.scryptSync(String(secret), Buffer.from(s, 'hex'), 32);
  return crypto.timingSafeEqual(key, Buffer.from(k, 'hex'));
}
function cpfValido(c) {
  c = onlyDigits(c);
  if (c.length !== 11 || /^(\d)\1+$/.test(c)) return false;
  const dv = (n) => { let s = 0; for (let i = 0; i < n; i++) s += +c[i] * (n + 1 - i); const r = (s * 10) % 11; return r === 10 ? 0 : r; };
  return dv(9) === +c[9] && dv(10) === +c[10];
}
const fmtCPF = (c) => onlyDigits(c).replace(/(\d{3})(\d{3})(\d{3})(\d{2})/, '$1.$2.$3-$4');
const pinTemp = () => String(crypto.randomInt(100000, 1000000));
function audit(quem, acao, detalhe, ip) {
  db.prepare('INSERT INTO auditoria (quem, acao, detalhe, ip) VALUES (?,?,?,?)').run(quem, acao, detalhe ? JSON.stringify(detalhe) : null, ip || null);
}
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const brDate = (iso) => { if (!iso) return ''; const [y, m, d] = iso.slice(0, 10).split('-'); return `${d}/${m}/${y}`; };
const brDateTime = (iso) => iso ? new Date(iso).toLocaleString('pt-BR', { timeZone: 'America/Fortaleza' }) : '';

// primeiro administrador
if (!db.prepare('SELECT 1 FROM admins LIMIT 1').get()) {
  const email = process.env.ADMIN_EMAIL, senha = process.env.ADMIN_SENHA;
  if (email && senha) {
    db.prepare('INSERT INTO admins (nome, email, senha_hash) VALUES (?,?,?)').run(process.env.ADMIN_NOME || 'Administrador', email.toLowerCase(), hashSecret(senha));
    console.log(`Administrador criado: ${email}`);
  } else if (!process.env.IMPORTANDO) {
    console.warn('ATENÇÃO: nenhum administrador. Inicie com ADMIN_EMAIL e ADMIN_SENHA para criar o primeiro.');
  }
}

// ---------- sessões ----------
const sessions = new Map(); // token -> {tipo, id, nome, exp}
const SESSION_MS = 8 * 60 * 60 * 1000;
function newSession(res, data) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { ...data, exp: Date.now() + SESSION_MS });
  res.setHeader('Set-Cookie', `sid=${token}; HttpOnly; Path=/; SameSite=Strict; Max-Age=${SESSION_MS / 1000}${SECURE_COOKIE ? '; Secure' : ''}`);
}
function getSession(req) {
  const m = /(?:^|;\s*)sid=([a-f0-9]{64})/.exec(req.headers.cookie || '');
  if (!m) return null;
  const s = sessions.get(m[1]);
  if (!s || s.exp < Date.now()) { sessions.delete(m[1]); return null; }
  s.token = m[1];
  return s;
}
setInterval(() => { const t = Date.now(); for (const [k, v] of sessions) if (v.exp < t) sessions.delete(k); }, 600000).unref();

// limite simples de tentativas de login por IP
const loginHits = new Map();
function rateLimited(ip) {
  const t = Date.now(), arr = (loginHits.get(ip) || []).filter((x) => t - x < 15 * 60000);
  arr.push(t); loginHits.set(ip, arr);
  return arr.length > 30;
}

// ---------- http helpers ----------
function send(res, code, body, type = 'application/json; charset=utf-8') {
  const data = type.startsWith('application/json') ? JSON.stringify(body) : body;
  res.writeHead(code, {
    'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY',
    'Permissions-Policy': 'camera=(self), geolocation=(self)',
  });
  res.end(data);
}
const fail = (res, code, msg) => send(res, code, { erro: msg });
function readJSON(req, limit = 4 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => { size += c.length; if (size > limit) { reject(Object.assign(new Error('Envio muito grande'), { status: 413 })); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); } catch { reject(Object.assign(new Error('JSON inválido'), { status: 400 })); } });
    req.on('error', reject);
  });
}
const clientIP = (req) => (process.env.TRUST_PROXY === '1' && req.headers['x-forwarded-for']?.split(',')[0].trim()) || req.socket.remoteAddress;
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml', '.json': 'application/json', '.webmanifest': 'application/manifest+json' };

// ---------- regras ----------
function entregaCompleta(id) {
  const e = db.prepare(`SELECT e.*, f.nome, f.cpf, f.funcao, f.admissao, f.unidade AS unidade_func
    FROM entregas e JOIN funcionarios f ON f.id = e.funcionario_id WHERE e.id = ?`).get(id);
  if (!e) return null;
  e.itens = db.prepare('SELECT descricao, ca, quantidade, motivo FROM entrega_itens WHERE entrega_id = ? ORDER BY id').all(id);
  return e;
}
function conteudoParaHash(e) {
  return JSON.stringify({
    entrega: e.id, funcionario: { nome: e.nome, cpf: e.cpf }, data_entrega: e.data_entrega, unidade: e.unidade,
    entregue_por: e.entregue_por, itens: e.itens, assinado_em: e.assinado_em,
    assinatura_sha256: crypto.createHash('sha256').update(e.assinatura || '').digest('hex'),
    foto_sha256: crypto.createHash('sha256').update(e.foto || '').digest('hex'),
    geo: [e.lat, e.lng, e.precisao], ip: e.ip,
  });
}
function participacaoCompleta(pid) {
  const r = db.prepare(`SELECT p.*, t.titulo, t.conteudo, t.data, t.carga_horaria, t.instrutor, t.local, t.status AS t_status,
    f.nome, f.cpf, f.funcao FROM treinamento_participantes p JOIN treinamentos t ON t.id = p.treinamento_id
    JOIN funcionarios f ON f.id = p.funcionario_id WHERE p.id = ?`).get(pid);
  return r || null;
}
function conteudoTreinoHash(r) {
  return JSON.stringify({
    participacao: r.id, treinamento: r.treinamento_id, titulo: r.titulo, conteudo: r.conteudo, data: r.data,
    carga_horaria: r.carga_horaria, instrutor: r.instrutor, funcionario: { nome: r.nome, cpf: r.cpf }, assinado_em: r.assinado_em,
    assinatura_sha256: crypto.createHash('sha256').update(r.assinatura || '').digest('hex'),
    foto_sha256: crypto.createHash('sha256').update(r.foto || '').digest('hex'), geo: [r.lat, r.lng, r.precisao], ip: r.ip,
  });
}
const hojeFortaleza = () => new Date(Date.now() - 3 * 3600000).toISOString().slice(0, 10);
const isImageData = (s, max) => typeof s === 'string' && /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(s) && s.length <= max;

// ---------- rotas ----------
async function api(req, res, url) {
  const p = url.pathname, m = req.method, ip = clientIP(req);
  const s = getSession(req);
  const admin = s?.tipo === 'admin' ? s : null;
  const func = s?.tipo === 'func' ? s : null;
  const needAdmin = () => { if (!admin) { fail(res, 401, 'Faça login como administrador.'); return false; } return true; };

  // --- autenticação ---
  if (p === '/api/admin/login' && m === 'POST') {
    if (rateLimited(ip)) return fail(res, 429, 'Muitas tentativas. Aguarde alguns minutos.');
    const b = await readJSON(req);
    const a = db.prepare('SELECT * FROM admins WHERE email = ?').get(String(b.email || '').toLowerCase().trim());
    if (!a || !checkSecret(b.senha || '', a.senha_hash)) { audit(b.email, 'admin_login_falhou', null, ip); return fail(res, 401, 'E-mail ou senha incorretos.'); }
    newSession(res, { tipo: 'admin', id: a.id, nome: a.nome });
    audit(a.email, 'admin_login', null, ip);
    return send(res, 200, { ok: true, nome: a.nome });
  }
  if (p === '/api/func/login' && m === 'POST') {
    if (rateLimited(ip)) return fail(res, 429, 'Muitas tentativas. Aguarde alguns minutos.');
    const b = await readJSON(req);
    const f = db.prepare('SELECT * FROM funcionarios WHERE cpf = ? AND ativo = 1').get(onlyDigits(b.cpf));
    if (!f) return fail(res, 401, 'CPF ou senha incorretos.');
    if (f.bloqueado_ate && f.bloqueado_ate > nowISO()) return fail(res, 423, 'Acesso bloqueado por 15 minutos após várias tentativas. Tente mais tarde.');
    if (!checkSecret(String(b.pin || ''), f.pin_hash)) {
      const t = f.tentativas + 1;
      db.prepare('UPDATE funcionarios SET tentativas = ?, bloqueado_ate = ? WHERE id = ?').run(t >= 5 ? 0 : t, t >= 5 ? new Date(Date.now() + 15 * 60000).toISOString() : null, f.id);
      audit(fmtCPF(f.cpf), 'func_login_falhou', null, ip);
      return fail(res, 401, 'CPF ou senha incorretos.');
    }
    db.prepare('UPDATE funcionarios SET tentativas = 0, bloqueado_ate = NULL WHERE id = ?').run(f.id);
    newSession(res, { tipo: 'func', id: f.id, nome: f.nome });
    audit(fmtCPF(f.cpf), 'func_login', null, ip);
    return send(res, 200, { ok: true, nome: f.nome, trocar_pin: !!f.pin_provisorio });
  }
  if (p === '/api/logout' && m === 'POST') {
    if (s) sessions.delete(s.token);
    res.setHeader('Set-Cookie', 'sid=; Path=/; Max-Age=0');
    return send(res, 200, { ok: true });
  }
  if (p === '/api/me' && m === 'GET') {
    if (!s) return send(res, 200, { tipo: null });
    const extra = func ? { trocar_pin: !!db.prepare('SELECT pin_provisorio FROM funcionarios WHERE id = ?').get(func.id).pin_provisorio } : {};
    return send(res, 200, { tipo: s.tipo, nome: s.nome, ...extra });
  }

  // --- funcionário ---
  if (p === '/api/func/pin' && m === 'POST') {
    if (!func) return fail(res, 401, 'Faça login.');
    const b = await readJSON(req);
    const novo = String(b.novo || '');
    if (!/^\d{6}$/.test(novo) || /^(\d)\1+$/.test(novo) || '123456 654321'.includes(novo)) return fail(res, 400, 'A senha deve ter 6 números e não pode ser sequência ou números repetidos.');
    const f = db.prepare('SELECT * FROM funcionarios WHERE id = ?').get(func.id);
    if (!checkSecret(String(b.atual || ''), f.pin_hash)) return fail(res, 400, 'Senha atual incorreta.');
    db.prepare('UPDATE funcionarios SET pin_hash = ?, pin_provisorio = 0 WHERE id = ?').run(hashSecret(novo), f.id);
    audit(fmtCPF(f.cpf), 'func_trocou_senha', null, ip);
    return send(res, 200, { ok: true });
  }
  if (p === '/api/func/entregas' && m === 'GET') {
    if (!func) return fail(res, 401, 'Faça login.');
    const rows = db.prepare("SELECT id FROM entregas WHERE funcionario_id = ? AND status != 'cancelada' ORDER BY data_entrega DESC, id DESC").all(func.id);
    return send(res, 200, rows.map((r) => { const e = entregaCompleta(r.id); delete e.assinatura; delete e.foto; delete e.cpf; return e; }));
  }
  let mm;
  if ((mm = /^\/api\/func\/entregas\/(\d+)\/assinar$/.exec(p)) && m === 'POST') {
    if (!func) return fail(res, 401, 'Faça login.');
    const f = db.prepare('SELECT pin_provisorio FROM funcionarios WHERE id = ?').get(func.id);
    if (f.pin_provisorio) return fail(res, 403, 'Troque sua senha provisória antes de assinar.');
    const e = db.prepare('SELECT * FROM entregas WHERE id = ? AND funcionario_id = ?').get(+mm[1], func.id);
    if (!e) return fail(res, 404, 'Entrega não encontrada.');
    if (e.status !== 'pendente') return fail(res, 409, 'Esta entrega já foi assinada ou cancelada.');
    if (e.data_entrega > hojeFortaleza()) return fail(res, 409, `Esta entrega é do dia ${brDate(e.data_entrega)}. A assinatura só pode ser feita a partir dessa data, quando você receber os itens.`);
    const b = await readJSON(req);
    if (b.aceite !== true) return fail(res, 400, 'É preciso aceitar o termo de responsabilidade.');
    if (!isImageData(b.assinatura, 400000)) return fail(res, 400, 'Assinatura inválida.');
    if (!isImageData(b.foto, 1500000)) return fail(res, 400, 'Tire a foto de confirmação.');
    const lat = Number.isFinite(b.lat) ? b.lat : null, lng = Number.isFinite(b.lng) ? b.lng : null, acc = Number.isFinite(b.precisao) ? b.precisao : null;
    const assinado_em = nowISO();
    db.prepare(`UPDATE entregas SET status='assinada', assinado_em=?, assinatura=?, foto=?, lat=?, lng=?, precisao=?, ip=?, user_agent=? WHERE id=?`)
      .run(assinado_em, b.assinatura, b.foto, lat, lng, acc, ip, String(req.headers['user-agent'] || '').slice(0, 300), e.id);
    const full = entregaCompleta(e.id);
    const hash = crypto.createHash('sha256').update(conteudoParaHash(full)).digest('hex');
    db.prepare('UPDATE entregas SET hash = ? WHERE id = ?').run(hash, e.id);
    audit(fmtCPF(full.cpf), 'entrega_assinada', { entrega: e.id, hash }, ip);
    return send(res, 200, { ok: true, hash });
  }

  if (p === '/api/func/treinamentos' && m === 'GET') {
    if (!func) return fail(res, 401, 'Faça login.');
    return send(res, 200, db.prepare(`SELECT p.id, p.status, p.assinado_em, t.titulo, t.conteudo, t.data, t.carga_horaria, t.instrutor, t.local
      FROM treinamento_participantes p JOIN treinamentos t ON t.id = p.treinamento_id
      WHERE p.funcionario_id = ? AND t.status = 'ativo' ORDER BY t.data DESC, p.id DESC`).all(func.id));
  }
  if ((mm = /^\/api\/func\/treinamentos\/(\d+)\/assinar$/.exec(p)) && m === 'POST') {
    if (!func) return fail(res, 401, 'Faça login.');
    if (db.prepare('SELECT pin_provisorio FROM funcionarios WHERE id = ?').get(func.id).pin_provisorio) return fail(res, 403, 'Troque sua senha provisória antes de assinar.');
    const r = participacaoCompleta(+mm[1]);
    if (!r || r.funcionario_id !== func.id || r.t_status !== 'ativo') return fail(res, 404, 'Treinamento não encontrado.');
    if (r.status !== 'pendente') return fail(res, 409, 'Você já confirmou presença neste treinamento.');
    if (r.data > hojeFortaleza()) return fail(res, 409, `Este treinamento é do dia ${brDate(r.data)}. A confirmação só pode ser feita a partir dessa data.`);
    const b = await readJSON(req);
    if (b.aceite !== true) return fail(res, 400, 'É preciso confirmar a declaração de participação.');
    if (!isImageData(b.assinatura, 400000)) return fail(res, 400, 'Assinatura inválida.');
    if (!isImageData(b.foto, 1500000)) return fail(res, 400, 'Tire a foto de confirmação.');
    const num = (v) => (Number.isFinite(v) ? v : null);
    db.prepare(`UPDATE treinamento_participantes SET status='assinado', assinado_em=?, assinatura=?, foto=?, lat=?, lng=?, precisao=?, ip=?, user_agent=? WHERE id=?`)
      .run(nowISO(), b.assinatura, b.foto, num(b.lat), num(b.lng), num(b.precisao), ip, String(req.headers['user-agent'] || '').slice(0, 300), r.id);
    const full = participacaoCompleta(r.id);
    const hash = crypto.createHash('sha256').update(conteudoTreinoHash(full)).digest('hex');
    db.prepare('UPDATE treinamento_participantes SET hash = ? WHERE id = ?').run(hash, r.id);
    audit(fmtCPF(full.cpf), 'treinamento_assinado', { participacao: r.id, hash }, ip);
    return send(res, 200, { ok: true, hash });
  }

  // --- administração ---
  if (p.startsWith('/api/admin/') || p.startsWith('/api/funcionarios') || p.startsWith('/api/epis') || p.startsWith('/api/entregas') || p.startsWith('/api/treinamentos')) {
    if (!needAdmin()) return;
  }
  if (p === '/api/funcionarios' && m === 'GET') {
    return send(res, 200, db.prepare(`SELECT f.id, f.nome, f.cpf, f.funcao, f.admissao, f.unidade, f.ativo, f.pin_provisorio,
      (SELECT COUNT(*) FROM entregas e WHERE e.funcionario_id = f.id AND e.status = 'pendente') AS pendentes
      FROM funcionarios f ORDER BY f.ativo DESC, f.nome`).all().map((f) => ({ ...f, cpf: fmtCPF(f.cpf) })));
  }
  if (p === '/api/funcionarios' && m === 'POST') {
    const b = await readJSON(req);
    const cpf = onlyDigits(b.cpf);
    if (!b.nome?.trim()) return fail(res, 400, 'Informe o nome.');
    if (!cpfValido(cpf)) return fail(res, 400, 'CPF inválido.');
    if (db.prepare('SELECT 1 FROM funcionarios WHERE cpf = ?').get(cpf)) return fail(res, 409, 'Já existe funcionário com esse CPF.');
    const pin = pinTemp();
    const r = db.prepare('INSERT INTO funcionarios (nome, cpf, funcao, admissao, unidade, pin_hash) VALUES (?,?,?,?,?,?)')
      .run(b.nome.trim().toUpperCase(), cpf, b.funcao || '', b.admissao || '', UNIDADES.includes(b.unidade) ? b.unidade : null, hashSecret(pin));
    audit(admin.nome, 'funcionario_criado', { id: Number(r.lastInsertRowid), cpf: fmtCPF(cpf) }, ip);
    return send(res, 201, { id: Number(r.lastInsertRowid), pin_provisorio: pin });
  }
  if ((mm = /^\/api\/funcionarios\/(\d+)$/.exec(p)) && m === 'PUT') {
    const b = await readJSON(req);
    db.prepare('UPDATE funcionarios SET nome = ?, funcao = ?, admissao = ?, unidade = ?, ativo = ? WHERE id = ?')
      .run(String(b.nome || '').trim().toUpperCase(), b.funcao || '', b.admissao || '', UNIDADES.includes(b.unidade) ? b.unidade : null, b.ativo ? 1 : 0, +mm[1]);
    audit(admin.nome, 'funcionario_editado', { id: +mm[1] }, ip);
    return send(res, 200, { ok: true });
  }
  if ((mm = /^\/api\/funcionarios\/(\d+)\/nova-senha$/.exec(p)) && m === 'POST') {
    const pin = pinTemp();
    db.prepare('UPDATE funcionarios SET pin_hash = ?, pin_provisorio = 1, tentativas = 0, bloqueado_ate = NULL WHERE id = ?').run(hashSecret(pin), +mm[1]);
    audit(admin.nome, 'senha_provisoria_gerada', { id: +mm[1] }, ip);
    return send(res, 200, { pin_provisorio: pin });
  }
  if (p === '/api/epis' && m === 'GET') return send(res, 200, db.prepare('SELECT * FROM epis ORDER BY ativo DESC, descricao').all());
  if (p === '/api/epis' && m === 'POST') {
    const b = await readJSON(req);
    if (!b.descricao?.trim()) return fail(res, 400, 'Informe a descrição.');
    const r = db.prepare('INSERT INTO epis (descricao, ca, validade_ca) VALUES (?,?,?)').run(b.descricao.trim(), (b.ca || 'N/A').trim(), b.validade_ca || null);
    audit(admin.nome, 'epi_criado', { id: Number(r.lastInsertRowid) }, ip);
    return send(res, 201, { id: Number(r.lastInsertRowid) });
  }
  if ((mm = /^\/api\/epis\/(\d+)$/.exec(p)) && m === 'PUT') {
    const b = await readJSON(req);
    db.prepare('UPDATE epis SET descricao = ?, ca = ?, validade_ca = ?, ativo = ? WHERE id = ?').run(String(b.descricao || '').trim(), (b.ca || 'N/A').trim(), b.validade_ca || null, b.ativo ? 1 : 0, +mm[1]);
    audit(admin.nome, 'epi_editado', { id: +mm[1] }, ip);
    return send(res, 200, { ok: true });
  }
  if (p === '/api/entregas' && m === 'GET') {
    const mes = url.searchParams.get('mes'), fid = url.searchParams.get('funcionario'), st = url.searchParams.get('status');
    const where = [], args = [];
    if (mes) { where.push("substr(e.data_entrega,1,7) = ?"); args.push(mes); }
    if (fid) { where.push('e.funcionario_id = ?'); args.push(+fid); }
    if (st) { where.push('e.status = ?'); args.push(st); }
    const rows = db.prepare(`SELECT e.id, e.data_entrega, e.status, e.assinado_em, e.unidade, f.nome,
      (SELECT group_concat(quantidade || 'x ' || descricao, ', ') FROM entrega_itens i WHERE i.entrega_id = e.id) AS itens
      FROM entregas e JOIN funcionarios f ON f.id = e.funcionario_id ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
      ORDER BY e.data_entrega DESC, f.nome`).all(...args);
    return send(res, 200, rows);
  }
  if (p === '/api/entregas' && m === 'POST') {
    const b = await readJSON(req);
    const ids = Array.isArray(b.funcionarios) ? b.funcionarios.map(Number) : [];
    const itens = Array.isArray(b.itens) ? b.itens : [];
    if (!ids.length) return fail(res, 400, 'Escolha ao menos um funcionário.');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(b.data || '')) return fail(res, 400, 'Informe a data da entrega.');
    if (!itens.length) return fail(res, 400, 'Escolha ao menos um EPI.');
    const epis = itens.map((it) => {
      const epi = db.prepare('SELECT * FROM epis WHERE id = ? AND ativo = 1').get(+it.epi_id);
      const q = Math.max(1, Math.min(999, parseInt(it.quantidade, 10) || 1));
      return epi && { descricao: epi.descricao, ca: epi.ca || 'N/A', validade_ca: epi.validade_ca, quantidade: q, motivo: MOTIVOS[it.motivo] ? it.motivo : 'R' };
    });
    if (epis.some((x) => !x)) return fail(res, 400, 'EPI inválido.');
    const vencidos = epis.filter((x) => x.validade_ca && x.validade_ca < b.data).map((x) => x.descricao);
    if (vencidos.length && !b.ignorar_ca_vencido) return fail(res, 409, `CA vencido na data da entrega: ${vencidos.join(', ')}. Atualize o CA ou confirme mesmo assim.`);
    const criadas = [];
    db.exec('BEGIN');
    try {
      for (const fid of ids) {
        const f = db.prepare('SELECT * FROM funcionarios WHERE id = ? AND ativo = 1').get(fid);
        if (!f) throw Object.assign(new Error('Funcionário inválido.'), { status: 400 });
        const r = db.prepare('INSERT INTO entregas (funcionario_id, data_entrega, unidade, entregue_por, criado_em) VALUES (?,?,?,?,?)')
          .run(fid, b.data, UNIDADES.includes(b.unidade) ? b.unidade : f.unidade, admin.nome, nowISO());
        const eid = Number(r.lastInsertRowid);
        for (const x of epis) db.prepare('INSERT INTO entrega_itens (entrega_id, descricao, ca, quantidade, motivo) VALUES (?,?,?,?,?)').run(eid, x.descricao, x.ca, x.quantidade, x.motivo);
        criadas.push(eid);
      }
      db.exec('COMMIT');
    } catch (err) { db.exec('ROLLBACK'); throw err; }
    audit(admin.nome, 'entregas_criadas', { ids: criadas }, ip);
    return send(res, 201, { criadas: criadas.length });
  }
  if ((mm = /^\/api\/entregas\/(\d+)\/cancelar$/.exec(p)) && m === 'POST') {
    const b = await readJSON(req);
    const e = db.prepare('SELECT status FROM entregas WHERE id = ?').get(+mm[1]);
    if (!e) return fail(res, 404, 'Entrega não encontrada.');
    if (e.status !== 'pendente') return fail(res, 409, 'Só é possível cancelar entregas pendentes. Entregas assinadas ficam guardadas como registro.');
    db.prepare("UPDATE entregas SET status = 'cancelada', cancelado_motivo = ? WHERE id = ?").run(String(b.motivo || '').slice(0, 300), +mm[1]);
    audit(admin.nome, 'entrega_cancelada', { id: +mm[1], motivo: b.motivo }, ip);
    return send(res, 200, { ok: true });
  }
  if (p === '/api/treinamentos' && m === 'GET') {
    return send(res, 200, db.prepare(`SELECT t.id, t.titulo, t.data, t.carga_horaria, t.instrutor, t.local, t.status,
      (SELECT COUNT(*) FROM treinamento_participantes p WHERE p.treinamento_id = t.id) AS total,
      (SELECT COUNT(*) FROM treinamento_participantes p WHERE p.treinamento_id = t.id AND p.status = 'assinado') AS assinados
      FROM treinamentos t ORDER BY t.data DESC, t.id DESC`).all());
  }
  if (p === '/api/treinamentos' && m === 'POST') {
    const b = await readJSON(req);
    const ids = Array.isArray(b.funcionarios) ? b.funcionarios.map(Number) : [];
    if (!String(b.titulo || '').trim()) return fail(res, 400, 'Informe o título do treinamento.');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(b.data || '')) return fail(res, 400, 'Informe a data do treinamento.');
    if (!ids.length) return fail(res, 400, 'Escolha ao menos um participante.');
    const ch = Number(String(b.carga_horaria || '').replace(',', '.'));
    db.exec('BEGIN');
    let tid;
    try {
      tid = Number(db.prepare('INSERT INTO treinamentos (titulo, conteudo, data, carga_horaria, instrutor, local, criado_por, criado_em) VALUES (?,?,?,?,?,?,?,?)')
        .run(String(b.titulo).trim(), String(b.conteudo || '').trim(), b.data, Number.isFinite(ch) && ch > 0 ? ch : null, String(b.instrutor || '').trim(), String(b.local || '').trim(), admin.nome, nowISO()).lastInsertRowid);
      for (const fid of ids) {
        if (!db.prepare('SELECT 1 FROM funcionarios WHERE id = ? AND ativo = 1').get(fid)) throw Object.assign(new Error('Funcionário inválido.'), { status: 400 });
        db.prepare('INSERT INTO treinamento_participantes (treinamento_id, funcionario_id) VALUES (?,?)').run(tid, fid);
      }
      db.exec('COMMIT');
    } catch (err) { db.exec('ROLLBACK'); throw err; }
    audit(admin.nome, 'treinamento_criado', { id: tid, participantes: ids.length }, ip);
    return send(res, 201, { id: tid, participantes: ids.length });
  }
  if ((mm = /^\/api\/treinamentos\/(\d+)$/.exec(p)) && m === 'GET') {
    const t = db.prepare('SELECT * FROM treinamentos WHERE id = ?').get(+mm[1]);
    if (!t) return fail(res, 404, 'Treinamento não encontrado.');
    t.participantes = db.prepare(`SELECT p.id, p.status, p.assinado_em, f.nome, f.funcao FROM treinamento_participantes p
      JOIN funcionarios f ON f.id = p.funcionario_id WHERE p.treinamento_id = ? ORDER BY f.nome`).all(t.id);
    return send(res, 200, t);
  }
  if ((mm = /^\/api\/treinamentos\/(\d+)\/cancelar$/.exec(p)) && m === 'POST') {
    const t = db.prepare('SELECT * FROM treinamentos WHERE id = ?').get(+mm[1]);
    if (!t) return fail(res, 404, 'Treinamento não encontrado.');
    if (db.prepare("SELECT 1 FROM treinamento_participantes WHERE treinamento_id = ? AND status = 'assinado'").get(t.id)) return fail(res, 409, 'Este treinamento já tem presenças assinadas e não pode ser cancelado.');
    db.prepare("UPDATE treinamentos SET status = 'cancelado' WHERE id = ?").run(t.id);
    audit(admin.nome, 'treinamento_cancelado', { id: t.id }, ip);
    return send(res, 200, { ok: true });
  }
  if (p === '/api/admin/auditoria' && m === 'GET') {
    return send(res, 200, db.prepare('SELECT * FROM auditoria ORDER BY id DESC LIMIT 300').all());
  }
  return fail(res, 404, 'Rota não encontrada.');
}

// ---------- páginas para imprimir (compartilham cabeçalho e rodapé) ----------
const PRINT_CSS = `@page{size:A4;margin:14mm 16mm 16mm}*{box-sizing:border-box}body{font-family:Arial,Helvetica,sans-serif;color:#111;font-size:10.5pt;margin:0;background:#eee}
.pg{background:#fff;max-width:210mm;margin:12px auto;padding:14mm 16mm;box-shadow:0 1px 6px #0002}
@media print{body{background:#fff}.pg{margin:0;padding:0;box-shadow:none;max-width:none}.noprint{display:none}}
header img{height:46px}h1{color:#020069;font-size:14pt;text-align:center;margin:8px 0 10px}
h2{color:#020069;font-size:11pt;border-bottom:1.5px solid #020069;padding-bottom:2px;margin:14px 0 6px}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #9aa0a6;padding:4px 6px;vertical-align:middle}
th{background:#020069;color:#fff;font-size:9pt}.lab{background:#eef0f8;color:#020069;font-weight:bold;white-space:nowrap}.c{text-align:center}
.nota{font-size:8pt;color:#5f6368;font-style:italic;margin:3px 0}.linha{border-top:1px solid #333;padding-top:3px;margin-top:4px}
.audit{margin-top:12px;border:1px solid #c7cbe0;background:#f7f8fc;padding:8px;font-size:8.5pt;display:flex;gap:10px}
.audit img{width:78px;height:78px;object-fit:cover;border:1px solid #ccc}.audit b{color:#020069}.hash{word-break:break-all;font-family:monospace;font-size:7.5pt}
footer{margin-top:14px;background:#020069;color:#fff;text-align:center;font-size:7.5pt;padding:5px;line-height:1.5}
.pend{background:#fff4e5;border:1px solid #f0b35b;padding:8px;margin-bottom:8px}.pre{white-space:pre-line}
.bar{max-width:210mm;margin:12px auto 0;display:flex;gap:8px}.bar button{font-size:15px;padding:10px 16px;border:0;border-radius:8px;background:#020069;color:#fff}`;
function paginaImpressao(titulo, corpo) {
  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(titulo)}</title><style>${PRINT_CSS}</style></head><body>
<div class="bar noprint"><button onclick="print()">Imprimir / salvar em PDF</button><button style="background:#5f6368" onclick="history.back()">Voltar</button></div>
<div class="pg"><header><img src="/logo.png" alt="HD Info"></header>${corpo}
<footer><b>${EMPRESA.nome} - CNPJ: ${EMPRESA.cnpj}</b><br>98 3199-0750 | 98 98707-5066 (WhatsApp) | administrativo@hdinfo-ma.com<br>www.hdinfoslz.com.br | Golden Shopping Calhau – São Luís/MA</footer></div></body></html>`;
}
function blocoTreino(t) {
  return `<table><tr><td class="lab">Treinamento</td><td colspan="3"><b>${esc(t.titulo)}</b></td></tr>
<tr><td class="lab">Data</td><td>${brDate(t.data)}</td><td class="lab">Carga horária</td><td>${t.carga_horaria ? String(t.carga_horaria).replace('.', ',') + ' h' : '—'}</td></tr>
<tr><td class="lab">Instrutor</td><td>${esc(t.instrutor || '—')}</td><td class="lab">Local</td><td>${esc(t.local || '—')}</td></tr></table>
${t.conteudo ? `<h2>Conteúdo programático</h2><div class="pre">${esc(t.conteudo)}</div>` : ''}`;
}
const DECL_TREINO = 'Declaro que participei do treinamento acima, recebi as orientações apresentadas e tive a oportunidade de esclarecer minhas dúvidas, comprometendo-me a aplicar o conteúdo nas minhas atividades.';
function registroTreino(req, res, pid) {
  const s = getSession(req); const r = participacaoCompleta(pid);
  if (!s || !r || (s.tipo === 'func' && r.funcionario_id !== s.id)) return send(res, 404, 'Registro não encontrado.', 'text/plain; charset=utf-8');
  const valido = r.status === 'assinado' && r.hash === crypto.createHash('sha256').update(conteudoTreinoHash(r)).digest('hex');
  const geo = r.lat != null ? `${r.lat.toFixed(5)}, ${r.lng.toFixed(5)} (±${Math.round(r.precisao || 0)} m)` : 'não autorizada pelo aparelho';
  const corpo = `<h1>REGISTRO DE PARTICIPAÇÃO EM TREINAMENTO</h1>
${r.status === 'pendente' ? '<div class="pend noprint">O colaborador ainda <b>não confirmou</b> a participação.</div>' : ''}
<table style="margin-bottom:8px"><tr><td class="lab">Empresa</td><td>${EMPRESA.nome}</td><td class="lab">CNPJ</td><td>${EMPRESA.cnpj}</td></tr>
<tr><td class="lab">Colaborador</td><td>${esc(r.nome)}</td><td class="lab">CPF</td><td>${fmtCPF(r.cpf)}</td></tr>
<tr><td class="lab">Função</td><td colspan="3">${esc(r.funcao)}</td></tr></table>
${blocoTreino(r)}
<h2>Declaração</h2><p style="text-align:justify">${DECL_TREINO}</p>
<p><b>Local e data:</b> ${EMPRESA.cidade}, ${brDate(r.data)}</p>
<div style="display:flex;gap:16px;align-items:flex-end;margin-top:10px;text-align:center;font-size:9pt">
<div style="flex:1">${r.assinatura ? `<img src="${r.assinatura}" style="max-height:70px;max-width:100%">` : '<div style="height:70px"></div>'}<div class="linha">Assinatura do colaborador (eletrônica)</div></div>
<div style="flex:1"><div style="height:70px;display:flex;align-items:flex-end;justify-content:center">${esc(r.instrutor || '')}</div><div class="linha">Instrutor / responsável</div></div></div>
${r.status === 'assinado' ? `<div class="audit"><img src="${r.foto}" alt="foto do colaborador"><div>
<b>Registro eletrônico da assinatura</b><br>Assinado em: ${brDateTime(r.assinado_em)} (horário de Fortaleza) · Acesso com CPF e senha pessoal do colaborador<br>
Localização: ${geo} · IP: ${esc(r.ip)}<br>Código de verificação (SHA-256): <span class="hash">${r.hash}</span><br>
Integridade: <b style="color:${valido ? '#137333' : '#b00020'}">${valido ? 'registro íntegro, sem alterações desde a assinatura' : 'ATENÇÃO: o registro não confere com o código'}</b></div></div>` : ''}`;
  send(res, 200, paginaImpressao(`Treinamento - ${r.nome} - ${brDate(r.data)}`, corpo), 'text/html; charset=utf-8');
}
function listaPresenca(req, res, tid) {
  const s = getSession(req);
  if (s?.tipo !== 'admin') return send(res, 404, 'Não encontrado.', 'text/plain; charset=utf-8');
  const t = db.prepare('SELECT * FROM treinamentos WHERE id = ?').get(tid);
  if (!t) return send(res, 404, 'Treinamento não encontrado.', 'text/plain; charset=utf-8');
  const ps = db.prepare(`SELECT p.*, f.nome, f.cpf, f.funcao FROM treinamento_participantes p JOIN funcionarios f ON f.id = p.funcionario_id
    WHERE p.treinamento_id = ? ORDER BY f.nome`).all(t.id);
  const linhas = ps.map((p, i) => `<tr><td class="c">${i + 1}</td><td>${esc(p.nome)}<br><small>${fmtCPF(p.cpf)} · ${esc(p.funcao)}</small></td>
<td class="c" style="height:46px">${p.assinatura ? `<img src="${p.assinatura}" style="max-height:40px;max-width:150px">` : ''}</td>
<td class="c" style="font-size:8.5pt">${p.status === 'assinado' ? brDateTime(p.assinado_em) + `<br><span class="hash">${p.hash.slice(0, 16)}…</span>` : 'pendente'}</td></tr>`).join('');
  const corpo = `<h1>LISTA DE PRESENÇA – TREINAMENTO</h1>${blocoTreino(t)}
<h2>Participantes (${ps.filter((p) => p.status === 'assinado').length} de ${ps.length} confirmados)</h2>
<table><tr><th>#</th><th>Colaborador</th><th>Assinatura</th><th>Confirmado em / código</th></tr>${linhas}</table>
<p class="nota">Cada participante confirmou no próprio celular, com CPF e senha pessoal, assinatura e foto. O registro individual de cada um, com foto, localização e código SHA-256 completo, fica no sistema.</p>
<div style="display:flex;gap:16px;margin-top:30px;text-align:center;font-size:9pt"><div style="flex:1"><div class="linha">${esc(t.instrutor || 'Instrutor')}</div></div><div style="flex:1"><div class="linha">Responsável pela empresa</div></div></div>`;
  send(res, 200, paginaImpressao(`Lista de presença - ${t.titulo}`, corpo), 'text/html; charset=utf-8');
}

// ---------- ficha (HTML para imprimir ou salvar em PDF) ----------
function ficha(req, res, id) {
  const s = getSession(req);
  const e = entregaCompleta(id);
  if (!s || !e || (s.tipo === 'func' && e.funcionario_id !== s.id)) return send(res, 404, 'Ficha não encontrada.', 'text/plain; charset=utf-8');
  const valido = e.status === 'assinada' && e.hash === crypto.createHash('sha256').update(conteudoParaHash(e)).digest('hex');
  const linhas = e.itens.map((i) => `<tr><td class="c">${brDate(e.data_entrega)}</td><td>${esc(i.descricao)}</td><td class="c">${esc(i.ca || 'N/A')}</td><td class="c">${i.quantidade}</td><td class="c">${esc(i.motivo)}</td></tr>`).join('');
  const un = UNIDADES.map((u) => `${(e.unidade || e.unidade_func) === u ? '☒' : '☐'} ${u}`).join('&nbsp;&nbsp;&nbsp;&nbsp;');
  const geo = e.lat != null ? `${e.lat.toFixed(5)}, ${e.lng.toFixed(5)} (±${Math.round(e.precisao || 0)} m)` : 'não autorizada pelo aparelho';
  const html = `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ficha EPI - ${esc(e.nome)} - ${brDate(e.data_entrega)}</title>
<style>
@page{size:A4;margin:14mm 16mm 16mm}
*{box-sizing:border-box}body{font-family:Arial,Helvetica,sans-serif;color:#111;font-size:10.5pt;margin:0;background:#eee}
.pg{background:#fff;max-width:210mm;margin:12px auto;padding:14mm 16mm;box-shadow:0 1px 6px #0002}
@media print{body{background:#fff}.pg{margin:0;padding:0;box-shadow:none;max-width:none}.noprint{display:none}}
header img{height:46px}h1{color:#020069;font-size:14pt;text-align:center;margin:8px 0 10px}
h2{color:#020069;font-size:11pt;border-bottom:1.5px solid #020069;padding-bottom:2px;margin:14px 0 6px}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #9aa0a6;padding:4px 6px;vertical-align:middle}
th{background:#020069;color:#fff;font-size:9pt}.lab{background:#eef0f8;color:#020069;font-weight:bold;white-space:nowrap}.c{text-align:center}
.nota{font-size:8pt;color:#5f6368;font-style:italic;margin:3px 0}ul{margin:4px 0 4px 18px;padding:0}li{margin:1px 0}
.ass{display:flex;gap:16px;align-items:flex-end;margin-top:10px}.ass>div{flex:1;text-align:center;font-size:9pt}
.ass img.sig{max-height:70px;max-width:100%}.linha{border-top:1px solid #333;padding-top:3px;margin-top:4px}
.audit{margin-top:12px;border:1px solid #c7cbe0;background:#f7f8fc;padding:8px;font-size:8.5pt;display:flex;gap:10px}
.audit img{width:78px;height:78px;object-fit:cover;border:1px solid #ccc}.audit b{color:#020069}.hash{word-break:break-all;font-family:monospace;font-size:7.5pt}
footer{margin-top:14px;background:#020069;color:#fff;text-align:center;font-size:7.5pt;padding:5px;line-height:1.5}
.pend{background:#fff4e5;border:1px solid #f0b35b;padding:8px;margin-bottom:8px}
.bar{max-width:210mm;margin:12px auto 0;display:flex;gap:8px}.bar button{font-size:15px;padding:10px 16px;border:0;border-radius:8px;background:#020069;color:#fff}
</style></head><body>
<div class="bar noprint"><button onclick="print()">Imprimir / salvar em PDF</button><button style="background:#5f6368" onclick="history.back()">Voltar</button></div>
<div class="pg">
<header><img src="/logo.png" alt="HD Info"></header>
<h1>FICHA INDIVIDUAL DE ENTREGA E CONTROLE DE EPIs</h1>
${e.status === 'pendente' ? '<div class="pend noprint">Esta entrega ainda <b>não foi assinada</b> pelo colaborador.</div>' : ''}
${e.status === 'cancelada' ? '<div class="pend">Entrega <b>CANCELADA</b>' + (e.cancelado_motivo ? ': ' + esc(e.cancelado_motivo) : '') + '</div>' : ''}
<table><tr><td class="lab">Empresa</td><td>${EMPRESA.nome}</td><td class="lab">CNPJ</td><td>${EMPRESA.cnpj}</td></tr>
<tr><td class="lab">Colaborador</td><td>${esc(e.nome)}</td><td class="lab">CPF</td><td>${fmtCPF(e.cpf)}</td></tr>
<tr><td class="lab">Função</td><td>${esc(e.funcao)}</td><td class="lab">Admissão</td><td>${brDate(e.admissao)}</td></tr></table>
<p style="margin:8px 0 0"><b style="color:#020069">Unidade de prestação de serviço:</b>&nbsp;&nbsp; ${un}</p>
<h2>1. Controle de entrega</h2>
<table><tr><th>Data</th><th>Descrição</th><th>Nº do CA*</th><th>Qtd.</th><th>Motivo**</th></tr>${linhas}</table>
<p class="nota">* CA – Certificado de Aprovação, quando aplicável ao equipamento ("N/A" quando o item não possui CA).<br>
** Motivo: A = admissão/primeira entrega · R = reposição periódica · D = desgaste ou dano · P = perda · V = CA vencido.</p>
<h2>2. Termo de responsabilidade</h2>
<p style="text-align:justify;margin:4px 0">Declaro que recebi gratuitamente os equipamentos e materiais de proteção acima relacionados, em condições adequadas de utilização, bem como as orientações necessárias quanto ao seu uso, conservação e descarte.</p>
<b>Comprometo-me a:</b><ul>
<li>Utilizar corretamente os equipamentos de proteção durante a execução das minhas atividades, conforme os riscos ocupacionais e as orientações da empresa.</li>
<li>Cumprir as normas de segurança, higiene e biossegurança da empresa e da unidade onde presto serviços.</li>
<li>Comunicar imediatamente ao responsável qualquer dano, irregularidade ou necessidade de substituição.</li>
<li>Realizar o descarte adequado dos materiais descartáveis, respeitando os protocolos da unidade.</li>
<li>Não reutilizar materiais de uso único.</li>
<li>Cumprir as disposições aplicáveis das Normas Regulamentadoras NR-06 e NR-32.</li></ul>
<p style="text-align:justify;margin:4px 0">Declaro estar ciente de que o descumprimento injustificado das normas de segurança poderá resultar em medidas disciplinares, conforme a legislação vigente.</p>
<p><b>Local e data:</b> ${EMPRESA.cidade}, ${brDate(e.data_entrega)}</p>
<div class="ass">
<div>${e.assinatura ? `<img class="sig" src="${e.assinatura}" alt="assinatura">` : '<div style="height:70px"></div>'}<div class="linha">Assinatura do colaborador (eletrônica)</div></div>
<div><div style="height:70px;display:flex;align-items:flex-end;justify-content:center">${esc(e.entregue_por)}</div><div class="linha">Responsável pela entrega</div></div>
</div>
${e.status === 'assinada' ? `<div class="audit"><img src="${e.foto}" alt="foto do colaborador"><div>
<b>Registro eletrônico da assinatura</b> (NR-6, item 6.5.1, alínea "d")<br>
Assinado em: ${brDateTime(e.assinado_em)} (horário de Fortaleza) · Acesso com CPF e senha pessoal do colaborador<br>
Localização: ${geo} · IP: ${esc(e.ip)}<br>Aparelho: ${esc((e.user_agent || '').slice(0, 120))}<br>
Código de verificação (SHA-256): <span class="hash">${e.hash}</span><br>
Integridade: <b style="color:${valido ? '#137333' : '#b00020'}">${valido ? 'registro íntegro, sem alterações desde a assinatura' : 'ATENÇÃO: o registro não confere com o código'}</b></div></div>` : ''}
<footer><b>${EMPRESA.nome} - CNPJ: ${EMPRESA.cnpj}</b><br>98 3199-0750 | 98 98707-5066 (WhatsApp) | administrativo@hdinfo-ma.com<br>www.hdinfoslz.com.br | Golden Shopping Calhau – São Luís/MA</footer>
</div></body></html>`;
  send(res, 200, html, 'text/html; charset=utf-8');
}

// ---------- servidor ----------
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname.startsWith('/api/')) {
      if (req.method !== 'GET' && req.headers.origin && new URL(req.headers.origin).host !== req.headers.host) return fail(res, 403, 'Origem não permitida.');
      return await api(req, res, url);
    }
    let mm;
    if ((mm = /^\/ficha\/(\d+)$/.exec(url.pathname))) return ficha(req, res, +mm[1]);
    if ((mm = /^\/treinamento\/(\d+)$/.exec(url.pathname))) return registroTreino(req, res, +mm[1]);
    if ((mm = /^\/presenca\/(\d+)$/.exec(url.pathname))) return listaPresenca(req, res, +mm[1]);
    let file = url.pathname === '/' || url.pathname === '/admin' ? '/index.html' : url.pathname;
    const full = path.normalize(path.join(PUBLIC, file));
    if (!full.startsWith(PUBLIC) || !fs.existsSync(full) || fs.statSync(full).isDirectory()) return send(res, 404, 'Não encontrado', 'text/plain; charset=utf-8');
    res.writeHead(200, { 'Content-Type': MIME[path.extname(full)] || 'application/octet-stream', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-cache' });
    fs.createReadStream(full).pipe(res);
  } catch (err) {
    if (!err.status) console.error(err);
    if (!res.headersSent) fail(res, err.status || 500, err.status ? err.message : 'Erro interno.');
  }
});
server.listen(PORT, () => console.log(`HD Info EPI rodando em http://localhost:${PORT}`));
module.exports = { server, db };

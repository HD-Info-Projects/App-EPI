// Importa funcionários (dados/funcionarios.csv) e os EPIs iniciais.
// Gera dados/senhas_provisorias.csv com a senha provisória de cada funcionário.
// Uso: node importar.js
'use strict';
process.env.PORT = process.env.PORT || '0';
process.env.IMPORTANDO = '1';
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'dados', 'epi.db');
// garante o esquema criando o banco pelo servidor e fechando em seguida
const { server } = require('./server');
server.close();
const db = new DatabaseSync(DB_PATH);
const hash = (s) => { const salt = crypto.randomBytes(16); return salt.toString('hex') + ':' + crypto.scryptSync(String(s), salt, 32).toString('hex'); };
const linhas = fs.readFileSync(path.join(__dirname, 'dados', 'funcionarios.csv'), 'utf8').trim().split(/\r?\n/).slice(1);
const saida = ['nome;cpf;senha_provisoria'];
let novos = 0;
for (const l of linhas) {
  const [nome, cpf, funcao, admissao] = l.split(';').map((x) => x.trim());
  const c = cpf.replace(/\D/g, '');
  if (db.prepare('SELECT 1 FROM funcionarios WHERE cpf = ?').get(c)) continue;
  const pin = String(crypto.randomInt(100000, 1000000));
  db.prepare('INSERT INTO funcionarios (nome, cpf, funcao, admissao, pin_hash) VALUES (?,?,?,?,?)').run(nome.toUpperCase(), c, funcao, admissao, hash(pin));
  saida.push(`${nome};${cpf};${pin}`); novos++;
}
if (!db.prepare('SELECT 1 FROM epis LIMIT 1').get()) {
  for (const d of ['Máscara descartável', 'Propé descartável', 'Touca descartável', 'Avental descartável'])
    db.prepare('INSERT INTO epis (descricao, ca) VALUES (?, ?)').run(d, 'N/A');
  console.log('EPIs iniciais cadastrados (CA = N/A; ajuste na tela EPIs se os produtos tiverem CA).');
}
if (novos) fs.writeFileSync(path.join(__dirname, 'dados', 'senhas_provisorias.csv'), saida.join('\n') + '\n', { mode: 0o600 });
console.log(`${novos} funcionário(s) importado(s).${novos ? ' Senhas em dados/senhas_provisorias.csv — entregue a cada um e depois APAGUE esse arquivo.' : ''}`);

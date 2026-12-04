# HD Info — Entrega de EPI com assinatura eletrônica

App web para registrar a entrega de EPIs. O funcionário confirma o recebimento **no próprio celular**: entra com CPF e senha pessoal, lê o termo, assina com o dedo e tira uma foto do rosto. O registro guarda data, hora, localização, IP e aparelho, além de um código SHA-256 que mostra se algo foi alterado depois. A ficha sai no modelo da HD Info, pronta para imprimir ou salvar em PDF.

O mesmo app também registra **treinamentos** (lista de presença eletrônica), com assinatura no celular do funcionário.

- Funcionário: `https://SEU-DOMINIO/`
- Administração: `https://SEU-DOMINIO/admin`

## Requisitos

- **Node.js 22.5 ou mais novo.** Nenhum pacote do npm é necessário: o app usa só o `http`, o `crypto` e o `node:sqlite`, que já vêm no Node.
- **HTTPS obrigatório.** Sem HTTPS, o celular não libera a câmera nem a localização, e o cookie de sessão não funciona.
- Um servidor ou VPS com Linux. Uma VPS pequena (1 vCPU e 1 GB de RAM) já basta.

## Colocar no ar (passo a passo)

```bash
# 1. Copiar a pasta para o servidor, por exemplo em /opt/hdinfo-epi
cd /opt/hdinfo-epi

# 2. Importar os 17 funcionários e os 4 EPIs iniciais
npm run importar
#    -> cria dados/senhas_provisorias.csv com a senha provisória de cada funcionário.
#       Entregue as senhas e APAGUE esse arquivo depois.

# 3. Iniciar o app criando o primeiro administrador (só na primeira vez)
ADMIN_NOME="Higôr Trindade" ADMIN_EMAIL="email@hdinfo-ma.com" ADMIN_SENHA="troque-esta-senha" \
TRUST_PROXY=1 PORT=3000 npm start
```

Depois do primeiro início, o administrador já está gravado no banco. As variáveis `ADMIN_*` podem sair.

### Manter rodando (systemd)

`/etc/systemd/system/hdinfo-epi.service`:

```ini
[Unit]
Description=HD Info EPI
After=network.target

[Service]
WorkingDirectory=/opt/hdinfo-epi
ExecStart=/usr/bin/node --no-warnings server.js
Environment=PORT=3000
Environment=TRUST_PROXY=1
Restart=always
User=www-data

[Install]
WantedBy=multi-user.target
```

```bash
sudo chown -R www-data /opt/hdinfo-epi/dados
sudo systemctl enable --now hdinfo-epi
```

### HTTPS com Caddy (o jeito mais simples)

Crie um subdomínio, por exemplo `epi.hdinfo-ma.com`, apontando para o IP do servidor. Depois, em `/etc/caddy/Caddyfile`:

```
epi.hdinfo-ma.com {
    reverse_proxy localhost:3000
}
```

O Caddy emite o certificado HTTPS sozinho (`sudo systemctl reload caddy`). Se usar Nginx, faça `proxy_pass http://localhost:3000;` com Certbot e repasse o cabeçalho `X-Forwarded-For`.

### Alternativa: Docker

```bash
docker build -t hdinfo-epi .
docker run -d --name epi -p 3000:3000 -v epi-dados:/data \
  -e TRUST_PROXY=1 -e ADMIN_NOME="Higôr Trindade" -e ADMIN_EMAIL="email@hdinfo-ma.com" -e ADMIN_SENHA="troque-esta-senha" \
  hdinfo-epi
docker exec epi node --no-warnings importar.js   # importa funcionários e EPIs
docker cp epi:/app/dados/senhas_provisorias.csv .
```

## Backup (importante)

Todos os registros e assinaturas ficam em **um arquivo só**: `dados/epi.db`, com os arquivos `-wal` e `-shm` ao lado. Faça cópia diária para fora do servidor:

```bash
# crontab -e   (todo dia às 23h)
0 23 * * * sqlite3 /opt/hdinfo-epi/dados/epi.db ".backup '/backup/epi-$(date +\%F).db'"
```

Se esse arquivo for perdido, os comprovantes somem junto. Guarde as cópias por pelo menos 5 anos.

## Variáveis de ambiente

| Variável | Padrão | Para quê |
|---|---|---|
| `PORT` | 3000 | Porta HTTP interna |
| `DB_PATH` | `dados/epi.db` | Onde fica o banco |
| `TRUST_PROXY` | (desligado) | Use `1` atrás de Caddy/Nginx para gravar o IP real |
| `COOKIE_SECURE` | ligado | Use `0` **só** para testar sem HTTPS no computador |
| `ADMIN_NOME`, `ADMIN_EMAIL`, `ADMIN_SENHA` | — | Criam o primeiro administrador, se ainda não existir nenhum |

## Testar no computador antes de publicar

```bash
npm run importar
COOKIE_SECURE=0 ADMIN_EMAIL=teste@hdinfo-ma.com ADMIN_SENHA=teste123 npm start
# abra http://localhost:3000/admin
```

## Como usar no dia a dia

1. **Admin → EPIs:** confira os itens e preencha o número do CA e a validade de cada um ("N/A" se o produto não tiver CA).
2. **Admin → Funcionários:** marque a unidade de cada um (HSE, Lacmar ou Natus). Para cadastrar alguém novo ou trocar uma senha esquecida, use "Nova senha": o app mostra uma senha provisória uma única vez.
3. **Admin → Nova entrega:** escolha a data, os EPIs, a quantidade e os funcionários, e clique em "Criar entregas para assinatura".
4. **Funcionário:** abre o endereço no celular, entra com CPF e senha, troca a senha provisória no primeiro acesso e assina. Só dá para assinar **a partir da data da entrega**.
5. **Admin → Treinamentos:** crie o treinamento (há modelos prontos: uso de EPIs/NR-6, biossegurança/NR-32 e integração), escolha os participantes e acompanhe as presenças. "Lista de presença" abre a lista com todas as assinaturas para imprimir ou salvar em PDF. Cada participante confirma no celular, a partir da data do treinamento, com assinatura e foto, e tem o seu registro individual.
6. **Admin → Entregas:** acompanhe quem já assinou. Clique em "ficha" para imprimir ou salvar o PDF.

Entregas assinadas não podem ser apagadas nem editadas. Só as pendentes podem ser canceladas, com motivo, e o cancelamento fica registrado em **Auditoria**.

## Segurança já incluída

- Senhas guardadas com scrypt, nunca em texto.
- Bloqueio de 15 minutos após 5 senhas erradas, e limite de tentativas por IP.
- Cookie de sessão `HttpOnly`, `Secure` e `SameSite=Strict`, com sessão de 8 horas.
- Bloqueio de requisições de outros sites (verificação de Origin).
- Código SHA-256 de cada assinatura, conferido toda vez que a ficha é aberta.
- Registro de auditoria de todas as ações.

## Pontos para a equipe avaliar

- **LGPD:** o app guarda CPF, foto do rosto e localização. Informe os funcionários sobre a finalidade (comprovar a entrega de EPI, conforme a NR-6) e restrinja o acesso ao `/admin`.
- O arquivo `dados/funcionarios.csv` tem CPFs. **Não publique esta pasta em repositório público.**
- As sessões ficam na memória: se o servidor reiniciar, todos precisam entrar de novo. Os dados não se perdem.

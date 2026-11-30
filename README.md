# Login Security Lab

Duas telas de login em Next.js sobre o mesmo banco SQLite: uma escrita com as
defesas aplicadas (`/login`) e outra vulnerável de propósito (`/login-injection`).
O objetivo é rodar o mesmo payload nas duas rotas e ver a diferença.

> **A rota `/login-injection` é insegura de propósito.** Ela existe só para
> demonstração. Não copie esse código para nenhum projeto real.

## O que está demonstrado

| Defesa | Onde | Como |
| --- | --- | --- |
| CSRF | `src/lib/csrf.ts`, `src/proxy.ts` | Token de 32 bytes em cookie `httpOnly`, replicado num campo escondido do formulário. O POST só passa se as duas cópias baterem, se `Origin`/`Sec-Fetch-Site` forem do próprio site, e o token é **trocado a cada login/logout**. |
| SQL injection (corrigida) | `src/app/api/login/route.ts` | `prepare(... WHERE username = ?)` — o input é vinculado como parâmetro, nunca concatenado. |
| SQL injection (vulnerável) | `src/app/api/login-injection/route.ts` | A query é montada por interpolação de string e a resposta devolve o SQL executado. |
| Bloqueio por tentativas | `src/lib/ratelimit.ts` | A 5ª senha errada bloqueia por 30 s; insistir dobra o castigo até o teto de 15 min (HTTP 429 com `Retry-After`). O contador só zera num login válido. |
| Anti-robô | `src/lib/captcha.ts`, `src/app/api/captcha/route.ts` | CAPTCHA em SVG gerado no servidor. A resposta fica **no banco**, não no cookie: o cliente recebe só um id aleatório, então não há MAC para quebrar offline, e cada desafio aceita no máximo 3 palpites. Sem rede externa, sem chave de API. |
| Sessão | `src/lib/session-store.ts`, `src/lib/session.ts` | Id de 256 bits em cookie `httpOnly`; expira após 30 min sem uso **e** após 8 h no total, e é trocado no login para fechar fixação de sessão. |
| Enumeração de usuários por tempo | `src/lib/password.ts` | Um usuário inexistente paga o mesmo `scrypt` que uma senha errada, através de um hash-isca. Sem isso a resposta vinha ~4× mais rápido e denunciava quais logins existem. |
| Cabeçalhos de segurança | `next.config.ts` | CSP restringindo `frame-ancestors`, `base-uri`, `form-action` e `object-src`; `X-Frame-Options`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Resource-Policy`, e HSTS apenas em produção. `/api/*`, `/login` e `/dashboard` saem com `Cache-Control: no-store`. |

Extras: senhas guardadas como `scrypt` com salt (`src/lib/password.ts`) — e só o
hash; a coluna `password_plain` foi removida, inclusive de bancos antigos, por
migração automática. Todos os POSTs de autenticação exigem
`Content-Type: application/json`, o que já barra o que um `<form>` cross-site
consegue enviar. Testes de regressão em `tests/` (`npm test`).

### O canal de tempo, em números

O jeito óbvio de escrever o passo 5 da rota `/api/login` é
`user ? verifyPassword(...) : false`. Parece inofensivo, e um comentário antigo
até afirmava que os dois casos falhavam "do mesmo jeito" — mas só um deles roda
`scrypt`. Medido contra o servidor local, com senha errada:

```
usuário existente:  48–62 ms
usuário inexistente: 11–16 ms
```

Quatro vezes de diferença é sinal suficiente para descobrir, sem nenhum erro
visível, quais usernames têm conta. Depois da correção as duas faixas se
sobrepõem (~40–55 ms), e `tests/security.test.ts` falha se alguém reintroduzir o
atalho.

## Rodando

```bash
npm install
npm run db:seed   # cria data/app.db e as contas de teste
npm run dev       # http://localhost:3000
```

Contas de teste: `alice / senha123` e `bob / hunter2`.

Rode `npm run db:seed` de novo a qualquer momento para voltar ao estado inicial —
útil para limpar um bloqueio por tentativas. O script apaga as linhas em vez de
remover `data/app.db`, então é seguro executá-lo com o servidor rodando.

## Testando os ataques

Na página **/login-injection**, use os botões de payload pronto ou digite à mão:

| Usuário | Senha | Resultado |
| --- | --- | --- |
| `' OR '1'='1' --` | qualquer coisa | Entra como o primeiro usuário da tabela, sem senha |
| `alice' --` | qualquer coisa | Entra como `alice`, sem senha |
| `'` | qualquer coisa | Quebra a query e vaza a mensagem de erro do SQLite |

A coluna comparada é o hash, não a senha: a rota vulnerável continua
injetável, mas não serve mais para entrar com a senha correta — só para o
bypass. Em `next build` (produção) a página e a API respondem 404.

Os mesmos payloads em **/login** retornam apenas "Usuário ou senha inválidos" e
ainda consomem uma das 5 tentativas.

Para ver o CSRF barrando um POST forjado, com o servidor rodando:

```bash
curl -i -X POST localhost:3000/api/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"senha123"}'
# HTTP/1.1 403 Forbidden — {"error":"Token CSRF inválido ou ausente."}
```

### Testes

```bash
npm test
```

Cobrem os módulos puros e os de armazenamento, cada arquivo com seu próprio
banco temporário (`DATABASE_PATH`): verificação de senha (incluindo a paridade
de tempo), token CSRF, origem da requisição, ciclo de vida da sessão, desafios
de CAPTCHA, escalada do bloqueio e a migração de um banco antigo. Não precisam
de servidor.

### Suíte de fumaça

Com o servidor rodando em outro terminal:

```bash
npm run db:seed
npm run smoke          # ou: BASE=http://localhost:3001 npm run smoke
```

O script exercita, via `curl`, os oito cenários: POST sem CSRF, CAPTCHA errado,
payload de injection na rota corrigida, as cinco tentativas até o bloqueio, a
tentativa bloqueada, o login válido, o acesso ao dashboard com a sessão e o
bypass na rota vulnerável. Ele resolve o CAPTCHA lendo as letras direto do SVG —
o que também mostra que um CAPTCHA renderizado como texto SVG segura robô
genérico, não um script escrito contra esta aplicação específica.

## Falhas propositais desta demo

Além da concatenação de SQL em `/login-injection`, estão aqui de propósito e
seriam inaceitáveis em produção:

- a rota vulnerável não tem bloqueio por tentativas nem CAPTCHA, então o ataque
  pode ser automatizado à vontade (por isso ela só existe fora de produção);
- a resposta da rota vulnerável devolve o SQL executado e a mensagem de erro do
  banco para o cliente;
- o bloqueio é por conta, não por cliente: um atacante ainda consegue impor
  esperas a um usuário, embora a escalada faça a primeira delas custar 30 s em
  vez de 15 min.

Fora de produção o segredo do HMAC do CAPTCHA cai num valor público, para o
projeto rodar sem configuração. Em produção (`NODE_ENV=production`) ele é
obrigatório e precisa de pelo menos 32 bytes; sem isso a aplicação recusa
assinar desafios em vez de usar a chave que todo mundo conhece.

## Stack

Next.js 16 (App Router) · TypeScript · Tailwind CSS 4 · better-sqlite3 ·
`node:crypto` para hash, HMAC e comparação em tempo constante. Nenhuma
dependência de serviço externo — roda inteiramente offline.

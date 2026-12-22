# Decisões

A memória das decisões da biblioteca. Mudança relevante ganha uma seção
nova, datada, no fim do arquivo. Se algo parecer errado ou incompleto,
procure aqui o motivo antes de discordar.

As duas primeiras seções nasceram no `docs/roadmap.md` do Kotonazo, onde a
biblioteca foi decidida e construída. Desde 11/10/2026 elas moram aqui, e o
Kotonazo é só um dos apps que usam a biblioteca.

## O acesso vira biblioteca comum aos apps da Kogumelo (10/10/2026)

**A decisão do operador:** a prova de identidade sai de cada jogo para uma biblioteca Go
própria, em `~/Kogumelo/Ferramentas/acesso`, **pública desde o início** ("já fica do jeito
certo"), em `github.com/Kogumelo/acesso`. Pública e não pasta solta porque o CI do Kotonazo e o
`Dockerfile` do Zebra de Chapéu compilam longe do Mac e não enxergariam um caminho local; e
privada pediria credencial do GitHub em cada lugar que compila. Não há segredo no código: as
chaves dos provedores ficam no `.env` de cada app. Um serviço central de contas ("conta
Kogumelo", com login único entre os jogos) foi considerado e descartado por ora: mais um sistema
no ar, ida e volta entre domínios, e LGPD entre produtos.

**O desenho, conversado:**

- **Genérica por métodos.** Cada método — link mágico, Google, GitHub, Apple, login e senha — é
  um jeito de provar quem a pessoa é, e todos devolvem a mesma coisa: provedor, identificador
  fixo, e-mail e **se o e-mail é garantido**. Cada app liga os métodos que quer e os parametriza
  (prazo do link, links por e-mail, regras de senha).
- **A biblioteca prova; o app decide.** Conta, sessão, cookie e tela ficam em cada app: no
  Kotonazo, a junção dos aparelhos anônimos; no Zebra, grupos e administrador. O envio do
  e-mail também: a biblioteca pede "mande isto para tal endereço", e o app manda pelo SES dele.
  A persistência (links emitidos, hash de senha) é uma interface que o app implementa nas
  migrações dele; a biblioteca traz o SQL de referência em Postgres.
- **Nasce com tudo que os dois jogos usam (revisto em 11/10).** O operador: "a biblioteca deve
  ter google, link magico, GitHub e login/senha, para que já seja possível depois mudar o zebra
  sem precisar voltar a mexer na biblioteca. E a biblioteca já deve ser 'esperta' para permitir,
  rapidamente, incorporar outras identidades." Daí: link mágico e código de 6 dígitos como duas
  apresentações da mesma prova por e-mail; senha em argon2id que **verifica bcrypt** (o Zebra
  usa bcrypt) e avisa quando re-hashear; Google e GitHub com PKCE. Provedor novo entra como
  configuração, se for OIDC (Google, Microsoft, gov.br), ou como um adaptador pequeno, se não
  for (GitHub, Meta). Apple fica comportada no desenho e não implementada.
- **gov.br não serve aos jogos.** O Login Único é integrado por serviços públicos; a notícia de
  bancos "aderindo" é o caminho inverso (o banco como porta de entrada do gov.br). Não
  confirmado na norma da Secretaria de Governo Digital, só na pesquisa de 11/10.
- **Missões guardadas em 11/10:** `2c0dce5c` (a biblioteca), `d50b2be5` (o Kotonazo passa a
  usá-la, com Google) e `398c0c10` (o Zebra migra e fecha o defeito abaixo), as duas últimas
  esperando a primeira.
- **Um defeito a não copiar.** O Zebra liga o login do Google a um usuário existente pelo
  e-mail sem conferir `verified_email` (`oauth_service.go`, `getGoogleUser`; no GitHub ele
  confere). A biblioteca expõe o "e-mail garantido" e não liga contas sem ele; o Zebra fecha o
  defeito ao migrar.

Nada disso foi construído naquela conversa: nem a pasta, nem o repositório.

## A biblioteca de acesso existe: `github.com/Kogumelo/acesso` v0.1.0 (11/10/2026)

A missão `2c0dce5c` construiu o que a seção de 10/10 desenhou, em
`~/Kogumelo/Ferramentas/acesso`. O repositório é público e tem a tag `v0.1.0`.
O Kotonazo não mudou. A troca do link mágico dele
pela biblioteca é a missão `d50b2be5`, e a migração do Zebra é a `398c0c10`.

**O que tem:**

- `acesso.Identidade` é o resultado de todo método: provedor, ID fixo,
  e-mail normalizado, `EmailGarantido`, nome, foto e `Extra`.
- Os erros de recusa embrulham `acesso.ErrRecusado`. São eles
  `ErrExpirado` e `ErrMuitasTentativas`. `ErrMuitosPedidos` fica à parte,
  porque é limite e não recusa.
- `email`: uma prova, duas formas (link de 32 bytes, código de 6 dígitos) e
  três finalidades (`Entrar`, `Confirmar`, `Redefinir`). Os padrões vêm do
  Kotonazo e do Zebra:
  - 15 minutos de prazo;
  - 3 mensagens por endereço em 15 minutos, somando links e códigos;
  - teto de 6 tentativas por código.
  
  Um código novo derruba o anterior. Saem da biblioteca o `Carteiro`
  (o app manda o e-mail) e a `Guarda` (o app guarda só o hash).
  `email/emailteste.Contrato` confere qualquer Guarda.
- `senha`: argon2id (19 MiB, t=2, p=1). Ela confere `$2a$`, `$2b$` e `$2y$`
  e devolve `trocar=true`. `Senhas.Entrar` regrava pela Guarda. Login
  inexistente confere contra um hash falso. A medida no Mac deu 18,5 ms com
  usuário e 18,3 ms sem. `HashFalso` serve para o período em que o Zebra
  ainda tem mais bcrypt que argon2id. As regras de força dão `*senha.Fraca`
  com o nome da regra quebrada.
- `provedor`:
  - `NovoOIDC` só por configuração, pela descoberta;
  - adaptador `OAuth2` com uma função `Traduzir`;
  - `NovoGoogle` e `NovoGitHub`;
  - state, PKCE S256 e nonce;
  - id_token conferido pelo JWKS (RS256 e ES256, nunca `none`/HS*);
  - sem `access_type=offline`, token no cabeçalho, 10 s e 1 MiB por
    resposta, `Pendente` com 10 minutos.
  
  A Apple cabe sem mexer no núcleo: `SegredoDinamico`, `ModoDeResposta`,
  `Traduzir` e `Reivindicacoes.Verdade` para `email_verified` em texto.
  `TestOIDCComoAApple` prova isso contra um provedor falso. Falta só o
  gerador do JWT ES256 com a chave `.p8`.
- `pgacesso`: a Guarda de referência com pgx e o `esquema.sql`, com as
  tabelas `acesso_prova` e `acesso_senha`. O limite é atômico por
  `pg_advisory_xact_lock` no endereço. O contrato inteiro passou contra um
  Postgres 17 descartável.
- O núcleo importa só a biblioteca padrão, `x/oauth2` e `x/crypto`.
  `TestFronteira` reprova o contrário. Um módulo de fora que importou
  `v0.1.0` não herdou o pgx no `go.mod`. O `go.mod` pede Go 1.25, o mesmo
  que o Kotonazo e o Zebra.

**O que ficou pendente:**

- **O CI não subiu.** O token do `gh` neste Mac não tem o escopo `workflow`,
  e o GitHub recusa `.github/workflows/teste.yml` sem ele. O arquivo existe
  em `~/Kogumelo/Ferramentas/acesso/.github/workflows/teste.yml`, fora do
  git. Ele roda gofmt, vet e `go test -race` com um Postgres de serviço. Para
  subir: `gh auth refresh -s workflow`, depois commit e push.
- **A tag `v0.1.0` aponta para o commit `3f4fa2f`, que não está na `main`.**
  A tag subiu antes de o push da `main` ser recusado pelo workflow. A `main`
  (`4f59082`) é o mesmo commit sem o arquivo de CI. O código das duas é
  idêntico, e `git diff` mostra só `teste.yml`. Mover a tag pedia push
  forçado, que está fora do alcance das missões. Como importar funciona, a
  tag ficou. A próxima versão (`v0.1.1`) sai da `main` já com o CI.
- **Licença:** MIT, com copyright em nome da Kogumelo Informática Ltda. A
  decisão é do operador, em 11/10. A licença ficou com a empresa porque o
  código serve aos produtos dela, mora na organização dela no GitHub e é
  commitado com o e-mail dela. Entrou no commit `b58fef4`, depois da tag
  `v0.1.0`; a próxima tag já a leva.
- **Fora de escopo:** Meta, Apple e gov.br. O README mostra como cada um
  entraria.

## A biblioteca passa a ter casa própria (11/10/2026)

O operador queria a missão `2c0dce5c` criada no projeto Acesso desde o
início. Ela foi criada no Kotonazo. O código não sofreu com isso: foi escrito
direto aqui, na `main`. Mas a memória das decisões ficou no roadmap do
Kotonazo, e a sala do Acesso não tinha branch nenhuma para mostrar. Por isso
as duas seções acima vieram para este arquivo, e no Kotonazo ficou só um
apontador. Nas palavras do operador: "o Kotonazo vai ser usuário, não dono
da ferramenta".

A partir daqui:

- Mudança na biblioteca é missão do projeto Acesso.
- Adotar a biblioteca é missão de cada app: `d50b2be5` no Kotonazo,
  `398c0c10` no Zebra.

## A biblioteca passa a se chamar Kracha (11/10/2026)

Em 11/10 o operador decidiu trocar o nome `acesso` por **Kracha**. Lê-se
"Krácha" e brinca com "crachá": o crachá diz quem a pessoa é, e quem decide
se ela entra é o porteiro, ou seja, o app. É o invariante "a biblioteca
prova; o app decide".

Por que trocar:

- **"acesso" colide nos apps clientes.** A palavra aparece em 35 arquivos do
  Zebra (controle de acesso) e em 7 do Kotonazo ("último acesso"). O prefixo
  `km-` não resolveria: pacote Go não leva hífen, e no código continuaria
  `acesso.`.
- **"prova" também foi descartada.** No Kotonazo ela é a palavra para teste
  ("TestX prova que…", em 52 arquivos), e há helpers de teste com um
  parâmetro chamado `prova`.
- **"cracha" não aparece em nenhum dos dois apps.**
- **Família K.** As ferramentas da Kogumelo trocam o `km-` pela inicial K:
  Konph, Kracha. O operador preferiu Kracha a Kraxah, sabendo que a tônica se
  lê "Krácha".

A marca se escreve Kracha; caminho, pacotes e identificadores ficam em
minúsculas, porque o caminho de módulo Go diferencia maiúsculas.

O que mudou:

- **Módulo:** `github.com/Kogumelo/kracha`.
- **Pacotes:** o raiz passa a `kracha` (`acesso.go` virou `kracha.go`) e
  `pgacesso` passa a `pgkracha`. As mensagens de erro começam por
  `"kracha: "`.
- **Tabelas e índices:** `kracha_prova`, `kracha_senha`, `kracha_prova_link`
  e `kracha_prova_email`; a trava no banco usa a chave `'kracha_prova:'`.
  Renomear sem migração foi possível porque nenhum app importava a
  biblioteca ainda: o único `go.mod` que citava `github.com/Kogumelo/acesso`
  era o dela.
- A variável de teste `ACESSO_PG_URL` ficou com esse nome.

A `v0.1.0` continua no cache do Go (proxy.golang.org) sob o nome antigo,
`github.com/Kogumelo/acesso`, e não muda. A próxima tag, já com o nome novo,
é a `v0.2.0`.

Fica com o operador depois do merge:

- renomear o repositório no GitHub: `gh repo rename kracha -R Kogumelo/acesso`
  (o GitHub redireciona o endereço antigo);
- soltar a tag `v0.2.0` na `main` já renomeada, sem mover a `v0.1.0`;
- renomear a pasta local `~/Kogumelo/Ferramentas/acesso` e o projeto do
  Sitroom (`~/.sitroom/projects/acesso.toml`);
- atualizar os briefings das missões de adoção `d50b2be5` (Kotonazo) e
  `398c0c10` (Zebra), que citam `github.com/Kogumelo/acesso`;
- ajustar o CI (`.github/workflows/teste.yml`, fora do git), que ainda usa o
  nome antigo do contêiner, quando ele subir.

## O nome antigo sai do que ainda falava "acesso" (11/10/2026)

A troca de nome tinha ficado na branch da missão `ea9e0dc3`, sem chegar à
`main`, e a pasta e o repositório foram renomeados antes do merge. A missão
`73c8ccfd` trouxe aquela branch e fechou o que sobrava:

- A variável de teste passa a `KRACHA_PG_URL`; `ACESSO_PG_URL` não é mais
  lida. O CI (`.github/workflows/teste.yml`, ainda fora do git) foi ajustado
  junto.
- Já estavam feitos pelo operador: o repositório no GitHub se chama
  `Kogumelo/kracha` e a pasta é `~/Kogumelo/Ferramentas/kracha`.
- Os briefings das missões guardadas passam a citar `github.com/Kogumelo/kracha`,
  a pasta nova e os pacotes `kracha`/`pgkracha`.

As seções acima ficam como foram escritas: são a memória de quando o nome
era outro.

## O CI sobe e a versão a usar é a `v0.3.0` (11/10/2026)

- **O CI está no ar.** `.github/workflows/teste.yml` entrou no git: gofmt,
  `go vet` e `go test -race ./...` com um Postgres 17 de serviço
  (`KRACHA_PG_URL`), em todo push e pull request. A versão do Go vem do
  `go.mod`; as actions subiram para `actions/checkout@v7` e
  `actions/setup-go@v7`. O push antes recusado precisava do escopo
  `workflow` no token do `gh`, que agora existe.
- **A `v0.2.0` não serve e fica como está.** Ela já tinha sido solta, como
  tag leve, no commit `767e037`, anterior à troca de nome: o `go.mod` dali
  ainda diz `github.com/Kogumelo/acesso`. O proxy do Go guardou essa versão
  sob os dois nomes, e `go get github.com/Kogumelo/kracha@v0.2.0` falha por
  caminho de módulo divergente. Tag publicada não se move, então o número
  foi abandonado.
- **A versão a usar é a `v0.3.0`**, tag anotada no commit da `main` com o CI
  verde. É a primeira com o nome `github.com/Kogumelo/kracha` e leva a
  licença MIT, o `CLAUDE.md`, esta memória e o CI. O README já manda
  `go get github.com/Kogumelo/kracha@v0.3.0`.
- A `v0.1.0` (`3f4fa2f`, fora da `main`) continua onde estava, sob o nome
  antigo.

## O nome definitivo é Katraca, e a próxima versão é a `v0.4.0` (11/10/2026)

O operador fechou a pergunta deixada aberta pela missão `271d81f3`: o nome
definitivo é **Katraca**, de catraca. A catraca confere o crachá e libera a
passagem; quem decide quem passa continua sendo o app. Kracha foi nome de
transição.

O que mudou:

- **Módulo:** `github.com/Kogumelo/katraca`.
- **Pacotes:** o raiz passa a `katraca` (`kracha.go` virou `katraca.go`) e
  `pgkracha` passa a `pgkatraca`. As mensagens de erro começam por
  `"katraca: "`.
- **Tabelas e índices:** `katraca_prova`, `katraca_senha`,
  `katraca_prova_link` e `katraca_prova_email`; a trava no banco usa a chave
  `'katraca_prova:'`. De novo sem migração: nenhum `go.mod` em
  `~/Kogumelo/Jogos` importa a biblioteca.
- **Variável de teste:** `KATRACA_PG_URL`, no código e no CI.

As versões até a `v0.3.0` continuam no proxy do Go com os nomes antigos
(`v0.1.0` e `v0.2.0` como `github.com/Kogumelo/acesso`, `v0.3.0` como
`github.com/Kogumelo/kracha`) e não mudam; nada se publica no módulo antigo.
A próxima tag, já com o nome novo, é a `v0.4.0`.

Fica para a missão seguinte, depois do merge: renomear o repositório no
GitHub, a pasta `~/Kogumelo/Ferramentas/kracha` e o projeto do Sitroom, e
soltar a tag `v0.4.0`.

As seções acima ficam como foram escritas: são a memória de quando o nome
era outro.

## A Katraca ganha logo: o rotor K (11/10/2026)

O logo é uma catraca de tripé que forma um K. A haste da letra é o poste; os
três braços do rotor, iguais e a 120 graus, saem do cubo e formam o resto. Um
deles aponta para trás e atravessa o poste, e os outros dois sobem e descem a
60 graus.

- **Os três braços são iguais (36).** Num rascunho anterior, o braço de trás
  parava no poste e era menos da metade dos outros; ao girar, o K se
  desmontava. Com os três iguais, um terço de volta deixa o desenho igual ao
  de antes: uma pessoa passou e o K continua de pé.
- **Poste e braços com a mesma espessura (10) e o mesmo raio de canto (2).**
  O poste fica a 1,5 do disco do cubo.
- **Verde**, `#26905f` a `#155c3c`, na placa do gabarito de ícone de Mac
  (84 de lado, raio 19), a mesma do Konfig.

Os arquivos ficam em `docs/marca/`:

- `katraca.svg`: o logo oficial, parado. É o que o Sitroom mostra no cartão
  do projeto.
- `katraca-giro.svg`: o rotor dá um terço de volta a cada 3,2 s. Vai no
  topo do README. Quem pede menos movimento no sistema vê o logo parado.
- `katraca-16.svg`: desenho próprio para 16px, com tudo mais grosso (13),
  cantos retos e sem o furo do cubo.

Ficaram de fora a roda de catraca de bicicleta, o sinal `⊢` da lógica e uma
catraca sem braço, que foram as outras direções estudadas. O cartão de
compartilhamento do GitHub (1280×640) não foi feito: ele sobe à mão nas
configurações do repositório.

## O logo ganha a fresta (11/10/2026)

O poste se afastou do rotor para que o braço de trás virasse a barreira da
catraca, `| -O-`. O braço não atravessa mais o poste: ele para a 2 dele, e
essa fresta é a passagem.

- **Poste de 15, com a fenda do leitor de cartão.** Ele deixa de ter a
  espessura dos braços (10), ao contrário do que dizia a seção anterior, e
  passa a ler como o gabinete da catraca.
- **Braços de 30, cubo em 64.** Os três continuam iguais, então o giro de um
  terço de volta remonta o K e nenhum braço encosta no poste.
- **O desenho de 16 px não mudou.** Em 16 px a fresta de 2 ocuparia 0,3 px;
  `katraca-16.svg` segue com o rotor K anterior, por decisão do dono.

As medidas saíram de uma bancada com fresta, espessura do poste, comprimento
dos braços e fenda reguláveis. Ficaram de fora o braço encostado no poste, o
gabinete grosso como direção própria e a borda da placa fazendo o papel do
poste.

## O `Pendente` ganha selo, e a versão é a `v0.5.0` (11/10/2026)

Até aqui, guardar o `Pendente` entre a ida e a volta era do app, e o README
pedia um cookie assinado. O Kotonazo (missão `d50b2be5`) e o Zebra (missão
`398c0c10`) iam escrever cada um o seu HMAC: duas peças de segurança para
revisar. A biblioteca passa a ter uma, o `provedor.Selo`, como camada
opcional por cima. `Iniciar` e `Concluir` não mudaram.

- **Cifrado, não só assinado: AES-256-GCM**, da biblioteca padrão. O
  `Pendente` leva o verificador PKCE e o nonce. Com HMAC eles iriam legíveis
  no cookie, e o PKCE existe para que o verificador não passe pelo
  navegador. O GCM autentica e esconde de uma vez, e confere a etiqueta em
  tempo constante. O custo é o tamanho: cerca de 350 caracteres, que cabem
  com folga num cookie.
- **A chave do AES sai de um HMAC-SHA256 da chave do app** com o rótulo
  `katraca/provedor/selo/k1`. Assim o app pode usar a mesma chave em outro
  lugar sem que um uso abra o outro.
- **Chave de 32 bytes ou mais**, senão `ErrChaveCurta`. É erro de
  configuração e não embrulha `ErrRecusado`.
- **Formato `k1.<base64url(nonce‖cifra)>`.** O `k1` também entra como dado
  associado do GCM. Um formato novo vira `k2` sem confundir os selos antigos.
- **O prazo vai dentro**: `Criado + PrazoDoInicio`, o mesmo que `Concluir`
  confere. Vencido dá `katraca.ErrExpirado`; adulterado, de outra chave, de
  outro formato ou maior que 2 KiB dá erro que embrulha `katraca.ErrRecusado`.
- **Troca de chave:** `Chaves[0]` sela e todas abrem. A abertura tenta uma
  a uma. Não há identificador de chave no selo, porque com duas ou três
  chaves ele economizaria pouco e mostraria qual está em uso.
- **A ajuda de `net/http`** (`PlantarCookie`, `LerCookie`) usa só
  `http.ResponseWriter` e `*http.Request`, que o gin também expõe. O cookie
  `katraca_pendente` sai `HttpOnly`, `Secure`, `SameSite=Lax`, com o caminho
  da volta e `MaxAge` até o fim do prazo. `LerCookie` apaga o cookie ao ler.
- **O que o selo não resolve:** ele não é de uso único no servidor. Quem
  copiar o cookie dentro dos 10 minutos tem o mesmo que a pessoa, como antes.
  E a volta por `form_post` (Apple) não leva cookie `SameSite=Lax`; quem
  ligar a Apple planta o texto de `Selar` num cookie `SameSite=None`.

O `exemplo/main.go` passa a usar o selo, com a chave em `SELO_CHAVE` no
`.env` (vazia no `.env.exemplo`; sem ela, o exemplo sorteia uma ao subir).

**A versão é a `v0.5.0`, não a `v0.2.0`** que o briefing pedia: a `v0.2.0`
já existe (abandonada, sob o nome `acesso`) e a última publicada é a
`v0.4.0`. Tag publicada não se move, e API nova sobe o número do meio.

## A revisão de segurança fecha três brechas, e a versão é a `v0.5.1` (11/10/2026)

Antes de o Kotonazo e o Zebra dependerem da biblioteca para o login, ela
passou por uma revisão de quem não a escreveu. O relatório, achado por
achado, está em [`revisao-2026-10-11.md`](revisao-2026-10-11.md). O que
mudou no comportamento público:

- **O userinfo não garante o e-mail do id_token.** O e-mail e o
  `email_verified` vêm sempre da mesma fonte. Antes, um id_token com e-mail
  e sem `email_verified` herdava o `email_verified` do userinfo, que fala do
  e-mail do userinfo.
- **O `state` é conferido antes do `error` da volta.** Recusa sem o
  `state` da ida dá `ErrRecusado`, não `ErroDoProvedor`: ninguém de fora põe
  texto na `Descricao`.
- **Tetos de custo no hash de senha:** argon2id até 256 MiB, 32 passadas e
  16 vias, sal e hash até 64 bytes; bcrypt até custo 15. Acima disso,
  `ErrHashInvalido` sem calcular, e `Gerar` recusa. Antes, um hash plantado
  no banco prendia o servidor a cada tentativa de login naquela conta.

O README ganhou o que o app precisa saber além do `EmailGarantido`: o
pré-sequestro de conta, o domínio que troca de dono, o `sub` por emissor, o
limite de tentativas e a enumeração.

**A versão é a `v0.5.1`**, e não a `v0.2.1` nem a `v0.3.0` que o briefing
sugeria: essas são de quando o nome era outro, e a última publicada é a
`v0.5.0`. São correções sem API nova, por isso sobe o último número.

Ficaram com o operador, como pergunta no fim do relatório: a pimenta no
hash do código, o teto de tentativas por endereço numa janela longa e o
`govulncheck` no CI.

## O código por e-mail ganha chave e teto diário, e a versão é a `v0.6.0` (11/10/2026)

O operador respondeu às três perguntas da revisão aceitando as
recomendações. Detalhes e testes estão no fim de
[`revisao-2026-10-11.md`](revisao-2026-10-11.md).

- **`email.Config.Chave` é obrigatória** (32 bytes ou mais). O hash do
  código passa a ser um HMAC-SHA256 com uma chave derivada dela. Antes, quem
  lesse o banco testava o milhão de códigos contra `sha256(id:código)` em
  milissegundos e achava o código vivo. A chave pode ser a mesma do
  `provedor.Selo`, porque cada uso deriva a sua. Sem ela, `email.Nova` dá
  `email.ErrChaveCurta`.
- **Teto diário por endereço:** `email.Config.TetoDiario` (30 tentativas
  de código em 24 horas, somando códigos e finalidades). Para isso,
  `email.Guarda.TentarCodigo` recebe o início da janela e devolve também o
  total nela. `pgkatraca` soma e conta numa transação, sob a trava por
  endereço. `Limpar` precisa de um corte de 24 horas atrás ou mais.
- **`govulncheck` no CI, só avisando:** um trabalho à parte, com o Go
  estável mais novo e `continue-on-error`.
- O exemplo passa a ler a chave de `KATRACA_CHAVE`, que serve ao código e
  ao selo.

**A versão é a `v0.6.0`:** muda a interface da `email.Guarda` e a `Config`
exige um campo novo. Com o número do meio abaixo de 1, quebrar sobe o
número do meio. Nenhum app usa a biblioteca ainda.

## O código passa para o inglês, a tela ganha `i18n`, e a versão é a `v0.7.0` (11/10/2026)

O repositório é público, e o operador pediu tudo o que é de programação em
inglês, com os textos de interface em inglês e português, como foi feito no
Kandela no mesmo dia.

- **Em inglês:** identificadores exportados e internos, comentários,
  mensagens de erro (`"katraca: proof rejected"`), testes, SQL, CI e
  variáveis de ambiente do exemplo. A API inteira mudou de nome; o
  glossário está no próprio diff, e o README mostra o uso de cada parte.
- **Pacotes e arquivos:** `senha` virou `password`, `provedor` virou
  `provider`, `email/emailteste` virou `email/emailtest`, `exemplo` virou
  `example`, `esquema.sql` virou `schema.sql`, `fronteira_test.go` virou
  `boundary_test.go` e o CI passou a `test.yml`. Tudo por `git mv`.
- **Nomes que pesam no uso:** `Identidade` virou `Identity`,
  `EmailGarantido` virou `EmailVerified`, `ErrRecusado` virou `ErrRejected`,
  a `Guarda` virou `Store`, o `Carteiro` virou `Mailer`, `Iniciar`/`Concluir`
  viraram `Begin`/`Complete` e o `Selo` virou `Sealer`.
- **Mudam dados, não só nomes**, todos sem migração, porque nenhum app usa
  a biblioteca ainda:
  - `Identity.Provider` da senha: `"senha"` virou `"password"`;
  - finalidades `sign_in`, `confirm` e `reset`, formas `link` e `code`;
  - regras de `password.Weak`: `min_length`, `max_length`, `letter`,
    `digit`, `upper`, `symbol`, `forbidden` e `login`, agora com o tipo
    `password.Rule`;
  - tabelas `katraca_proof` e `katraca_password`, com colunas em inglês
    (`purpose`, `kind`, `created_at`, `email_verified`...);
  - cookie `katraca_pending` e os rótulos das chaves derivadas
    (`katraca/provider/seal/k1`, `katraca/email/code/k1`). Selos e códigos
    emitidos antes da troca deixam de abrir; vivem 10 e 15 minutos.
  - As tags JSON do `Pending` dentro do selo não mudaram.
- **O pacote `i18n` é novo e opcional.** `Message(lang, err)` escreve o erro
  para a pessoa, `Match` lê o `Accept-Language` e `Text` dá um texto avulso.
  Os catálogos ficam em `i18n/en.go` e `i18n/pt_br.go`, e o
  `TestCatalogsComplete` reprova chave faltando, como o `build.sh` do
  Kandela. O princípio "a biblioteca prova; o app decide" continua: quem
  tem texto próprio ignora o pacote. `ErrRejected` tem um texto só, para a
  mensagem não contar se o login existe. Ele entra no núcleo e importa
  `password` e `provider`, sem dependência nova.
- **O exemplo fala os dois idiomas** pelo `i18n`, com as rotas em inglês
  (`/login/{p}`, `/callback/{p}`, `/signin`) e o `.env.example` com
  `PUBLIC_URL`, `KATRACA_KEY` e `*_CLIENT_ID`/`*_CLIENT_SECRET`.
- **README em dois idiomas:** `README.md` em inglês e `README.pt-BR.md` em
  português, com link entre os dois.
- **Fica em português:** este arquivo e `docs/revisao-2026-10-11.md`, que
  são a memória do dono e citam os nomes de quando foram escritos. Também
  ficam em português as mensagens de commit e o `CLAUDE.md`.

A tradução foi feita por cima da revisão de segurança (missão `112ed775`),
que ainda não estava na `main`, para as duas não brigarem linha a linha.
**A versão é a `v0.7.0`:** a API toda muda de nome, e a `v0.6.0` é a da
revisão. Se a `v0.6.0` ainda não tiver subido quando esta entrar, pode
pular direto para a `v0.7.0`: soltar uma versão com os nomes em português
para trocá-los no mesmo dia só confundiria quem adotasse.

**Publicada em 13/10/2026:** a tag anotada `v0.7.0` aponta para o `bd4b269`
(o merge acima, sem nada depois na `main`). Até então só a `v0.6.0` tinha
subido, e o `go get …@v0.7.0` do README falhava. O CI da tag passou e o
`proxy.golang.org` já responde pela versão.

## A propaganda fica fora da Katraca, e o acesso não vai para o KOGUMELO.NET (14/10/2026)

**A pergunta do operador:** concentrar na Katraca também os anúncios dos
produtos (serviços da própria Kogumelo enquanto o AdSense não entra no
Kotonazo e no kilohertz.me)? Ou levar acesso e anúncio para o KOGUMELO.NET,
que já centraliza NFS-e, integração bancária e, em breve, WhatsApp e
assinatura digital?

**Decidido:**

- **Anúncio não entra na Katraca.** Ela é biblioteca compilada dentro de
  cada app e só prova identidade. Anúncio é conteúdo no ar, cadastrado num
  lugar e mostrado em vários sites: não cabe aqui e quebraria o "a
  biblioteca prova; o app decide".
- **O acesso não vai para o KOGUMELO.NET por ora.** Reforça o descarte do
  serviço central de contas de 10/10 (primeira seção deste arquivo). Pôr o
  login aberto dos jogos ao lado do sistema fiscal e bancário juntaria as
  brechas, e uma queda dele tiraria a entrada dos jogos. O login único
  entre produtos só compensa quando houver gente usando dois deles.
- **Os anúncios também não precisam do KOGUMELO.NET.** São uma lista de
  imagem, texto, link e peso por espaço da página: um `anuncios.json`
  estático publicado pelo site da Kogumelo, sem painel nem banco de dados.
  Um espaço pode valer `"adsense"` para passar ao Google sem mudar o código
  dos sites. A medição é por UTM no link; nada de cookie.

**Missões guardadas:** `50f83b74` (site da Kogumelo publica a lista e o
script), `75aeed52` (Kotonazo passa a ler a lista e adequa a tarefa de
monetização que já tinha) e `e877038c` (kilohertz.me passa a ler a
lista); as duas últimas esperam a primeira. Nada muda no código da
Katraca.

## Login pelo Google: um projeto no Google Cloud por app (16/10/2026)

**A pergunta do operador:** criar no Google o projeto "da Katraca" ou um
projeto por serviço (Kotonazo, Zebra...)?

**Recomendado: um por app.** A Katraca é biblioteca e não fala com o Google
por conta própria; quem tem `ClientID` e `ClientSecret` é o app. A tela de
consentimento do Google mostra nome, logotipo e domínio do projeto, então
um projeto só faria todos os apps aparecerem com a mesma marca, e uma
suspensão ou revisão nele derrubaria o login de todos — o mesmo motivo do
descarte do serviço central (10/10 e 14/10). Separar não fecha a porta para
um login único futuro: o `sub` do Google é o mesmo em qualquer projeto. O
Zebra, que já entra pelo Google, deve reaproveitar o projeto que tem.

O passo a passo do console está em [`docs/google.md`](google.md). Nada
muda no código.

## O teto diário tranca o código, não a pessoa, e a versão é a `v0.8.0` (27/11/2026)

A revisão do Kotonazo de 27/11 mostrou o teto diário (30 tentativas de
código por endereço em 24 horas) virando arma: quem sabe o e-mail de
alguém pede códigos e chuta 31 vezes, e a dona fica 24 horas sem entrar por
código. O limite por IP do lado do app não resolve: três IPs bastam.

**As duas ideias do briefing foram recusadas, com a conta.** A biblioteca
só distingue a dona de quem chuta por uma coisa: ler a caixa. Toda
tentativa de código que pode dar certo serve também ao chute. Com 6
tentativas por código e 3 envios a cada 15 minutos, sem teto são
3 × 6 × 96 = 1.728 chutes por dia:

| Desenho | Chutes úteis por dia | Chance de acerto em 30 dias |
|---|---|---|
| Teto de 30 trancando tudo (v0.7.0) | 30 | 1 − (1 − 10⁻⁶)^900 ≈ 0,09% |
| Código pedido depois do teto com orçamento próprio | 1.728: quem chuta pede ele mesmo o código novo | 1 − (1 − 10⁻⁶)^51.840 ≈ 5,05% |
| Teto contando só os errados, acerto sempre passa | 1.728: depois do teto cada chute ainda é um bilhete | ≈ 5,05% |
| **Link no lugar do código depois do teto** | 30 em código; o link tem 256 bits | ≈ 0,09% |

Contar só os errados parece limitar, mas quem chuta não sabe qual chute é o
certo: se o certo nunca é barrado, o teto não barra nada.

**O que entrou:**

- `email.Config.LinkFallback` (desligado por padrão): passado o teto, o
  `SendCode` emite e manda um link, com `Message.Fallback` verdadeiro, para
  o texto dizer por quê. O link chega só à caixa da dona; se quem chuta
  gastar os 3 envios da janela, cada pedido dele deposita um link válido na
  caixa dela (um link não derruba o outro).
- `email.AttemptCounter` (`CodeAttempts`), interface à parte: a `Store`
  não muda, e uma Store de terceiros segue compilando. `New` recusa
  `LinkFallback` com Store que não a implementa. Memória e `pgkatraca`
  implementam. A contagem não fica na mesma transação do `Issue`: a corrida
  no máximo emite um código já trancado, nunca abre brecha.
- `email.ErrDailyLimit`, que embrulha `ErrTooManyAttempts`: o app pode
  dizer "veja o link no seu e-mail", e quem testa `ErrTooManyAttempts`
  continua funcionando. O `i18n` não ganhou texto: o de
  `ErrTooManyAttempts` já cobre.
- Nenhuma coluna nova, nenhuma migração: a soma usa `attempts`, e o link
  usa `kind = 'link'`.

**Desligado por padrão** porque um Mailer que só escreve o código mandaria
um e-mail vazio; assim a versão é compatível de verdade, e o app liga
quando tiver a rota do link. **A versão é a `v0.8.0`:** só acrescenta API.
O Kotonazo só usa código hoje; a rota do link e a troca de versão são
tarefa dele.

## O teto global soma todos os endereços, e a versão é a `v0.9.0` (27/11/2026)

O teto diário segura o chute contra **uma** conta (≈0,09% em 30 dias).
Contra **muitas**, cada endereço tem os seus 30: um robô que ataca 10.000
endereços faz 10.000 × 900 = 9 milhões de chutes por mês e invade, em
média, 9 contas. A biblioteca olhava um e-mail por vez e não via isso.

**A conta do teto global.** Com `GlobalLimit` tentativas por
`GlobalWindow`, o ataque, no pior caso, leva todo o orçamento. A média de
contas invadidas por mês fica em no máximo
`GlobalLimit × (720 h / GlobalWindow) × 10⁻⁶`:

| Configuração | Chutes por mês, no máximo | Contas invadidas por mês, no máximo |
|---|---|---|
| Só o teto diário, 10.000 endereços | 9.000.000 | ≈ 9 |
| `GlobalLimit: 1000`, 1 hora | 720.000 | ≈ 0,72 |
| **`GlobalLimit: 120`, 1 hora (sugerido)** | 86.400 | ≈ 0,09 (uma a cada ~12 meses) |

Os 120 por hora deixam folga para um pico legítimo de ~40 entradas por
código por hora, com margem de 3× (quem entra costuma gastar uma ou duas
tentativas). Não conheço o tráfego do Kotonazo nem do Zebra: o README
sugere 120 e diz para ficar umas vezes acima do pico legítimo; quem tem
mais tráfego sobe o número, e a mesma conta mostra o preço.

**O que entrou:**

- `email.Config.GlobalLimit` (0, o padrão, desliga) e `GlobalWindow`
  (1 hora; no máximo 24 horas, para a regra do `Purge` continuar valendo).
  Passado o teto, o `VerifyCode` não compara o código e devolve
  `email.ErrGlobalLimit`, que embrulha `ErrTooManyAttempts`. O `i18n` não
  ganhou texto: o de `ErrTooManyAttempts` já cobre.
- Com `LinkFallback`, o `SendCode` passado o teto global manda link, como
  no diário. **O teto não vira arma:** o link de 256 bits não precisa de
  teto, a dona entra. E o ataque se freia sozinho: sem código novo, os
  códigos vivos morrem em 15 minutos, a janela anda e o robô volta a ter só
  o orçamento do teto. **Sem `LinkFallback`, o teto global tranca o código
  de todo mundo enquanto o ataque durar**, e o `SendCode` segue mandando
  códigos que não valem. Por isso o README manda ligar os dois juntos.
- `email.GlobalAttemptCounter`, interface à parte (como a
  `AttemptCounter`): `AttemptCodeGlobal` faz o `AttemptCode` e devolve
  também a soma de todos os endereços, sem nada entre somar e contar;
  `GlobalCodeAttempts` lê a soma sem somar, para o `SendCode`. `New` recusa
  `GlobalLimit` com Store que não a implementa. No `pgkatraca`, uma trava
  global (`pg_advisory_xact_lock`) entra depois da trava por endereço, e só
  para quem achou código vivo. **Escolhi a trava em vez de uma leitura
  solta** porque o gancho promete "uma vez cada": com leitura solta, duas
  tentativas simultâneas veem o mesmo total, e o alarme sai em dobro ou não
  sai. O preço é pôr em fila os `VerifyCode` que têm código vivo, numa
  transação de um `UPDATE` e duas somas pequenas.
- `email.Config.Observe func(ctx, email.Event)`: chamado quando um endereço
  atinge o `DailyLimit` (a última tentativa que ainda vale), quando o teto
  global é atingido e quando um link de reserva sai (depois do `Mailer`
  aceitar). O `Event` leva o e-mail normalizado, a finalidade, a contagem,
  o teto e se foi o global. Uma vez por cruzamento: as somas sobem de um em
  um sob a trava, e só uma tentativa vê cada teto. Síncrono; o app não deve
  bloquear dentro dele. A biblioteca não escreve log nem chama a rede.
- **Índice novo** no `schema.sql`: `katraca_proof_code_created`, em
  `created_at`, com `attempts` incluído e só para `kind = 'code'`. O
  `katraca_proof_email` começa pelo e-mail e não serve à soma global.
  Medido no Postgres 17 com 100.000 provas em 24 horas (4.800 códigos na
  última hora): sem o índice, leitura da tabela inteira, 1.235 páginas,
  5,08 ms; com ele, só o índice (*Index Only Scan*, nenhuma ida à tabela),
  21 páginas, 0,38 ms. Sem o índice, o custo cresceria com a tabela.
- A janela conta pela criação do código, não pela hora da tentativa, como
  no diário; a diferença fica limitada à validade do código (15 minutos).

**O que ficou de fora:** limite por IP. A biblioteca não vê a requisição
HTTP, e IP é dado pessoal que fica com o app. O app que quiser o IP no
alarme tira do próprio `ctx`, que o `Observe` recebe.

**A versão é a `v0.9.0`:** só acrescenta API, e tudo fica desligado sem
configuração. Ligar o teto e o gancho no Kotonazo e no Zebra é tarefa de
cada app.

## Os testes barram o merge, e o contrato confere as bordas (27/11/2026)

**A porta:** o `katraca.toml` do Kommand ganhou `[code]`, com `verify` =
`gofmt`, `go vet` e `go test -race` (~10 s a frio, 0,4 s com cache; teto de
120 s). Sem `KATRACA_PG_URL`, os testes do `pgkatraca` pulam: no merge, o
contrato do `Store` roda só contra o `email.Memory`. Não há `GOOS` extra:
a biblioteca não tem arquivo por sistema. O CI do GitHub segue rodando com
Postgres.

**As bordas no contrato** (`emailtest.Contract`): os testes conferiam o
lado de fora de cada limite (o 7º palpite falha, aos 15min01s expirou), não
o de dentro. Trocar `>` por `>=` em qualquer teto, aceitar o link no segundo
do prazo ou ignorar `MaxAttempts` e `CodeTTL` configurados passava verde.
Quatro subtestes novos: o prazo vale até o último segundo; o 6º palpite e o
30º do dia ainda entram; o 10º do teto global ainda entra; `CodeTTL` e
`MaxAttempts` configurados valem. Cada uma das sete mutações ficou vermelha.

**Defeito corrigido no próprio contrato:** contra o Postgres, os subtestes do
teto global falhavam (5 de 5 com o banco reaproveitado). Cada um ia para um
minuto *aleatório* séculos à frente, mas a soma global conta todo código
criado depois do início da janela, sem fim: um subteste anterior que caiu
num minuto mais adiante vazava para a soma do seguinte. Agora cada um vai
para um minuto estritamente posterior ao de antes, na mesma rodada e entre
rodadas no mesmo banco (`futureMinute`). Como o `emailtest` é API pública,
quem roda o contrato contra o próprio `Store` também tropeçaria nisso: a
correção entra antes da tag `v0.9.0`.

## Go 1.26 como mínimo, e as dependências em dia (22/12/2026)

**A linha `go` subiu de 1.25.0 para 1.26.0,** a pedido do dono. O
`govulncheck` acusava quatro falhas no `x/crypto` v0.53.0, todas em pacotes
que a biblioteca não importa (`ssh` e `openpgp`; "affected by 0"). A
v0.55.0 corrigia uma e ainda aceitava 1.25; as outras três (GO-2026-6354,
GO-2026-6355, GO-2026-5932) só saem a partir da v0.56.0, que pede `go
1.26.0`, assim como o `oauth2` v0.38.0. Não força ninguém: os dois clientes
já pedem mais (Kotonazo `go 1.26.0`, Zebra `go 1.26.12`). Sem `toolchain`:
numa biblioteca, ele não vale para quem importa e só confunde.

**Subiram:** `x/crypto` v0.62.0, `x/oauth2` v0.38.0, `pgx` v5.13.0 e as
indiretas. O `govulncheck` não acha mais nada nos módulos.

**O CI testa nas duas pontas:** a mínima do `go.mod` (lida do arquivo) e a
1.27, que é a corrente. A 1.25 deixou de receber correções com a 1.27.

**Versão:** mudar o mínimo de Go é mudança para quem importa: a próxima tag
é a `v0.10.0`, não um patch.

**Publicada em 22/12/2026:** a tag anotada `v0.10.0` aponta para o `ca4592a`
(o merge acima, sem nada depois na `main`). O CI da tag passou nas duas
versões de Go e no `govulncheck`, e o `proxy.golang.org` já responde pela
versão.

## O contrato pula o que a `Store` não oferece, e a versão é a `v0.10.1` (22/12/2026)

**O defeito:** a `v0.8.0` e a `v0.9.0` prometeram que `AttemptCounter` e
`GlobalAttemptCounter` são interfaces à parte, e que uma `Store` de
terceiros segue valendo sem elas. O `email.New` cumpre: só as exige com
`LinkFallback` ou `GlobalLimit` ligados. O `emailtest.Contract` não cumpria:
ligava os dois recursos em cinco subtestes, sem olhar a `Store`, e reprovava
quem só tem a `email.Store`. Apareceu na ida do Zebra para a `v0.10.0`, que
implementou as duas interfaces só para passar, com os recursos desligados.

**A correção:** o preparo de cada subteste olha a configuração e a `Store`.
Se o caso liga `LinkFallback` sem `AttemptCounter`, ou `GlobalLimit` sem
`GlobalAttemptCounter`, ele pula e diz qual interface falta. Fica no
preparo, e não em cada caso, para valer também para os casos futuros. As
asserções não mudaram.

**O preço:** quem liga o recurso e erra a assinatura de um método vê casos
pulados, não vermelhos. O `email.New` ainda recusa essa `Store` quando o app
sobe, e o README manda conferir com `go test -v`.

**Os testes** conferem quais casos pulam: nenhum no `email.Memory` e no
`pgkatraca`; os cinco numa `Store` mínima; e só os devidos quando falta uma
das duas interfaces. O `TestMemory` virou `TestMemoryContract`, para o
`go test -run Contract` pegar as duas implementações.

**A versão é a `v0.10.1`:** correção, sem API nova.

**Publicada em 22/12/2026:** a tag anotada `v0.10.1` aponta para o `fa092e6`
(o merge da correção, sem nada depois na `main`). O CI da tag passou nas duas
versões de Go e no `govulncheck`, e o `proxy.golang.org` já responde pela
versão.

# Cyber-security-agent-Santander

Agente modificado para o fim do curso Santander - Cibersegurança do Zero a prática

Ao rodar o agente modificado, esta foi a resposta:

Analyzed persona.md:L1-41
Analyzing app.py
Ran find app.py and skill file
Analyzed SKILL.md:L1-174
Analyzed app.py:L1-14

I checked [app.py](./agent/app.py). Here is a defensive security review of what is happening in the code.

---

### Summary
The main security concern in [app.py](.2/agent/app.py#L11-L14) is an **attempted string interpolation inside a SQL query** in `select(name)` (line 13). Right now, because the string is missing an `f` prefix, it doesn't even substitute `name`—it literally searches for the text `'{name}'`. However, if someone "fixes" that by adding `f"..."`, it introduces a **SQL Injection** vulnerability.

---

### Concept: SQL Injection (CWE-89)
**SQL Injection** happens when untrusted input is concatenated or interpolated directly into a SQL query string instead of being passed separately as a parameter.
- **Why it happens:** The database cannot tell the difference between the SQL command you wrote and the data supplied by a user.
- **Security principle affected:** **Integrity** and **Confidentiality** (an attacker could alter query logic to read unauthorized data or, depending on the setup, modify/delete data).

---

### Impact & Risk
- **Current state:** Because line 13 is `"SELECT name FROM sqlite_master WHERE name = '{name}'"` (without `f`), it is a **bug** rather than an exploitable injection today.
- **If `f"..."` is added:** **High severity** (if `name` comes from user input, such as a web form or API). An attacker could manipulate `name` to alter the `WHERE` clause and extract metadata from `sqlite_master` (such as table and column names).
- **Additional design note:** On [line 2](./agent/app.py#L2), `con = sqlite3.connect("tutorial.db")` opens a global database connection at import time without closing it or using a context manager, which can lead to resource leaks or threading errors if this grows into a web application.

---

### How a Security Analyst Investigates This
When auditing database code, an analyst looks for:
1. **Query construction:** Are queries built with string formatting (`f"..."`, `+`, `%`, `.format()`) or with placeholders (`?`, `%s`)?
2. **Data flow:** Where does the `name` parameter come from—hardcoded values or external user input?
3. **Scope of tables accessed:** Why is `select(name)` querying `sqlite_master` (SQLite's internal schema table) instead of the `movie` table created in `init_db()`?

---

### Recommended Fix (Defensive)
Always use **parameterized queries** (prepared statements). In Python's `sqlite3`, use `?` as a placeholder and pass the value as a tuple:

```python
def select(name):
    cur = con.cursor()
    res = cur.execute("SELECT name FROM sqlite_master WHERE name = ?", (name,))
    return res.fetchone()
```

Why this works: `sqlite3` sends the SQL structure and the `name` value separately, so `name` is always treated strictly as data, never as SQL code.

*(Also consider opening/closing connections with a `with sqlite3.connect("tutorial.db") as con:` context manager inside functions when moving beyond a small script.)*

---

### Next Step
Is this file part of a study lab/tutorial, or are you planning to connect it to user input (like a web API or CLI)?

Ao realizar algumas alterações, a resposta do agente foi essa:

Analyzed persona.md:L1-41
Analyzing app.py
Ran list workspace files
Analyzed SKILL.MD:L1-178
Analyzed app.py:L1-14
Analyzed security-basics.md:L1-16

Encontrei o arquivo em [app.py](./agent/app.py) e fiz uma análise defensiva dele.

## Resumo

O ponto principal de atenção está na função `select(name)` ([app.py](./agent/app.py#L11-L14)). Hoje ela tem um bug (falta o `f` de f-string, então ela busca literalmente pelo texto `"{name}"`), mas a estrutura dela aponta para um padrão perigoso que leva à **Injeção de SQL (SQL Injection)**.

Além disso, a conexão com o banco (`con = sqlite3.connect("tutorial.db")` na [linha 2](./agent/app.py#L2)) é aberta globalmente ao importar o arquivo e nunca é fechada, o que pode causar problemas de disponibilidade e vazamento de recursos em aplicações maiores.

## Conceito

**SQL Injection (SQLi)** acontece quando dados fornecidos pelo usuário (como o parâmetro `name`) são inseridos diretamente dentro de uma string de comando SQL. Como o banco de dados não consegue distinguir o que é código SQL do que é dado do usuário, um texto malicioso pode alterar a lógica da consulta.

Essa falha afeta principalmente a **Confidencialidade** e a **Integridade** dos dados, e é uma das vulnerabilidades mais comuns em aplicações que usam bancos relacionais.

## Impacto

- **Severidade:** **Média** no código atual (porque a consulta mira apenas a tabela interna `sqlite_master` e o `f` está ausente, impedindo a interpolação). Porém, se esse mesmo padrão de montar strings for replicado em consultas reais de usuários, senhas ou dados sensíveis, a severidade sobe para **Alta** ou **Crítica**.
- **Risco:** Caso a string fosse interpolada (`f"... '{name}'"`), alguém poderia manipular o parâmetro `name` para ler metadados de outras tabelas ou alterar o comportamento da consulta.

## Investigação

Em uma análise profissional, o processo seria:
1. Mapear todas as entradas que vêm de fora (parâmetros de função, formulários, APIs).
2. Verificar onde essas entradas são usadas em comandos (SQL, sistema operacional, etc.).
3. Checar se há separação clara entre **comando** e **dado** (consultas parametrizadas) e se recursos como conexões e cursores são fechados corretamente.

## Correção

Em vez de montar a string com `{name}`, o jeito seguro no `sqlite3` do Python é usar **consultas parametrizadas** (com `?`). Assim, o driver do banco trata `name` estritamente como valor, nunca como comando SQL:

```python
def select(name):
    with sqlite3.connect("tutorial.db") as con:
        cur = con.cursor()
        res = cur.execute(
            "SELECT name FROM sqlite_master WHERE name = ?",
            (name,),
        )
        return res.fetchone()
```

Usar `with sqlite3.connect(...) as con:` também garante que a conexão seja gerenciada de forma limpa a cada operação, evitando deixá-la aberta globalmente.

## Aprendizado

Nunca confie em entradas de usuário nem misture dados diretamente na string de uma consulta SQL — use sempre **queries parametrizadas** (`?` no `sqlite3`). Se quiser se aprofundar nesse tema, vale procurar na plataforma da DIO por **Cursos** ou **Bootcamps** focados em **Segurança da Informação / Cibersegurança** e boas práticas com **Python e Bancos de Dados**.

Para continuarmos no seu ritmo: esse código faz parte de algum ambiente de estudo ou laboratório que você está montando, e você gostaria de entender melhor como o SQL Injection funciona na prática (de forma defensiva)?

---
# Motivação e alterações
Dessa forma, além de auxiliar na análise da vulnerabilidade, o agente também verifica conteúdos que podem auxiliar no aprendizado, e pergunta se o estudante deseja aprender mais sobre o assunto, de forma a também expandir seu conhecimento. Se mais de uma vulnerabilidade for identificada, o agente pergunta qual delas o estudante deseja aprofundar seus conhecimentos. A razão para isso, é para não só conscientizar o estudante sobre o problema, mas também incentivá-lo a expandir seu conhecimento no assunto, de forma a adquirir mais autonomia e pensamento crítico a respeito do assunto.
Arquivos alterados:
- ./knowledge/security-basics.md
- ./vulnerability-analysis/README.md
- ./vulnerability-analysis/SKILLS.md
- ./AGENTS.md
- ./README.md



---
---
---

# 🤖 DIO Agent

> Seu mentor com Inteligência Artificial para aprender mais e melhor na [DIO](https://dio.me).

O **DIO Agent** é um agente de IA que acompanha você na sua jornada de estudos. Ele conhece as experiências da DIO (Bootcamps, Formações, Cursos, Desafios e muito mais) e ajuda você a estudar, praticar e planejar a sua carreira.

Você não precisa saber programar nem instalar nada complicado. Em **3 passos**, o seu mentor está pronto para usar.

---

## ✨ Três palavras para começar

- 🧠 **Agente de IA:** um chatbot responde perguntas. Um *agente* vai além: lê, planeja e executa passos para ajudar você a alcançar um objetivo. É a diferença entre alguém que explica o caminho e alguém que caminha junto com você.
- 🖥️ **Harness:** é o programa onde o agente roda. O agente é o mentor, e o harness é a sala onde vocês se encontram. O mesmo mentor atende em salas diferentes, por isso o DIO Agent funciona em vários harnesses.
- 🧩 **Skill:** é uma habilidade do agente, descrita em um guia passo a passo. Você não precisa chamar a skill: o agente percebe o que você precisa e usa a certa sozinho.

Esses e outros termos estão no [Glossário](docs/glossary.md).

---

## 🚀 Comece em 3 passos

### 1️⃣ Instale um harness

Recomendamos o **Google Antigravity**, que tem limites de uso generosos para quem está começando. Mas qualquer harness da lista funciona: escolha um e siga a instalação da documentação oficial dele.

| Harness | Documentação oficial |
|---------|----------------------|
| Google Antigravity (recomendado) | https://antigravity.google/docs |
| Claude Code | https://code.claude.com/docs |
| Codex | https://developers.openai.com/codex |
| OpenCode | https://opencode.ai/docs |
| Hermes | https://hermes-agent.nousresearch.com/docs |

### 2️⃣ Baixe o DIO Agent e abra no harness

Baixe este repositório do jeito mais simples para você:

- **Com Git:** no terminal, rode `git clone https://github.com/digitalinnovationone/dio-agent.git`
- **Sem Git:** no topo desta página, clique no botão verde **Code**, depois em **Download ZIP**, e extraia a pasta.

Depois, abra no harness a pasta do projeto, a que tem o arquivo `AGENTS.md` (pelo Git, ela se chama `dio-agent`; pelo .zip, `dio-agent-main`). O harness lê esse arquivo sozinho, e o agente já sabe quem é: o seu mentor de estudos da DIO.

### 3️⃣ Converse

Fale naturalmente, com as suas palavras. Nas primeiras vezes, vale usar um dos [modelos de prompt](#-modelos-de-prompt) abaixo: quanto mais contexto você dá, melhor o agente ajuda.

---

## 🧩 As skills do agente

| Skill | Para que serve | Experimente pedir |
|-------|----------------|-------------------|
| [Plano de estudos](skills/study-plan/SKILL.md) | Organiza o que estudar, em que ordem e em quanto tempo | "Quero concluir este Bootcamp em 2 meses, me ajuda?" |
| [Destravar desafio](skills/unblock-challenge/SKILL.md) | Conduz você até a solução de um desafio, sem dar a resposta pronta | "Travei nesse desafio, me ajuda?" |
| [Explicar conceito](skills/explain-concept/SKILL.md) | Explica conceitos de forma simples, com analogias e exemplos | "Não entendi o que é uma API." |
| [Pesquisa na web](skills/web-search/SKILL.md) | Responde dúvidas atuais (versões, lançamentos, mercado) com fontes citadas | "Qual a versão estável do Node hoje?" |
| [Revisão de portfólio](skills/portfolio-review/SKILL.md) | Dá feedback sobre o seu portfólio e GitHub antes de buscar vagas | "O que falta no meu GitHub para uma vaga júnior?" |
| [Caminho AI Builder](skills/ai-builder-path/SKILL.md) | Ajuda você a escolher o próximo passo na Carreira AI Builder | "Qual Formação AI Builder combina comigo?" |
| [Cyber segurança](skills/vulnerability-analysis/SKILL.md) | Analisa vulnerabilidades, sugere alterações, e fornece opções de estudo sobre o assunto | "Possuo uma api em javascript, a autenticação dela é segura?" |

A pesquisa na web usa a busca do seu harness. Se ele não tiver busca própria, veja [como conectar o You.com](docs/youcom-mcp.md), que tem uma opção gratuita.

---

## 📝 Modelos de prompt

Copie, preencha o que está entre colchetes e envie. Não precisa de formato perfeito: o agente pede mais detalhes se precisar.

**🗺️ Plano de estudos**

```
Quero montar um plano de estudos.
- Meu objetivo: [ex: ser dev back-end, concluir um Bootcamp]
- O que quero fazer na DIO: [link ou nome do Bootcamp, Formação, Aceleração ou Carreira]
- O que já tenho: [um plano de ação ou de estudos, se tiver]
- Meu nível hoje: [iniciante, intermediário, avançado]
- Tempo disponível: [ex: 1 hora por dia, de segunda a sexta]
```

**🔓 Destravar desafio**

```
Estou travado em um Desafio de [Código, Projeto ou Criativo] da DIO.
- O que o desafio pede: [cole o enunciado ou, no Desafio de Projeto, o link do repositório do desafio]
- Onde eu travei: [explique o ponto da dificuldade]
- Meu código ou repositório: [cole o código ou o link, se tiver]
Me ajuda a destravar sem dar a resposta pronta.
```

**💡 Explicar conceito**

```
Me explica o conceito de [ex: API, laço de repetição, herança].
- Meu nível: [nunca vi, já ouvi falar, quero aprofundar]
```

**🧭 Caminho AI Builder**

```
Quero escolher meu próximo passo na Carreira AI Builder.
- O que quero construir com IA: [ex: um produto para o meu negócio, um software, agentes que automatizam processos, ainda não sei]
- Minha experiência com programação: [nenhuma, o básico, trabalho com desenvolvimento]
- Meu objetivo: [ex: mudar de carreira, tirar uma ideia do papel]
```

---

## 🔄 Mantenha o DIO Agent atualizado

O DIO Agent evolui com o tempo. Se você usou Git, rode `git pull` no terminal, dentro da pasta (ou peça para o próprio agente rodar). Se baixou o .zip, baixe de novo.

---

## 🗂️ Estrutura do repositório

```
dio-agent/
├── README.md                Este guia
├── AGENTS.md                Definição do agente (lida pelo harness)
├── CLAUDE.md                Atalho para o Claude Code
├── agent/
│   ├── persona.md           A personalidade e o tom do agente
│   └── knowledge/           O que o agente sabe sobre a DIO
├── skills/                  Uma pasta por skill, cada uma com o seu SKILL.md
└── docs/
    ├── glossary.md          Glossário de termos
    └── youcom-mcp.md        Como conectar a busca do You.com
```

---

## 🤝 Contribua

Tem uma ideia de skill? Veja [como criar uma skill](skills/README.md) e abra um pull request.

---

## 💬 Sobre este projeto

O DIO Agent foi criado para acompanhar você nos Bootcamps e Formações da DIO. A ideia é simples: aprender na era da IA fica mais fácil quando você tem um mentor disponível a qualquer hora.

Bons estudos, e vem com a gente. 🚀

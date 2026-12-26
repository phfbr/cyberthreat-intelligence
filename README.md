# CyberThreat Intelligence | Global Security Analytics

### Inteligência analítica aplicada à cibersegurança

Projeto de Engenharia de Dados e Business Intelligence desenvolvido para transformar registros públicos de vulnerabilidades em informações estruturadas, indicadores de risco e visualizações interativas.

A solução integra **Python, modelagem dimensional e Power BI**, utilizando dados oficiais do **National Vulnerability Database (NVD)**, mantido pelo NIST.

O objetivo é explorar padrões de vulnerabilidades divulgadas, classificações de severidade, fabricantes e produtos associados, fraquezas de segurança (CWE) e comportamento temporal dos registros.

---

## O que os dados mostram

Recorte: **uma semana**, de 1º a 7 de outubro de 2026. Os números descrevem esses sete dias e não indicam tendência.

1. **Quase metade das falhas é grave.** Das 2.743 CVEs publicadas, 1.337 (48,7%) têm severidade alta ou crítica: 1.039 altas e 298 críticas. Outras 174 ainda não tinham pontuação CVSS.
2. **Poucos tipos de falha se repetem muito.** Cinco classificações CWE, entre 251, aparecem em 836 CVEs, 33% das 2.516 classificadas. As mais comuns são XSS (CWE-79, 302 CVEs), falta de autorização (CWE-862, 190) e injeção de SQL (CWE-89, 135).
3. **A mais comum não é a que mais gera falha crítica.** Entre as críticas, a primeira é falta de autenticação em função crítica (CWE-306, 22 CVEs), seguida de injeção de SQL e injeção de código (CWE-89 e CWE-94, 20 cada).
4. **A publicação é irregular.** O dia 6 concentrou 1.018 CVEs, 37% da semana. Isso mostra quando os registros foram publicados, não quando as falhas surgiram.
5. **O ranking de fabricantes cobre só um quarto da base.** Apenas 715 CVEs (26%) tinham fabricante e produto informados. Nesse grupo, o Google aparece em 285, mas isso não permite dizer que é o fabricante mais vulnerável.

**O que isso sugere:** com metade das falhas em nível alto ou crítico, a severidade sozinha não basta para decidir o que corrigir primeiro. Seria preciso cruzar com exploração conhecida (como o catálogo KEV da CISA) e com os sistemas que a empresa usa. Este projeto não faz esse cruzamento.

---

## Visão geral

A crescente quantidade de vulnerabilidades divulgadas exige processos confiáveis de coleta, tratamento e análise de dados.

O CyberThreat Intelligence foi desenvolvido para demonstrar como técnicas de Engenharia de Dados e Analytics podem apoiar a exploração dessas informações, transformando registros técnicos em indicadores acessíveis.

O projeto contempla:

- Coleta automatizada de dados públicos por API.
- Validação da integridade e qualidade dos registros.
- Tratamento e padronização dos dados com Python.
- Arquitetura de dados em camadas Bronze, Silver e Gold.
- Modelagem dimensional para análises no Power BI.
- Construção de indicadores e medidas DAX.
- Dashboard interativo com seis páginas analíticas.

## Base de dados

**Fonte principal:** NIST National Vulnerability Database (NVD)

**API:** CVE API 2.0

**Período analisado:** 1º a 7 de outubro de 2026, considerando a data de publicação dos registros.

**Escopo:** vulnerabilidades publicadas no período selecionado, conforme os registros disponibilizados pela NVD.

### Indicadores da base analisada

| Indicador | Resultado |
|---|---:|
| CVEs distintas | 2.743 |
| CVEs com pontuação CVSS | 2.569 |
| CVEs sem pontuação CVSS | 174 |
| CVEs classificadas como críticas | 298 |
| CVEs classificadas como altas | 1.039 |
| CVEs com classificação CWE | 2.516 |
| Fabricantes identificados | 45 |
| Produtos identificados | 1.009 |

Os indicadores refletem o conjunto de dados e as regras de transformação adotadas neste projeto. Não representam a totalidade das vulnerabilidades existentes.

## Arquitetura de dados

O pipeline utiliza uma organização em três camadas:

**Bronze — Dados brutos**

Armazenamento dos registros originalmente obtidos da API NVD, preservando a estrutura de origem e permitindo rastreabilidade e auditoria.

**Silver — Dados tratados**

Padronização, limpeza, validação e organização dos atributos necessários às análises, incluindo datas, classificações, pontuações e associações.

**Gold — Modelo analítico**

Preparação de tabelas fato, dimensões e tabelas ponte para consumo no Power BI, com foco em integridade referencial, granularidade e consistência dos indicadores.

## Tecnologias utilizadas

| Tecnologia | Aplicação |
|---|---|
| Python | Coleta, auditoria, tratamento e validação |
| Pandas | Manipulação e transformação de dados |
| API REST | Integração com a NVD |
| Power BI | Modelagem e visualização analítica |
| DAX | Construção de medidas e indicadores |
| Git e GitHub | Versionamento, documentação e publicação |

## Dashboard analítico

O dashboard foi organizado em seis páginas:

**01 — Visão Geral**

Indicadores consolidados e panorama das vulnerabilidades registradas no período.

**02 — Vulnerabilidades**

Exploração dos registros CVE e seus principais atributos.

**03 — Severidade e Risco**

Distribuição das classificações CVSS, pontuações e indicadores de severidade.

**04 — Fabricantes e Produtos**

Análise dos fabricantes e produtos identificados nas referências estruturadas da NVD.

**05 — Classificações CWE**

Exploração das categorias de fraquezas de segurança associadas às vulnerabilidades.

**06 — Análise Temporal**

Evolução diária das publicações, distribuição por status NVD e identificação de concentrações temporais.

### Visualização do dashboard

#### 01 — Visão Geral
![Visão Geral](docs/images/01-visao-geral.png)

#### 02 — Vulnerabilidades
![Vulnerabilidades](docs/images/02-vulnerabilidades.png)

#### 03 — Severidade e Risco
![Severidade e Risco](docs/images/03-severidade-risco.png)

#### 04 — Fabricantes e Produtos
![Fabricantes e Produtos](docs/images/04-fabricantes-produtos.png)

#### 05 — Classificações CWE
![Classificações CWE](docs/images/05-classificacoes-cwe.png)

#### 06 — Análise Temporal
![Análise Temporal](docs/images/06-analise-temporal.png)

## Como executar

Requisitos: Python 3 e acesso à internet para consultar a API da NVD.

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows (PowerShell: .\.venv\Scripts\Activate.ps1)
pip install -r requirements.txt
```

Os scripts da pasta `scripts/` são numerados e documentam o pipeline na ordem em que foi construído: testes da API e coleta (`01` a `20`), auditorias da fonte (`21` a `37`), camada Silver (`38` a `46`) e camada Gold (`47` a `67`). Os scripts de auditoria e validação conferem o resultado de cada etapa.

As pastas `data/bronze/`, `data/silver/` e `data/gold/` não são versionadas. Para reproduzir o projeto, execute a coleta e as etapas seguintes a partir da raiz do repositório, pois os caminhos são relativos a ela. A coleta depende da disponibilidade da API da NVD e retorna os registros do momento da consulta.

O dashboard está no arquivo `powerbi/CyberThreat Intelligence - Global Security Analytics.pbix`, que abre no Power BI Desktop.

## Qualidade e validação dos dados

O projeto inclui procedimentos de auditoria para verificar:

- Integridade da coleta paginada.
- Unicidade dos identificadores CVE.
- Consistência estrutural dos registros.
- Disponibilidade e classificação das métricas CVSS.
- Ausência de associações duplicadas nas tabelas ponte.
- Integridade referencial das associações CVE–CWE e CVE–Produto.
- Unicidade das chaves dimensionais.
- Continuidade da dimensão calendário.
- Consistência de medidas e filtros utilizados no dashboard.

## Limitações e interpretação

Os registros analisados representam **vulnerabilidades divulgadas**, não ataques executados ou incidentes de segurança confirmados.

A severidade CVSS expressa características técnicas da vulnerabilidade, mas não equivale, isoladamente, ao risco operacional de uma organização.

A presença de fabricantes e produtos depende das informações estruturadas disponibilizadas pela fonte. Portanto, ausência de associação não significa necessariamente ausência de produtos afetados.

As conclusões devem ser interpretadas considerando o período analisado, a disponibilidade dos campos e as regras de tratamento utilizadas.

## Fonte oficial

- [NIST — National Vulnerability Database](https://nvd.nist.gov/)
- [NVD — Documentação da API CVE 2.0](https://nvd.nist.gov/developers/vulnerabilities)
- [MITRE — Common Weakness Enumeration](https://cwe.mitre.org/)
- [FIRST — Common Vulnerability Scoring System](https://www.first.org/cvss/)

---

**CyberThreat Intelligence | Global Security Analytics**

*Projeto de portfólio em Engenharia de Dados, Data Analytics e Business Intelligence.*
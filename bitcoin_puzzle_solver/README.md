# Bitcoin Puzzle Solver

Conjunto de scripts Python para resolver o Bitcoin Puzzle Transaction, baseado nas discussões do fórum Bitcoin sobre o enigma com prêmio de ~32 BTC.

## Sobre o Bitcoin Puzzle

O Bitcoin Puzzle Transaction é um enigma criado pela comunidade Bitcoin onde chaves privadas em intervalos específicos contêm fundos. O puzzle #66 é um dos mais desafiadores, com um prêmio de ~32 BTC.

### Puzzle #66 (exemplo)
- **Intervalo**: 0x20000000000000000 ~ 0x40000000000000000
- **Endereço alvo**: 13zb1hQbWVsSAaNvpKfmc43NsuAj33LyRM
- **Prêmio**: ~32 BTC
- **Bits**: 66 bits

**Nota:** Todos os scripts suportam diferentes números de bits através do parâmetro `--bits`. Os scripts agora incluem dados de 60 puzzles Bitcoin não resolvidos (do #71 ao #160). Quando você especifica `--bits`, o endereço alvo é automaticamente selecionado do banco de dados de puzzles. Use `--list-puzzles` para ver todos os puzzles disponíveis.

## Scripts Disponíveis

### 1. puzzle66_brute_force.py
Script principal para busca de força bruta no intervalo do puzzle especificado.

**Funcionalidades:**
- Busca sequencial no intervalo especificado
- Busca aleatória no intervalo do puzzle
- Suporte a checkpoint para retomar buscas interrompidas
- Estatísticas em tempo real
- Derivação automática de endereços e WIFs
- Suporte a diferentes números de bits

**Uso:**
```bash
# Busca sequencial em um intervalo específico
python puzzle66_brute_force.py --start 0x20000000000000000 --end 0x20000000000001000

# Busca aleatória no puzzle #66
python puzzle66_brute_force.py --random --count 1000000 --bits 66

# Busca em outro puzzle (ex: puzzle #64)
python puzzle66_brute_force.py --random --count 1000000 --bits 64

# Busca com checkpoint
python puzzle66_brute_force.py --checkpoint checkpoint.txt

# Busca com estatísticas
python puzzle66_brute_force.py --stats

# Busca com endereço alvo específico
python puzzle66_brute_force.py --random --count 1000000 --target 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa

# Listar todos os puzzles disponíveis
python puzzle66_brute_force.py --list-puzzles

# Buscar em puzzle específico (ex: puzzle #71)
python puzzle66_brute_force.py --random --count 1000000 --bits 71
```

### 2. binary_pattern_analyzer.py
Script para análise de padrões binários nas chaves privadas, baseado nas descobertas do usuário "frozen" no fórum.

**Funcionalidades:**
- Análise de padrões binários de 6 bits
- Verificação de correspondência com padrões do fórum
- Contagem de zeros e uns
- Análise de intervalos
- Busca aleatória com análise de padrões
- Suporte a diferentes números de bits

**Uso:**
```bash
# Analisar uma chave privada específica
python binary_pattern_analyzer.py --private-key 0x20000000000000000 --bits 66

# Analisar um intervalo
python binary_pattern_analyzer.py --start 0x20000000000000000 --end 0x20000000000000100 --bits 66

# Análise aleatória no puzzle #66
python binary_pattern_analyzer.py --random --count 1000 --bits 66

# Análise aleatória em outro puzzle (ex: puzzle #64)
python binary_pattern_analyzer.py --random --count 1000 --bits 64

# Verificar padrões do fórum
python binary_pattern_analyzer.py --check-patterns

# Analisar com endereço alvo específico
python binary_pattern_analyzer.py --private-key 0x20000000000000000 --bits 66 --target 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa

# Listar todos os puzzles disponíveis
python binary_pattern_analyzer.py --list-puzzles

# Analisar puzzle específico (ex: puzzle #71)
python binary_pattern_analyzer.py --random --count 1000 --bits 71
```

### 3. prefix_search.py
Script para busca de endereços com prefixos específicos, baseado nos cálculos do usuário "jacky19790729".

**Funcionalidades:**
- Busca de endereços com prefixos específicos
- Cálculos de probabilidade baseados no fórum
- Suporte a diferentes comprimentos de prefixo (7-12 caracteres)
- Busca no intervalo do puzzle especificado
- Busca aleatória
- Suporte a diferentes números de bits

**Uso:**
```bash
# Buscar prefixo de 8 caracteres
python prefix_search.py --prefix 13zb1hQb --length 8

# Buscar no intervalo do puzzle #66
python prefix_search.py --prefix 13zb1hQbWVs --length 11 --puzzle66 --bits 66

# Buscar em outro puzzle (ex: puzzle #64)
python prefix_search.py --prefix 13zb1hQb --length 8 --puzzle66 --bits 64

# Busca aleatória
python prefix_search.py --prefix 13zb1hQb --length 8 --random --count 100000

# Busca aleatória em puzzle específico
python prefix_search.py --prefix 13zb1hQb --length 8 --random --count 100000 --puzzle66 --bits 66

# Busca com endereço alvo específico
python prefix_search.py --prefix 13zb1hQb --length 8 --puzzle66 --bits 66 --target 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa

# Listar todos os puzzles disponíveis
python prefix_search.py --list-puzzles

# Buscar em puzzle específico (ex: puzzle #71)
python prefix_search.py --prefix 1PWo3 --length 5 --puzzle66 --bits 71
```

### 4. address_derivation.py
Ferramenta unificada para derivação de endereços Bitcoin a partir de chaves privadas.

**Funcionalidades:**
- Derivação de endereços a partir de chaves privadas
- Suporte a formatos WIF, hexadecimal e decimal
- Derivação de chaves públicas comprimidas e não comprimidas
- Processamento em lote de arquivos

**Uso:**
```bash
# Derivar endereço de uma chave privada
python address_derivation.py --private-key 0x20000000000000000

# Derivar de WIF
python address_derivation.py --wif L5EZftvrYaSudio...

# Derivar de hexadecimal
python address_derivation.py --hex 20000000000000000...

# Processar arquivo
python address_derivation.py --input-file keys.txt --output-file addresses.txt
```

## Instalação

1. Clone ou navegue até a pasta `bitcoin_puzzle_solver`
2. Instale as dependências:

```bash
pip install -r requirements.txt
```

## Dependências

- `ecdsa>=0.18.0` - Operações de curva elíptica secp256k1
- `base58>=2.1.1` - Codificação Base58Check

## Discussões do Fórum

Este projeto é baseado nas discussões do fórum Bitcoin sobre o Bitcoin Puzzle Transaction, incluindo:

- **Análise de padrões binários** pelo usuário "frozen"
- **Cálculos de prefixos** pelo usuário "jacky19790729"
- **Discussões sobre GPU acceleration** e ferramentas como VanitySearch e BitCrack
- **Análises de probabilidade** e espaços de busca

## Probabilidades

A probabilidade de sucesso é extremamente baixa:
- Espaço de busca do puzzle #66: 2^66 ≈ 7.38 × 10^19 chaves
- Mesmo com GPUs poderosas, o tempo esperado é astronômico
- Os scripts são para fins educacionais e pesquisa

## Aviso Importante

⚠️ **AVISO:**

- Este projeto é para fins educacionais e pesquisa
- A probabilidade de sucesso é extremamente baixa
- Não use para tentar acessar carteiras de terceiros
- O consumo de energia para força bruta pode ser significativo
- Respeite as leis e regulamentações locais

## Créditos

Baseado nas discussões do fórum Bitcoin sobre o Bitcoin Puzzle Transaction:
- Usuário "frozen" - Análise de padrões binários
- Usuário "jacky19790729" - Cálculos de prefixos
- Comunidade Bitcoin - Discussões e colaborações

## Licença

Este projeto é fornecido para fins educacionais. Use por sua conta e risco.

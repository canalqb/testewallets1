# Bitcoin Mnemonic Generator and WIF Exporter

Gerador de frases mnemônicas BIP39 e exportador de WIFs para Bitcoin, baseado no [EthereumMnemonicCrack](https://github.com/Pymmdrza/EthereumMnemonicCrack).

## Funcionalidades

- Geração de frases mnemônicas BIP39 (12, 15, 18, 21, ou 24 palavras)
- Derivação de chaves privadas Bitcoin a partir de mnemônicas
- Geração de endereços Bitcoin P2PKH
- Exportação de WIFs (comprimido e não comprimido) para arquivo TXT
- Suporte para verificação de saldo (opcional)

## Instalação

1. Clone o repositório ou navegue até a pasta `bitcoin_mnemonic_crack`
2. Instale as dependências:

```bash
pip install -r requirements.txt
```

## Uso

### Gerar 100 carteiras com mnemônicas de 12 palavras

```bash
python btc_mnemonic_generator.py --count 100 --words 12
```

### Especificar arquivo de saída

```bash
python btc_mnemonic_generator.py --output minhas_wifs.txt
```

### Gerar mnemônicas de 24 palavras

```bash
python btc_mnemonic_generator.py --words 24
```

### Verificar saldo (requer API)

```bash
python btc_mnemonic_generator.py --check-balance
```

### Combinar opções

```bash
python btc_mnemonic_generator.py --count 1000 --words 24 --output wifs_24palavras.txt
```

## Formato do Arquivo de Saída

O arquivo de saída contém:

```
Mnemonic: abandon ability able about above absent absorb abstract absurd abuse
Address: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
WIF Compressed: L5EZftvrYaSudio...
WIF Uncompressed: 5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ
--------------------------------------------------------------------------------
```

## Argumentos de Linha de Comando

- `--count`: Número de carteiras para gerar (padrão: 100)
- `--words`: Número de palavras na mnemônica (12, 15, 18, 21, ou 24, padrão: 12)
- `--output`: Arquivo de saída para WIFs (padrão: bitcoin_wallets.txt)
- `--check-balance`: Verificar saldo (requer API)

## Segurança

⚠️ **AVISO IMPORTANTE:**

- As frases mnemônicas geradas são para fins educacionais e teste
- Nunca use mnemônicas geradas aleatoriamente para armazenar fundos reais
- Mantenha suas frases mnemônicas e chaves privadas em segurança
- Este script não deve ser usado para tentar acessar carteiras de terceiros

## Como Funciona

1. **Geração de Mnemônica**: Gera entropia aleatória e converte para palavras BIP39
2. **Derivação de Seed**: Usa PBKDF2-HMAC-SHA512 para derivar seed da mnemônica
3. **Chave Privada**: Usa os primeiros 32 bytes do seed como chave privada
4. **Chave Pública**: Deriva chave pública usando secp256k1
5. **Endereço Bitcoin**: Converte chave pública para endereço P2PKH
6. **WIF**: Codifica chave privada em formato Wallet Import Format

## Dependências

- `ecdsa>=0.18.0` - Operações de curva elíptica secp256k1
- `base58>=2.1.1` - Codificação Base58Check

## Créditos

Baseado no [EthereumMnemonicCrack](https://github.com/Pymmdrza/EthereumMnemonicCrack) por Pymmdrza.
Adaptado para Bitcoin com funcionalidades adicionais de exportação WIF.

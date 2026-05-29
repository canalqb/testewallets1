# Bitcoin Private Key Brute Force Tool

Ferramenta de força bruta para chaves privadas Bitcoin, baseada no [SatoshiGuesser](https://github.com/Pathos0925/SatoshiGuesser).

## Como Funciona

A ferramenta gera chaves privadas aleatórias de 256 bits e verifica se os endereços Bitcoin derivados correspondem a um conjunto de endereços alvo.

**Cadeia de derivação de endereços Bitcoin:**
```
random 256-bit number ──► secp256k1 public key ──► HASH160 ──► Base58Check address
     (private key)        (point on curve)    (RIPEMD160(SHA256))
```

Cada endereço Bitcoin tem exatamente uma chave privada que o controla. Quando o jogo gera um número aleatório de 256 bits, esse número é uma chave privada válida — ele apenas controla algum endereço aleatório com (quase certeza) saldo zero. Se o endereço derivado corresponder a um dos endereços alvo, o número aleatório é a chave privada dessa carteira.

## Instalação

1. Instale as dependências:
```bash
pip install -r requirements.txt
```

## Uso

### Executar força bruta com configurações padrão
```bash
python bitcoin_brute_force.py
```

### Especificar número de tentativas
```bash
python bitcoin_brute_force.py --attempts 1000000
```

### Especificar arquivo de endereços alvo
```bash
python bitcoin_brute_force.py --target-file addresses.txt
```

### Mostrar estatísticas em tempo real
```bash
python bitcoin_brute_force.py --stats
```

### Combinar opções
```bash
python bitcoin_brute_force.py --attempts 1000000 --target-file addresses.txt --stats
```

## Formato do Arquivo de Endereços Alvo

Crie um arquivo `addresses.txt` com um endereço Bitcoin por linha:
```
1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
1CounterpartyXXXXXXXXXXXXXXXUWLpV
# Comentários são ignorados
1AnotherAddressXXXXXXXXXXXXXXXXXXX
```

## Probabilidades

A probabilidade de sucesso é extremamente baixa:
- Espaço de chaves: 2^256 ≈ 1.16 × 10^77
- Probabilidade por tentativa: ~1 em 10^77
- Tempo esperado para um acerto: ~10^51 vezes a idade do universo

Mesmo com 1 bilhão de GPUs a 1.5B chaves/segundo cada, o tempo esperado ainda seria ~10^50 anos.

## Aviso Importante

Se você encontrar uma chave privada real:
1. Copie imediatamente o endereço Bitcoin e a chave privada WIF
2. Salve em múltiplos locais seguros
3. Importe para uma carteira segura (Electrum, Bitcoin Core)
4. Transfira os fundos para um novo endereço que você controla
5. Consulte um advogado sobre as implicações legais

## Dependências

- `ecdsa>=0.18.0` - Para operações de curva elíptica secp256k1
- `base58>=2.1.1` - Para codificação Base58Check

## Créditos

Baseado no [SatoshiGuesser](https://github.com/Pathos0925/SatoshiGuesser) por Pathos0925.

#!/usr/bin/env python3
"""
Binary Pattern Analyzer for Bitcoin Puzzle #66
Baseado na análise de padrões binários do usuário "frozen" no fórum Bitcoin

Este script analisa padrões binários nas chaves privadas do puzzle #66
e tenta encontrar correlações com os padrões mencionados no fórum.

USO:
-----
# Analisar padrões binários de uma chave privada específica
python binary_pattern_analyzer.py --private-key 0x20000000000000000

# Analisar padrões binários de um intervalo
python binary_pattern_analyzer.py --start 0x20000000000000000 --end 0x20000000000000100

# Analisar padrões binários aleatórios no intervalo do puzzle #66
python binary_pattern_analyzer.py --random --count 1000

# Verificar correspondência com padrões do fórum
python binary_pattern_analyzer.py --check-patterns
"""

import hashlib
import secrets
import time
import requests
from typing import List, Tuple, Optional
import ecdsa
import base58
from puzzle_data import get_puzzle_address, list_available_puzzles
from bitcoin_utils import (
    private_key_to_public_key,
    public_key_to_address,
    private_key_to_wif,
    generate_all_addresses,
    get_addresses_batch,
    format_address_output,
    save_to_file
)

# Constantes Bitcoin
SECP256K1 = ecdsa.SECP256k1
BITCOIN_PUBKEY_HASH = b'\x00'

# Endereço alvo do puzzle #66 (padrão)
DEFAULT_TARGET_ADDRESS = "13zb1hQbWVsSAaNvpKfmc43NsuAj33LyRM"

def calculate_puzzle_range(bits: int) -> Tuple[int, int, int]:
    """
    Calcular intervalo do puzzle baseado no número de bits.
    
    Args:
        bits: Número de bits do puzzle
        
    Returns:
        Tuple (start, end, range_size)
    """
    start = 2 ** (bits - 1)
    end = (2 ** bits) - 1
    range_size = end - start
    return start, end, range_size

# Padrões binários mencionados pelo usuário "frozen" no fórum
FORUM_PATTERNS = [
    "000001", "000011", "000111", "001000", "010101", "110001", "100110", "111000", "111010", "100000", "100100",
    "101001", "111011", "101000", "110000", "001100", "011110", "010011", "101110", "110010", "001101", "101011",
    "101101", "000000", "111101", "110111", "010010", "100101", "100111", "110011", "110101", "101010", "001001",
    "100010", "101111", "111110", "001010", "100011", "010111", "011000", "011001", "011010", "011011", "011100",
    "111111", "000010", "000101", "010001", "010100", "010110", "010000", "011101", "001011", "101100", "011111",
    "000100", "110100", "110110", "111001", "001110", "000110", "111100", "001111", "100001"
]

def int_to_binary_string(n: int, bits: int) -> str:
    """
    Converter inteiro para string binária com número específico de bits.
    
    Args:
        n: Número inteiro
        bits: Número de bits (padrão: 66 para puzzle #66)
        
    Returns:
        String binária
    """
    return format(n, f'0{bits}b')

def split_into_patterns(binary_string: str, pattern_size: int = 6) -> List[str]:
    """
    Dividir string binária em padrões de tamanho especificado.
    
    Args:
        binary_string: String binária
        pattern_size: Tamanho de cada padrão (padrão: 6)
        
    Returns:
        Lista de padrões
    """
    patterns = []
    for i in range(0, len(binary_string), pattern_size):
        pattern = binary_string[i:i+pattern_size]
        # Incluir padrões incompletos também
        patterns.append(pattern)
    return patterns

def count_zeros_ones(binary_string: str) -> Tuple[int, int]:
    """
    Contar zeros e uns em uma string binária.
    
    Args:
        binary_string: String binária
        
    Returns:
        Tuple (zeros, uns)
    """
    zeros = binary_string.count('0')
    ones = binary_string.count('1')
    return zeros, ones

def analyze_binary_patterns(private_key_int: int, bits: int = 66) -> dict:
    """
    Analisar padrões binários de uma chave privada.
    
    Args:
        private_key_int: Chave privada como inteiro
        bits: Número de bits
        
    Returns:
        Dicionário com análise dos padrões
    """
    # Converter para binário com o número de bits especificado
    binary_string = int_to_binary_string(private_key_int, bits)
    
    # Calcular tamanho do padrão baseado no número de bits
    # Para 66 bits: 6 bits por padrão (11 padrões)
    # Para outros: calcular para ter aproximadamente 10-12 padrões
    if bits == 66:
        pattern_size = 6
    else:
        pattern_size = max(1, bits // 10)  # Aproximadamente 10 padrões
    
    # Dividir em padrões
    patterns = split_into_patterns(binary_string, pattern_size)
    
    # Contar zeros e uns
    zeros, ones = count_zeros_ones(binary_string)
    
    # Verificar correspondência com padrões do fórum (apenas se pattern_size == 6)
    forum_matches = []
    if pattern_size == 6:
        for pattern in patterns:
            if pattern in FORUM_PATTERNS:
                forum_matches.append(pattern)
    
    return {
        'private_key_hex': f'0x{private_key_int:x}',
        'private_key_decimal': private_key_int,
        'binary_string': binary_string,
        'patterns': patterns,
        'pattern_size': pattern_size,
        'zeros': zeros,
        'ones': ones,
        'forum_pattern_matches': forum_matches,
        'forum_pattern_count': len(forum_matches)
    }

def private_key_to_address(private_key_int: int) -> str:
    """
    Derivar endereço Bitcoin de uma chave privada.
    
    Args:
        private_key_int: Chave privada como inteiro
        
    Returns:
        Endereço Bitcoin
    """
    private_key_bytes = private_key_int.to_bytes(32, 'big')
    sk = ecdsa.SigningKey.from_string(private_key_bytes, curve=SECP256K1)
    vk = sk.get_verifying_key()
    
    # Chave pública comprimida
    if vk.pubkey.point.y() % 2 == 0:
        prefix = b'\x02'
    else:
        prefix = b'\x03'
    
    public_key = prefix + vk.pubkey.point.x().to_bytes(32, 'big')
    
    sha256_hash = hashlib.sha256(public_key).digest()
    ripemd160 = hashlib.new('ripemd160')
    ripemd160.update(sha256_hash)
    hash160 = ripemd160.digest()
    
    extended_hash = BITCOIN_PUBKEY_HASH + hash160
    checksum = hashlib.sha256(hashlib.sha256(extended_hash).digest()).digest()[:4]
    binary_address = extended_hash + checksum
    
    address = base58.b58encode(binary_address).decode('ascii')
    return address

def private_key_to_address_from_public_key(public_key: bytes) -> str:
    """
    Derivar endereço Bitcoin de uma chave pública.
    
    Args:
        public_key: Chave pública (comprimida ou não comprimida)
        
    Returns:
        Endereço Bitcoin
    """
    sha256_hash = hashlib.sha256(public_key).digest()
    ripemd160 = hashlib.new('ripemd160')
    ripemd160.update(sha256_hash)
    hash160 = ripemd160.digest()
    
    extended_hash = BITCOIN_PUBKEY_HASH + hash160
    checksum = hashlib.sha256(hashlib.sha256(extended_hash).digest()).digest()[:4]
    binary_address = extended_hash + checksum
    
    address = base58.b58encode(binary_address).decode('ascii')
    return address


def analyze_single_key(private_key_int: int, bits: int = 66, target_address: str = DEFAULT_TARGET_ADDRESS) -> None:
    """
    Analisar uma única chave privada.
    
    Args:
        private_key_int: Chave privada como inteiro
    """
    print("=" * 80)
    print("ANÁLISE DE PADRÕES BINÁRIOS")
    print("=" * 80)
    
    analysis = analyze_binary_patterns(private_key_int, bits)
    
    print(f"Chave Privada (hex): {analysis['private_key_hex']}")
    print(f"Chave Privada (decimal): {analysis['private_key_decimal']}")
    print(f"Binário ({bits} bits): {analysis['binary_string']}")
    print(f"Zeros: {analysis['zeros']}")
    print(f"Uns: {analysis['ones']}")
    print()
    
    print(f"Padrões de {analysis['pattern_size']} bits:")
    for i, pattern in enumerate(analysis['patterns'], 1):
        match_marker = " ✓" if pattern in FORUM_PATTERNS else ""
        print(f"  patrn{i:2d}: {pattern}{match_marker}")
    
    print()
    if analysis['pattern_size'] == 6:
        print(f"Correspondências com padrões do fórum: {analysis['forum_pattern_count']}")
        if analysis['forum_pattern_matches']:
            print(f"Padrões correspondentes: {', '.join(analysis['forum_pattern_matches'])}")
    else:
        print(f"Nota: Padrões do fórum são definidos apenas para 6 bits (puzzle #66)")
        print(f"      Padrões atuais: {analysis['pattern_size']} bits")
    
    # Derivar endereço
    address = public_key_to_address(private_key_to_public_key(private_key_int))
    print(f"Endereço Bitcoin (chave analisada): {address}")
    print(f"Endereço alvo do puzzle #{bits}: {target_address}")
    
    if address == target_address:
        print("\n🎉 CHAVE PRIVADA CORRESPONDE AO ENDEREÇO ALVO!")
        addresses = generate_all_addresses(private_key_int)
        print(format_address_output(addresses))
        
        # Salvar em arquivo
        output = f"Chave Privada (hex): 0x{private_key_int:x}\n"
        output += format_address_output(addresses) + "\n"
        save_to_file('binary_pattern_solution.txt', output)
        print("Solução salva em arquivosgerados/binary_pattern_solution.txt")
    
    print("=" * 80)

def analyze_range(start: int, end: int, bits: int = 66) -> None:
    """
    Analisar um intervalo de chaves privadas.
    
    Args:
        start: Início do intervalo
        end: Fim do intervalo
    """
    print(f"Analisando intervalo: 0x{start:x} ~ 0x{end:x}")
    print(f"Tamanho do intervalo: {end - start} chaves")
    print()
    
    total_matches = 0
    best_match = 0
    best_key = None
    
    for private_key in range(start, end):
        analysis = analyze_binary_patterns(private_key, bits)
        
        if analysis['forum_pattern_count'] > best_match:
            best_match = analysis['forum_pattern_count']
            best_key = private_key
        
        total_matches += analysis['forum_pattern_count']
        
        if private_key % 1000 == 0:
            print(f"\rProgresso: {private_key - start}/{end - start} | Melhor correspondência: {best_match}", end='')
    
    print()
    print()
    print("=" * 80)
    print("RESUMO DA ANÁLISE")
    print("=" * 80)
    print(f"Total de correspondências: {total_matches}")
    print(f"Melhor correspondência: {best_match}")
    
    if best_key:
        print(f"Melhor chave: 0x{best_key:x}")
        analyze_single_key(best_key, bits)
    
    print("=" * 80)

def analyze_random(count: int, puzzle_start: int = None, puzzle_end: int = None, bits: int = 66, target_address: str = None) -> None:
    """
    Analisar chaves privadas aleatórias no intervalo do puzzle #66.
    
    Args:
        count: Número de chaves para analisar
    """
    if puzzle_start is None or puzzle_end is None:
        puzzle_start, puzzle_end, _ = calculate_puzzle_range(bits)
    
    if target_address is None:
        try:
            target_address = get_puzzle_address(bits)
        except ValueError:
            target_address = DEFAULT_TARGET_ADDRESS
    
    puzzle_range = puzzle_end - puzzle_start
    
    print(f"Analisando {count} chaves aleatórias no intervalo do puzzle")
    print(f"Bits: {bits}")
    print(f"Endereço alvo: {target_address}")
    print()
    
    total_matches = 0
    best_match = 0
    best_key = None
    
    # Acumular dados em lotes de 100
    batch_size = 100
    batch_data = []
    
    for i in range(count):
        random_offset = secrets.randbelow(puzzle_range)
        private_key = puzzle_start + random_offset
        
        # Gerar todos os tipos de endereços usando o módulo compartilhado
        addresses = generate_all_addresses(private_key)
        
        # Acumular dados no lote
        batch_data.append({
            'addresses': addresses,
            'private_key': private_key
        })
        
        # Quando atingir o tamanho do lote ou for a última iteração, consultar API e imprimir
        if len(batch_data) >= batch_size or i == count - 1:
            # Coletar todos os endereços para consulta em lote
            all_addresses = []
            for data in batch_data:
                all_addresses.extend([
                    data['addresses']['address_p2pkh'],
                    data['addresses']['address_p2pkh_uncompressed'],
                    data['addresses']['address_p2sh_p2wpkh'],
                    data['addresses']['address_p2wpkh']
                ])
            
            # Consultar saldos em lote
            balances = get_addresses_batch(all_addresses)
            
            # Imprimir resultados e salvar em arquivo
            for data in batch_data:
                balance_p2pkh = balances.get(data['addresses']['address_p2pkh'], '0')
                balance_p2pkh_uncompressed = balances.get(data['addresses']['address_p2pkh_uncompressed'], '0')
                balance_p2sh_p2wpkh = balances.get(data['addresses']['address_p2sh_p2wpkh'], '0')
                balance_p2wpkh = balances.get(data['addresses']['address_p2wpkh'], '0')
                
                # Criar dicionário de saldos para formatação
                balances_dict = {
                    data['addresses']['address_p2pkh']: balance_p2pkh,
                    data['addresses']['address_p2sh_p2wpkh']: balance_p2sh_p2wpkh,
                    data['addresses']['address_p2wpkh']: balance_p2wpkh
                }
                
                # Imprimir no formato solicitado
                print(format_address_output(data['addresses'], balances_dict))
                print("-" * 80)
                
                # Salvar em arquivo
                output = f"Chave Privada: 0x{data['private_key']:x}\n"
                output += format_address_output(data['addresses'], balances_dict) + "\n"
                output += "-" * 80 + "\n"
                save_to_file('binary_pattern_results.txt', output)
            
            # Limpar lote
            batch_data = []
        
        analysis = analyze_binary_patterns(private_key, bits)
        
        if analysis['forum_pattern_count'] > best_match:
            best_match = analysis['forum_pattern_count']
            best_key = private_key
        
        total_matches += analysis['forum_pattern_count']
    
    print()
    print("=" * 80)
    print("RESUMO DA ANÁLISE")
    print("=" * 80)
    print(f"Total de correspondências: {total_matches}")
    print(f"Média de correspondências por chave: {total_matches / count:.2f}")
    print(f"Melhor correspondência: {best_match}")
    
    if best_key:
        print(f"Melhor chave: 0x{best_key:x}")
        analyze_single_key(best_key, bits)
    
    print("=" * 80)

def check_forum_patterns() -> None:
    """
    Verificar se os padrões do fórum podem gerar o endereço alvo.
    """
    print("=" * 80)
    print("VERIFICANDO PADRÕES DO FÓRUM")
    print("=" * 80)
    print(f"Total de padrões: {len(FORUM_PATTERNS)}")
    print(f"Endereço alvo: {TARGET_ADDRESS}")
    print()
    
    # Tentar combinar 11 padrões (conforme mencionado no fórum para puzzle #66)
    print("Tentando combinar 11 padrões para puzzle #66...")
    print("Isso geraria 64^11 combinações possíveis (muito grande)")
    print("Sugestão: Usar busca heurística ou força bruta otimizada")
    print()
    
    # Mostrar estatísticas dos padrões
    pattern_stats = {}
    for pattern in FORUM_PATTERNS:
        zeros, ones = count_zeros_ones(pattern)
        pattern_stats[pattern] = {'zeros': zeros, 'ones': ones}
    
    print("Estatísticas dos padrões:")
    for pattern, stats in pattern_stats.items():
        print(f"  {pattern}: {stats['zeros']} zeros, {stats['ones']} uns")
    
    print("=" * 80)

def main():
    """Função principal."""
    import argparse
    
    parser = argparse.ArgumentParser(description='Binary Pattern Analyzer for Bitcoin Puzzle #66')
    parser.add_argument('--private-key', type=str, default=None, help='Chave privada para analisar (hex)')
    parser.add_argument('--start', type=str, default=None, help='Início do intervalo (hex)')
    parser.add_argument('--end', type=str, default=None, help='Fim do intervalo (hex)')
    parser.add_argument('--random', action='store_true', help='Análise aleatória')
    parser.add_argument('--count', type=int, default=1000, help='Número de chaves para análise aleatória')
    parser.add_argument('--random-after', type=int, default=0, help='Número de tentativas randomizadas após analisar chave específica')
    parser.add_argument('--check-patterns', action='store_true', help='Verificar padrões do fórum')
    parser.add_argument('--bits', type=int, default=66, help='Número de bits do puzzle (padrão: 66)')
    parser.add_argument('--target', type=str, default=None, help='Endereço alvo (opcional, usa endereço do puzzle se não especificado)')
    parser.add_argument('--list-puzzles', action='store_true', help='Listar todos os puzzles disponíveis')
    
    args = parser.parse_args()
    
    # Listar puzzles disponíveis
    if args.list_puzzles:
        print("Puzzles disponíveis:")
        for bits in list_available_puzzles():
            try:
                address = get_puzzle_address(bits)
                print(f"  Puzzle #{bits}: {address}")
            except ValueError:
                pass
        return
    
    # Calcular intervalo baseado no número de bits
    puzzle_start, puzzle_end, puzzle_range = calculate_puzzle_range(args.bits)
    
    # Obter endereço alvo
    if args.target:
        target_address = args.target
    else:
        try:
            target_address = get_puzzle_address(args.bits)
        except ValueError as e:
            print(f"Erro: {e}")
            print("Use --list-puzzles para ver os puzzles disponíveis ou --target para especificar um endereço.")
            return
    
    # Se --private-key não for especificado, usar automaticamente o início do intervalo
    if not args.private_key:
        args.private_key = f"0x{puzzle_start:x}"
        # Se --random-after não for especificado, usar 1000 como padrão
        if args.random_after == 0:
            args.random_after = 1000
    
    if args.check_patterns:
        check_forum_patterns()
    elif args.private_key:
        private_key = int(args.private_key, 16)
        analyze_single_key(private_key, args.bits, target_address)
        # Se --random-after for especificado, fazer tentativas randomizadas após a chave específica
        if args.random_after > 0:
            print()
            print("=" * 80)
            print(f"REALIZANDO {args.random_after} TENTATIVAS RANDOMIZADAS ADICIONAIS")
            print("=" * 80)
            analyze_random(args.random_after, puzzle_start, puzzle_end, args.bits, target_address)
    elif args.start and args.end:
        start = int(args.start, 16)
        end = int(args.end, 16)
        analyze_range(start, end, args.bits)
    elif args.random:
        analyze_random(args.count, puzzle_start, puzzle_end, args.bits, target_address)
    else:
        # Análise padrão: 1000 chaves aleatórias para tentar achar o endereço
        analyze_random(1000, puzzle_start, puzzle_end, args.bits, target_address)

if __name__ == "__main__":
    main()

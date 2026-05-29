#!/usr/bin/env python3
"""
Bitcoin Address Prefix Search for Puzzle #66
Baseado nos cálculos de prefixos do usuário "jacky19790729" no fórum Bitcoin

Este script busca chaves privadas que geram endereços com prefixos específicos,
usando os cálculos matemáticos mencionados no fórum para estimar a probabilidade.

USO:
-----
# Buscar endereços com prefixo de 7 caracteres
python prefix_search.py --prefix 13zb1hQ --length 7

# Buscar endereços com prefixo de 8 caracteres
python prefix_search.py --prefix 13zb1hQb --length 8

# Buscar no intervalo do puzzle #66
python prefix_search.py --prefix 13zb1hQbWVs --length 11 --puzzle66

# Buscar aleatória
python prefix_search.py --prefix 13zb1hQb --length 8 --random --count 100000
"""

import hashlib
import secrets
import time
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

# Cálculos de prefixos do fórum (jacky19790729)
PREFIX_CALCULATIONS = {
    7: {
        'range': 0x39106D151,
        'description': 'cada 0x39106D151 encontrará 1 endereço com prefixo de 7 caracteres'
    },
    8: {
        'range': 0xCEDB8B6C6A,
        'description': 'cada 0xCEDB8B6C6A encontrará 1 endereço com prefixo de 8 caracteres'
    },
    9: {
        'range': 0x2EDDBD96902D,
        'description': 'cada 0x2EDDBD96902D encontrará 1 endereço com prefixo de 9 caracteres'
    },
    10: {
        'range': 0xA9E3CF41CAA3C,
        'description': 'cada 0xA9E3CF41CAA3C encontrará 1 endereço com prefixo de 10 caracteres'
    },
    11: {
        'range': 0x267D9CF4E7E91B2,
        'description': 'cada 0x267D9CF4E7E91B2 encontrará 1 endereço com prefixo de 11 caracteres'
    },
    12: {
        'range': 0x8B8758F7C8AD0286,
        'description': 'cada 0x8B8758F7C8AD0286 encontrará 1 endereço com prefixo de 12 caracteres'
    }
}

def private_key_to_public_key(private_key_int: int) -> bytes:
    """
    Converter chave privada para chave pública usando secp256k1.
    
    Args:
        private_key_int: Chave privada como inteiro
        
    Returns:
        Chave pública comprimida (33 bytes)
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
    return public_key

def public_key_to_address(public_key: bytes) -> str:
    """
    Converter chave pública para endereço Bitcoin P2PKH.
    
    Args:
        public_key: Chave pública (33 bytes comprimida ou 65 bytes não comprimida)
        
    Returns:
        Endereço Bitcoin em formato Base58Check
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

def private_key_to_wif(private_key_int: int, compressed: bool = True) -> str:
    """
    Converter chave privada para formato WIF.
    
    Args:
        private_key_int: Chave privada como inteiro
        compressed: Se True, usa formato comprimido
        
    Returns:
        Chave privada em formato WIF
    """
    private_key_bytes = private_key_int.to_bytes(32, 'big')
    extended_key = b'\x80' + private_key_bytes
    
    if compressed:
        extended_key += b'\x01'
    
    checksum = hashlib.sha256(hashlib.sha256(extended_key).digest()).digest()[:4]
    final_key = extended_key + checksum
    
    wif = base58.b58encode(final_key).decode('ascii')
    return wif

def check_prefix_match(private_key_int: int, target_prefix: str, prefix_length: int) -> Tuple[bool, Optional[str]]:
    """
    Verificar se uma chave privada gera um endereço com o prefixo alvo.
    
    Args:
        private_key_int: Chave privada como inteiro
        target_prefix: Prefixo alvo
        prefix_length: Comprimento do prefixo
        
    Returns:
        Tuple (match, address)
    """
    try:
        public_key = private_key_to_public_key(private_key_int)
        address = public_key_to_address(public_key)
        
        if address[:prefix_length] == target_prefix:
            return True, address
        
        return False, address
    except Exception as e:
        return False, None

def estimate_probability(prefix_length: int, search_range: int) -> dict:
    """
    Estimar probabilidade de encontrar um prefixo em um intervalo.
    
    Args:
        prefix_length: Comprimento do prefixo
        search_range: Tamanho do intervalo de busca
        
    Returns:
        Dicionário com estatísticas
    """
    if prefix_length not in PREFIX_CALCULATIONS:
        return {'error': f'Prefixo de {prefix_length} caracteres não suportado'}
    
    calc = PREFIX_CALCULATIONS[prefix_length]
    expected_matches = search_range // calc['range']
    
    return {
        'prefix_length': prefix_length,
        'search_range': search_range,
        'calculation_range': calc['range'],
        'expected_matches': expected_matches,
        'description': calc['description']
    }

def sequential_prefix_search(start: int, end: int, target_prefix: str, 
                            prefix_length: int, stats: bool = False, target_address: str = DEFAULT_TARGET_ADDRESS) -> None:
    """
    Busca sequencial por endereços com prefixo específico.
    
    Args:
        start: Início do intervalo
        end: Fim do intervalo
        target_prefix: Prefixo alvo
        prefix_length: Comprimento do prefixo
        stats: Mostrar estatísticas em tempo real
    """
    print(f"Busca sequencial por prefixo: {target_prefix}")
    print(f"Comprimento do prefixo: {prefix_length}")
    print(f"Intervalo: 0x{start:x} ~ 0x{end:x}")
    print(f"Tamanho do intervalo: {end - start} chaves")
    print(f"Endereço alvo: {target_address}")
    print()
    
    # Estimar probabilidade
    stats_dict = estimate_probability(prefix_length, end - start)
    if 'error' not in stats_dict:
        print(f"Correspondências esperadas: {stats_dict['expected_matches']}")
        print(f"{stats_dict['description']}")
    print()
    
    start_time = time.time()
    checked = 0
    matches = []
    
    # Processar em lotes para otimizar memória
    batch_size = 100
    batch_data = []
    
    for private_key in range(start, end):
        match, address = check_prefix_match(private_key, target_prefix, prefix_length)
        
        checked += 1
        
        if match:
            # Gerar todos os tipos de endereços
            addresses = generate_all_addresses(private_key)
            
            batch_data.append({
                'private_key': private_key,
                'addresses': addresses
            })
            
            print(f"\n✓ CORRESPONDÊNCIA ENCONTRADA!")
            print(f"  Chave Privada: 0x{private_key:x}")
            print(format_address_output(addresses))
            print("-" * 80)
            
            # Salvar em arquivo imediatamente para economizar memória
            output = f"Chave Privada: 0x{private_key:x}\n"
            output += format_address_output(addresses) + "\n"
            output += "-" * 80 + "\n"
            save_to_file('prefix_matches.txt', output)
        
        # Mostrar estatísticas
        if stats and checked % 1000 == 0:
            elapsed = time.time() - start_time
            rate = checked / elapsed if elapsed > 0 else 0
            progress = ((private_key - start) / (end - start)) * 100
            
            print(f"\rProgresso: {progress:.2f}% | Verificadas: {checked} | Taxa: {rate:.1f}/s | Correspondências: {len(batch_data)}", end='')
    
    print()
    print()
    print("=" * 80)
    print("RESUMO DA BUSCA")
    print("=" * 80)
    print(f"Total verificado: {checked}")
    print(f"Correspondências encontradas: {len(batch_data)}")
    
    if batch_data:
        print(f"\nCorrespondências salvas em: arquivosgerados/prefix_matches.txt")
    
    print("=" * 80)

def random_prefix_search(target_prefix: str, prefix_length: int, count: int, 
                        puzzle66: bool = False, stats: bool = False, puzzle_start: int = None, 
                        puzzle_end: int = None, bits: int = 66) -> None:
    """
    Busca aleatória por endereços com prefixo específico.
    
    Args:
        target_prefix: Prefixo alvo
        prefix_length: Comprimento do prefixo
        count: Número de chaves para testar
        puzzle66: Se True, busca apenas no intervalo do puzzle #66
        stats: Mostrar estatísticas em tempo real
    """
    if puzzle66 and (puzzle_start is None or puzzle_end is None):
        puzzle_start, puzzle_end, _ = calculate_puzzle_range(bits)
    
    if puzzle66:
        puzzle_range = puzzle_end - puzzle_start
        print(f"Busca aleatória por prefixo: {target_prefix}")
        print(f"Comprimento do prefixo: {prefix_length}")
        print(f"Número de chaves para testar: {count}")
        print(f"Intervalo: Puzzle #{bits} (0x{puzzle_start:x} ~ 0x{puzzle_end:x})")
    else:
        print(f"Busca aleatória por prefixo: {target_prefix}")
        print(f"Comprimento do prefixo: {prefix_length}")
        print(f"Número de chaves para testar: {count}")
    
    print()
    
    start_time = time.time()
    checked = 0
    matches = []
    
    # Processar em lotes para otimizar memória
    batch_size = 100
    batch_data = []
    
    while checked < count:
        if puzzle66:
            random_offset = secrets.randbelow(puzzle_range)
            private_key = puzzle_start + random_offset
        else:
            private_key = secrets.randbits(256)
        
        match, address = check_prefix_match(private_key, target_prefix, prefix_length)
        
        checked += 1
        
        if match:
            # Gerar todos os tipos de endereços
            addresses = generate_all_addresses(private_key)
            
            batch_data.append({
                'private_key': private_key,
                'addresses': addresses
            })
            
            print(f"\n✓ CORRESPONDÊNCIA ENCONTRADA!")
            print(f"  Chave Privada: 0x{private_key:x}")
            print(format_address_output(addresses))
            print("-" * 80)
            
            # Salvar em arquivo imediatamente para economizar memória
            output = f"Chave Privada: 0x{private_key:x}\n"
            output += format_address_output(addresses) + "\n"
            output += "-" * 80 + "\n"
            save_to_file('prefix_matches.txt', output)
        
        # Mostrar estatísticas
        if stats and checked % 1000 == 0:
            elapsed = time.time() - start_time
            rate = checked / elapsed if elapsed > 0 else 0
            progress = (checked / count) * 100
            
            print(f"\rProgresso: {progress:.2f}% | Verificadas: {checked} | Taxa: {rate:.1f}/s | Correspondências: {len(batch_data)}", end='')
    
    print()
    print()
    print("=" * 80)
    print("RESUMO DA BUSCA")
    print("=" * 80)
    print(f"Total verificado: {checked}")
    print(f"Correspondências encontradas: {len(batch_data)}")
    
    if batch_data:
        print(f"\nCorrespondências salvas em: arquivosgerados/prefix_matches.txt")
    
    print("=" * 80)

def main():
    """Função principal."""
    import argparse
    
    parser = argparse.ArgumentParser(description='Bitcoin Address Prefix Search for Puzzle #66')
    parser.add_argument('--prefix', type=str, required=True, help='Prefixo alvo')
    parser.add_argument('--length', type=int, required=True, help='Comprimento do prefixo')
    parser.add_argument('--start', type=str, default=None, help='Início do intervalo (hex)')
    parser.add_argument('--end', type=str, default=None, help='Fim do intervalo (hex)')
    parser.add_argument('--random', action='store_true', help='Busca aleatória')
    parser.add_argument('--count', type=int, default=1000000, help='Número de chaves para busca aleatória')
    parser.add_argument('--puzzle66', action='store_true', help='Buscar no intervalo do puzzle especificado por --bits')
    parser.add_argument('--stats', action='store_true', help='Mostrar estatísticas em tempo real')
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
    
    print("=" * 80)
    print("BITCOIN ADDRESS PREFIX SEARCH")
    print("=" * 80)
    print(f"Prefixo alvo: {args.prefix}")
    print(f"Comprimento: {args.length}")
    print(f"Bits do puzzle: {args.bits}")
    print(f"Endereço alvo: {target_address}")
    print("=" * 80)
    print()
    
    if args.random:
        random_prefix_search(args.prefix, args.length, args.count, args.puzzle66, args.stats, puzzle_start, puzzle_end, args.bits)
    elif args.start and args.end:
        start = int(args.start, 16)
        end = int(args.end, 16)
        sequential_prefix_search(start, end, args.prefix, args.length, args.stats, target_address)
    elif args.puzzle66:
        sequential_prefix_search(puzzle_start, puzzle_end, args.prefix, args.length, args.stats, target_address)
    else:
        print("Erro: Especifique --random ou --start/--end ou --puzzle66")
        print("Exemplo: python prefix_search.py --prefix 13zb1hQb --length 8 --puzzle66 --bits 66")

if __name__ == "__main__":
    main()

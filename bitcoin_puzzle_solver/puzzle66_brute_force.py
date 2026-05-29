#!/usr/bin/env python3
"""
Bitcoin Puzzle #66 Brute Force Solver
Baseado na discussão do fórum Bitcoin sobre o Bitcoin Puzzle Transaction

Puzzle #66: Intervalo 0x20000000000000000 ~ 0x40000000000000000
Endereço alvo: 13zb1hQbWVsSAaNvpKfmc43NsuAj33LyRM
Prêmio: ~32 BTC

USO:
-----
# Busca sequencial no intervalo do puzzle #66
python puzzle66_brute_force.py --start 0x20000000000000000 --end 0x20000000000001000

# Busca aleatória no intervalo
python puzzle66_brute_force.py --random --count 1000000

# Busca com arquivo de checkpoint
python puzzle66_brute_force.py --checkpoint checkpoint.txt

# Busca com estatísticas em tempo real
python puzzle66_brute_force.py --stats
"""

import hashlib
import secrets
import time
import sys
from typing import Optional, List, Tuple
import ecdsa
import base58
from puzzle_data import get_puzzle_address, list_available_puzzles
from bitcoin_utils import (
    private_key_to_public_key,
    public_key_to_address,
    private_key_to_wif,
    generate_all_addresses,
    format_address_output,
    save_to_file
)

# Constantes Bitcoin
SECP256K1 = ecdsa.SECP256k1
BITCOIN_PUBKEY_HASH = b'\x00'  # Prefixo para endereços P2PKH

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

def check_private_key(private_key_int: int, target_address: str = DEFAULT_TARGET_ADDRESS) -> Tuple[bool, Optional[str], Optional[str], Optional[str]]:
    """
    Verificar se uma chave privada corresponde ao endereço alvo.
    
    Args:
        private_key_int: Chave privada como inteiro
        target_address: Endereço alvo para verificar
        
    Returns:
        Tuple (match, address, wif_compressed, wif_uncompressed)
    """
    try:
        public_key = private_key_to_public_key(private_key_int)
        address = public_key_to_address(public_key)
        
        if address == target_address:
            wif_compressed = private_key_to_wif(private_key_int, compressed=True)
            wif_uncompressed = private_key_to_wif(private_key_int, compressed=False)
            return True, address, wif_compressed, wif_uncompressed
        
        return False, address, None, None
    except Exception as e:
        return False, None, None, None

def sequential_search(start: int, end: int, checkpoint_file: Optional[str] = None, 
                    stats: bool = False, target_address: str = DEFAULT_TARGET_ADDRESS) -> None:
    """
    Busca sequencial no intervalo especificado.
    
    Args:
        start: Início do intervalo
        end: Fim do intervalo
        checkpoint_file: Arquivo para salvar checkpoint
        stats: Mostrar estatísticas em tempo real
    """
    print(f"Busca sequencial no intervalo: 0x{start:x} ~ 0x{end:x}")
    print(f"Endereço alvo: {target_address}")
    print(f"Tamanho do intervalo: {end - start} chaves")
    print()
    
    # Carregar checkpoint se existir
    current = start
    if checkpoint_file:
        try:
            with open(checkpoint_file, 'r') as f:
                current = int(f.read().strip(), 16)
            print(f"Checkpoint carregado: 0x{current:x}")
        except FileNotFoundError:
            print("Nenhum checkpoint encontrado, começando do início")
    
    start_time = time.time()
    checked = 0
    
    while current < end:
        # Verificar chave privada
        match, address, wif_c, wif_u = check_private_key(current, target_address)
        
        checked += 1
        
        if match:
            # Gerar todos os tipos de endereços
            addresses = generate_all_addresses(current)
            
            print("\n" + "=" * 80)
            print("🎉 CHAVE PRIVADA ENCONTRADA!")
            print("=" * 80)
            print(f"Chave Privada (hex): 0x{current:x}")
            print(f"Chave Privada (decimal): {current}")
            print(format_address_output(addresses))
            print("=" * 80)
            
            # Salvar resultado
            output = f"Chave Privada (hex): 0x{current:x}\n"
            output += f"Chave Privada (decimal): {current}\n"
            output += format_address_output(addresses) + "\n"
            output += "=" * 80 + "\n"
            save_to_file('puzzle66_solution.txt', output)
            
            return
        
        # Salvar checkpoint periodicamente
        if checkpoint_file and checked % 10000 == 0:
            with open(checkpoint_file, 'w') as f:
                f.write(f"{current:x}")
        
        # Mostrar estatísticas
        if stats and checked % 1000 == 0:
            elapsed = time.time() - start_time
            rate = checked / elapsed if elapsed > 0 else 0
            progress = ((current - start) / (end - start)) * 100
            eta = ((end - current) / rate) if rate > 0 else 0
            
            print(f"\rProgresso: {progress:.6f}% | Verificadas: {checked} | Taxa: {rate:.1f}/s | ETA: {eta:.1f}s", end='')
        
        current += 1

def random_search(count: int, checkpoint_file: Optional[str] = None, 
                 stats: bool = False, puzzle_start: int = None, puzzle_end: int = None,
                 target_address: str = DEFAULT_TARGET_ADDRESS) -> None:
    """
    Busca aleatória no intervalo do puzzle #66.
    
    Args:
        count: Número de chaves para testar
        checkpoint_file: Arquivo para salvar checkpoint
        stats: Mostrar estatísticas em tempo real
    """
    if puzzle_start is None or puzzle_end is None:
        raise ValueError("puzzle_start e puzzle_end devem ser fornecidos para busca aleatória")
    
    puzzle_range = puzzle_end - puzzle_start
    
    print(f"Busca aleatória no intervalo do puzzle")
    print(f"Endereço alvo: {target_address}")
    print(f"Número de chaves para testar: {count}")
    print()
    
    start_time = time.time()
    checked = 0
    
    while checked < count:
        # Gerar chave privada aleatória no intervalo
        random_offset = secrets.randbelow(puzzle_range)
        private_key = puzzle_start + random_offset
        
        # Verificar chave privada
        match, address, wif_c, wif_u = check_private_key(private_key, target_address)
        
        checked += 1
        
        if match:
            # Gerar todos os tipos de endereços
            addresses = generate_all_addresses(private_key)
            
            print("\n" + "=" * 80)
            print("🎉 CHAVE PRIVADA ENCONTRADA!")
            print("=" * 80)
            print(f"Chave Privada (hex): 0x{private_key:x}")
            print(f"Chave Privada (decimal): {private_key}")
            print(format_address_output(addresses))
            print("=" * 80)
            
            # Salvar resultado
            output = f"Chave Privada (hex): 0x{private_key:x}\n"
            output += f"Chave Privada (decimal): {private_key}\n"
            output += format_address_output(addresses) + "\n"
            output += "=" * 80 + "\n"
            save_to_file('puzzle66_solution.txt', output)
            
            return
        
        # Mostrar estatísticas
        if stats and checked % 1000 == 0:
            elapsed = time.time() - start_time
            rate = checked / elapsed if elapsed > 0 else 0
            progress = (checked / count) * 100
            eta = ((count - checked) / rate) if rate > 0 else 0
            
            print(f"\rProgresso: {progress:.2f}% | Verificadas: {checked} | Taxa: {rate:.1f}/s | ETA: {eta:.1f}s", end='')

def main():
    """Função principal."""
    import argparse
    
    parser = argparse.ArgumentParser(description='Bitcoin Puzzle #66 Brute Force Solver')
    parser.add_argument('--start', type=str, default=None, help='Início do intervalo (hex)')
    parser.add_argument('--end', type=str, default=None, help='Fim do intervalo (hex)')
    parser.add_argument('--random', action='store_true', help='Busca aleatória')
    parser.add_argument('--count', type=int, default=1000000, help='Número de chaves para busca aleatória')
    parser.add_argument('--checkpoint', type=str, default='puzzle66_checkpoint.txt', help='Arquivo de checkpoint')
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
    print(f"BITCOIN PUZZLE #{args.bits} BRUTE FORCE SOLVER")
    print("=" * 80)
    print(f"Endereço alvo: {target_address}")
    print(f"Intervalo: 0x{puzzle_start:x} ~ 0x{puzzle_end:x}")
    print(f"Tamanho do intervalo: {puzzle_range} chaves")
    print("=" * 80)
    print()
    
    if args.random:
        random_search(args.count, args.checkpoint, args.stats, puzzle_start, puzzle_end, target_address)
    elif args.start and args.end:
        start = int(args.start, 16)
        end = int(args.end, 16)
        sequential_search(start, end, args.checkpoint, args.stats, target_address)
    else:
        # Busca padrão no intervalo completo do puzzle
        print(f"Iniciando busca sequencial no intervalo completo do puzzle #{args.bits}...")
        print("AVISO: Isso pode levar muito tempo!")
        print("Pressione Ctrl+C para interromper e salvar checkpoint.")
        print()
        
        try:
            sequential_search(puzzle_start, puzzle_end, args.checkpoint, args.stats, target_address)
        except KeyboardInterrupt:
            print("\n\nBusca interrompida pelo usuário.")
            print(f"Checkpoint salvo em: {args.checkpoint}")
    
    print("\n" + "=" * 80)
    print("BUSCA CONCLUÍDA")
    print("=" * 80)

if __name__ == "__main__":
    main()

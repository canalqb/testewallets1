#!/usr/bin/env python3
"""
Bitcoin Address Derivation Tool
Ferramenta unificada para derivação de endereços Bitcoin a partir de chaves privadas

Este script fornece funções utilitárias para derivação de endereços Bitcoin,
usadas pelos outros scripts do projeto Bitcoin Puzzle Solver.

USO:
-----
# Derivar endereço de uma chave privada específica
python address_derivation.py --private-key 0x20000000000000000

# Derivar endereço de uma chave privada em formato WIF
python address_derivation.py --wif L5EZftvrYaSudio...

# Derivar endereço de uma chave privada em formato hexadecimal
python address_derivation.py --hex 20000000000000000...

# Derivar múltiplas chaves de um arquivo
python address_derivation.py --input-file keys.txt --output-file addresses.txt
"""

import hashlib
from typing import Tuple, Optional
import ecdsa
import base58

# Constantes Bitcoin
SECP256K1 = ecdsa.SECP256k1
BITCOIN_PUBKEY_HASH = b'\x00'  # Prefixo para endereços P2PKH
BITCOIN_SCRIPT_HASH = b'\x05'  # Prefixo para endereços P2SH

def private_key_to_public_key(private_key_int: int, compressed: bool = True) -> bytes:
    """
    Converter chave privada para chave pública usando secp256k1.
    
    Args:
        private_key_int: Chave privada como inteiro
        compressed: Se True, retorna chave pública comprimida (33 bytes)
                    Se False, retorna chave pública não comprimida (65 bytes)
        
    Returns:
        Chave pública (33 bytes comprimida ou 65 bytes não comprimida)
    """
    private_key_bytes = private_key_int.to_bytes(32, 'big')
    sk = ecdsa.SigningKey.from_string(private_key_bytes, curve=SECP256K1)
    vk = sk.get_verifying_key()
    
    if compressed:
        # Chave pública comprimida (33 bytes)
        if vk.pubkey.point.y() % 2 == 0:
            prefix = b'\x02'
        else:
            prefix = b'\x03'
        public_key = prefix + vk.pubkey.point.x().to_bytes(32, 'big')
    else:
        # Chave pública não comprimida (65 bytes)
        public_key = b'\x04' + vk.to_string()
    
    return public_key

def public_key_to_address(public_key: bytes, address_type: str = 'p2pkh') -> str:
    """
    Converter chave pública para endereço Bitcoin.
    
    Args:
        public_key: Chave pública (33 bytes comprimida ou 65 bytes não comprimida)
        address_type: Tipo de endereço ('p2pkh' ou 'p2sh')
        
    Returns:
        Endereço Bitcoin em formato Base58Check
    """
    sha256_hash = hashlib.sha256(public_key).digest()
    
    ripemd160 = hashlib.new('ripemd160')
    ripemd160.update(sha256_hash)
    hash160 = ripemd160.digest()
    
    if address_type == 'p2pkh':
        extended_hash = BITCOIN_PUBKEY_HASH + hash160
    elif address_type == 'p2sh':
        extended_hash = BITCOIN_SCRIPT_HASH + hash160
    else:
        raise ValueError(f"Tipo de endereço não suportado: {address_type}")
    
    checksum = hashlib.sha256(hashlib.sha256(extended_hash).digest()).digest()[:4]
    binary_address = extended_hash + checksum
    
    address = base58.b58encode(binary_address).decode('ascii')
    return address

def private_key_to_wif(private_key_int: int, compressed: bool = True) -> str:
    """
    Converter chave privada para formato WIF (Wallet Import Format).
    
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

def wif_to_private_key(wif: str) -> Tuple[int, bool]:
    """
    Converter formato WIF para chave privada.
    
    Args:
        wif: Chave privada em formato WIF
        
    Returns:
        Tuple (chave_privada_int, comprimido)
    """
    decoded = base58.b58decode(wif)
    
    # Remover prefixo (0x80) e checksum (últimos 4 bytes)
    if len(decoded) == 33:
        # Não comprimido
        private_key_bytes = decoded[1:33]
        compressed = False
    elif len(decoded) == 34:
        # Comprimido (último byte é 0x01)
        private_key_bytes = decoded[1:33]
        compressed = True
    else:
        raise ValueError("Formato WIF inválido")
    
    private_key_int = int.from_bytes(private_key_bytes, 'big')
    return private_key_int, compressed

def hex_to_private_key(hex_string: str) -> int:
    """
    Converter string hexadecimal para chave privada.
    
    Args:
        hex_string: String hexadecimal (com ou sem prefixo 0x)
        
    Returns:
        Chave privada como inteiro
    """
    hex_string = hex_string.replace('0x', '').replace('0X', '')
    return int(hex_string, 16)

def derive_all_formats(private_key_int: int) -> dict:
    """
    Derivar todos os formatos possíveis de uma chave privada.
    
    Args:
        private_key_int: Chave privada como inteiro
        
    Returns:
        Dicionário com todos os formatos derivados
    """
    # WIFs
    wif_compressed = private_key_to_wif(private_key_int, compressed=True)
    wif_uncompressed = private_key_to_wif(private_key_int, compressed=False)
    
    # Chaves públicas
    public_key_compressed = private_key_to_public_key(private_key_int, compressed=True)
    public_key_uncompressed = private_key_to_public_key(private_key_int, compressed=False)
    
    # Endereços P2PKH
    address_compressed = public_key_to_address(public_key_compressed, 'p2pkh')
    address_uncompressed = public_key_to_address(public_key_uncompressed, 'p2pkh')
    
    return {
        'private_key_hex': f'0x{private_key_int:x}',
        'private_key_decimal': private_key_int,
        'wif_compressed': wif_compressed,
        'wif_uncompressed': wif_uncompressed,
        'public_key_compressed': public_key_compressed.hex(),
        'public_key_uncompressed': public_key_uncompressed.hex(),
        'address_compressed': address_compressed,
        'address_uncompressed': address_uncompressed
    }

def print_derivation_info(private_key_int: int) -> None:
    """
    Imprimir informações completas de derivação de uma chave privada.
    
    Args:
        private_key_int: Chave privada como inteiro
    """
    info = derive_all_formats(private_key_int)
    
    print("=" * 80)
    print("BITCOIN ADDRESS DERIVATION INFO")
    print("=" * 80)
    print(f"Chave Privada (hex): {info['private_key_hex']}")
    print(f"Chave Privada (decimal): {info['private_key_decimal']}")
    print()
    print("WIF (Wallet Import Format):")
    print(f"  Comprimido: {info['wif_compressed']}")
    print(f"  Não Comprimido: {info['wif_uncompressed']}")
    print()
    print("Chave Pública (hex):")
    print(f"  Comprimida: {info['public_key_compressed']}")
    print(f"  Não Comprimida: {info['public_key_uncompressed']}")
    print()
    print("Endereço Bitcoin:")
    print(f"  Comprimido: {info['address_compressed']}")
    print(f"  Não Comprimido: {info['address_uncompressed']}")
    print("=" * 80)

def main():
    """Função principal."""
    import argparse
    
    parser = argparse.ArgumentParser(description='Bitcoin Address Derivation Tool')
    parser.add_argument('--private-key', type=str, default=None, help='Chave privada (hex)')
    parser.add_argument('--wif', type=str, default=None, help='Chave privada em formato WIF')
    parser.add_argument('--hex', type=str, default=None, help='Chave privada em formato hexadecimal')
    parser.add_argument('--input-file', type=str, default=None, help='Arquivo com chaves privadas')
    parser.add_argument('--output-file', type=str, default=None, help='Arquivo de saída')
    
    args = parser.parse_args()
    
    if args.private_key:
        private_key = int(args.private_key, 16)
        print_derivation_info(private_key)
    elif args.wif:
        private_key, compressed = wif_to_private_key(args.wif)
        print_derivation_info(private_key)
    elif args.hex:
        private_key = hex_to_private_key(args.hex)
        print_derivation_info(private_key)
    elif args.input_file:
        with open(args.input_file, 'r') as f:
            lines = f.readlines()
        
        results = []
        for line in lines:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            
            try:
                if line.startswith('L') or line.startswith('K') or line.startswith('5'):
                    private_key, _ = wif_to_private_key(line)
                else:
                    private_key = hex_to_private_key(line)
                
                info = derive_all_formats(private_key)
                results.append(info)
            except Exception as e:
                print(f"Erro ao processar linha: {line} - {e}")
        
        if args.output_file:
            with open(args.output_file, 'w') as f:
                for result in results:
                    f.write(f"Private Key: {result['private_key_hex']}\n")
                    f.write(f"WIF Compressed: {result['wif_compressed']}\n")
                    f.write(f"WIF Uncompressed: {result['wif_uncompressed']}\n")
                    f.write(f"Address Compressed: {result['address_compressed']}\n")
                    f.write(f"Address Uncompressed: {result['address_uncompressed']}\n")
                    f.write("-" * 80 + "\n")
            
            print(f"Resultados salvos em: {args.output_file}")
        else:
            for result in results:
                print_derivation_info(result['private_key_decimal'])
                print()
    else:
        # Exemplo de uso
        print("Uso:")
        print("  python address_derivation.py --private-key 0x20000000000000000")
        print("  python address_derivation.py --wif L5EZftvrYaSudio...")
        print("  python address_derivation.py --hex 20000000000000000...")
        print("  python address_derivation.py --input-file keys.txt --output-file addresses.txt")
        print()
        print("Exemplo:")
        example_key = 0x20000000000000000
        print_derivation_info(example_key)

if __name__ == "__main__":
    main()

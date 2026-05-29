#!/usr/bin/env python3
"""
Módulo compartilhado de utilitários Bitcoin para todos os scripts de puzzle solver.
Contém funções para conversão de chaves, geração de endereços e consulta de API.
"""

import hashlib
import ecdsa
import base58
import requests
from typing import Tuple, Optional

# Constantes Bitcoin
SECP256K1 = ecdsa.SECP256k1
BITCOIN_PUBKEY_HASH = b'\x00'
BITCOIN_SCRIPT_HASH = b'\x05'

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

def private_key_to_p2wpkh_address(private_key_int: int) -> str:
    """
    Gerar endereço P2WPKH nativo (SegWit v0) a partir de uma chave privada.
    
    Args:
        private_key_int: Chave privada como inteiro
        
    Returns:
        Endereço P2WPKH nativo (bc1q...)
    """
    private_key_bytes = private_key_int.to_bytes(32, 'big')
    sk = ecdsa.SigningKey.from_string(private_key_bytes, curve=SECP256K1)
    vk = sk.get_verifying_key()
    
    # Chave pública comprimida
    if vk.pubkey.point.y() % 2 == 0:
        prefix = b'\x02'
    else:
        prefix = b'\x03'
    public_key_compressed = prefix + vk.pubkey.point.x().to_bytes(32, 'big')
    
    # SHA256 da chave pública
    sha256_hash = hashlib.sha256(public_key_compressed).digest()
    
    # RIPEMD160 do SHA256
    ripemd160 = hashlib.new('ripemd160')
    ripemd160.update(sha256_hash)
    hash160 = ripemd160.digest()
    
    # Implementação simplificada de Bech32 encoding para P2WPKH
    hrp = 'bc'
    witver = 0
    
    # Convert data to 5-bit groups
    data = hash160
    converted = []
    acc = 0
    bits = 0
    for byte in data:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            converted.append((acc >> (bits - 5)) & 31)
            bits -= 5
    
    if bits > 0:
        converted.append((acc << (5 - bits)) & 31)
    
    # Add witness version
    converted = [witver] + converted
    
    # Bech32 character set
    CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
    
    # Expand HRP
    hrp_expanded = [ord(c) >> 5 for c in hrp] + [0]
    hrp_expanded.extend([ord(c) & 31 for c in hrp])
    
    # Create checksum
    values = hrp_expanded + converted
    polymod = 1
    for value in values:
        b = (polymod >> 25)
        polymod = ((polymod & 0x1FFFFFF) << 5) ^ value
        if b & 1: polymod ^= 0x3B6A57B2
        if b & 2: polymod ^= 0x26508E6D
        if b & 4: polymod ^= 0x1EA119FA
        if b & 8: polymod ^= 0x3D4233DD
        if b & 16: polymod ^= 0x2A1462B3
    
    polymod ^= 1
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    
    # Combine data and checksum
    combined = converted + checksum
    
    # Encode to characters
    address = hrp + '1' + ''.join([CHARSET[c] for c in combined])
    
    return address

def private_key_to_p2sh_p2wpkh_address(private_key_int: int) -> str:
    """
    Gerar endereço P2SH-P2WPKH (SegWit aninhado) a partir de uma chave privada.
    
    Args:
        private_key_int: Chave privada como inteiro
        
    Returns:
        Endereço P2SH-P2WPKH (3...)
    """
    private_key_bytes = private_key_int.to_bytes(32, 'big')
    sk = ecdsa.SigningKey.from_string(private_key_bytes, curve=SECP256K1)
    vk = sk.get_verifying_key()
    
    # Chave pública comprimida
    if vk.pubkey.point.y() % 2 == 0:
        prefix = b'\x02'
    else:
        prefix = b'\x03'
    public_key_compressed = prefix + vk.pubkey.point.x().to_bytes(32, 'big')
    
    # SHA256 da chave pública
    sha256_hash = hashlib.sha256(public_key_compressed).digest()
    
    # RIPEMD160 do SHA256
    ripemd160 = hashlib.new('ripemd160')
    ripemd160.update(sha256_hash)
    hash160 = ripemd160.digest()
    
    # Script de redirecionamento SegWit: OP_0 <20-byte hash>
    redeem_script = b'\x00\x14' + hash160
    
    # SHA256 do script de redirecionamento
    sha256_redeem = hashlib.sha256(redeem_script).digest()
    
    # RIPEMD160 do SHA256
    ripemd160_redeem = hashlib.new('ripemd160')
    ripemd160_redeem.update(sha256_redeem)
    hash160_redeem = ripemd160_redeem.digest()
    
    # Prefixo P2SH (0x05)
    extended_hash = BITCOIN_SCRIPT_HASH + hash160_redeem
    
    # Checksum
    checksum = hashlib.sha256(hashlib.sha256(extended_hash).digest()).digest()[:4]
    binary_address = extended_hash + checksum
    
    # Base58 encoding
    address = base58.b58encode(binary_address).decode('ascii')
    
    return address

def get_address_balance(address: str) -> str:
    """
    Consultar saldo de um endereço Bitcoin usando a API da Atomic Wallet.
    
    Args:
        address: Endereço Bitcoin
        
    Returns:
        Saldo em satoshis como string, ou "0" se falhar
    """
    try:
        url = f"https://bitcoin.atomicwallet.io/api/v2/address/{address}"
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            data = response.json()
            balance = data.get('balance', '0')
            return balance
        else:
            return "0"
    except Exception as e:
        return "0"

def get_addresses_batch(addresses: list) -> dict:
    """
    Consultar saldo de múltiplos endereços Bitcoin em lote usando a API da Atomic Wallet.
    
    Args:
        addresses: Lista de endereços Bitcoin
        
    Returns:
        Dicionário com endereço como chave e saldo como valor
    """
    balances = {}
    for address in addresses:
        balances[address] = get_address_balance(address)
    return balances

def generate_all_addresses(private_key_int: int) -> dict:
    """
    Gerar todos os tipos de endereços Bitcoin a partir de uma chave privada.
    
    Args:
        private_key_int: Chave privada como inteiro
        
    Returns:
        Dicionário com WIF e todos os tipos de endereços
    """
    wif_compressed = private_key_to_wif(private_key_int, compressed=True)
    wif_uncompressed = private_key_to_wif(private_key_int, compressed=False)
    
    # P2PKH (endereço legado)
    public_key_compressed = private_key_to_public_key(private_key_int)
    address_p2pkh = public_key_to_address(public_key_compressed)
    
    # P2PKH não comprimido
    private_key_bytes = private_key_int.to_bytes(32, 'big')
    sk = ecdsa.SigningKey.from_string(private_key_bytes, curve=SECP256K1)
    vk = sk.get_verifying_key()
    public_key_uncompressed = b'\x04' + vk.pubkey.point.x().to_bytes(32, 'big') + vk.pubkey.point.y().to_bytes(32, 'big')
    address_p2pkh_uncompressed = public_key_to_address(public_key_uncompressed)
    
    # P2SH-P2WPKH (SegWit aninhado)
    address_p2sh_p2wpkh = private_key_to_p2sh_p2wpkh_address(private_key_int)
    
    # P2WPKH nativo
    address_p2wpkh = private_key_to_p2wpkh_address(private_key_int)
    
    return {
        'wif_compressed': wif_compressed,
        'wif_uncompressed': wif_uncompressed,
        'address_p2pkh': address_p2pkh,
        'address_p2pkh_uncompressed': address_p2pkh_uncompressed,
        'address_p2sh_p2wpkh': address_p2sh_p2wpkh,
        'address_p2wpkh': address_p2wpkh
    }

def format_address_output(addresses: dict, balances: dict = None) -> str:
    """
    Formatar saída de endereços no formato padrão.
    
    Args:
        addresses: Dicionário com WIF e endereços
        balances: Dicionário opcional com saldos
        
    Returns:
        String formatada com todos os endereços
    """
    if balances is None:
        balances = {}
    
    wif_short = addresses['wif_compressed'][:20] + "..."
    
    lines = []
    lines.append(f"p2pkh:{wif_short} -> {addresses['address_p2pkh']} {balances.get(addresses['address_p2pkh'], '0')}")
    lines.append(f"p2wpkh-p2sh:{wif_short} -> {addresses['address_p2sh_p2wpkh']} {balances.get(addresses['address_p2sh_p2wpkh'], '0')}")
    lines.append(f"p2wpkh:{wif_short} -> {addresses['address_p2wpkh']} {balances.get(addresses['address_p2wpkh'], '0')}")
    
    return '\n'.join(lines)

def save_to_file(filename: str, content: str, output_dir: str = 'arquivosgerados') -> None:
    """
    Salvar conteúdo em arquivo na pasta de saída.
    
    Args:
        filename: Nome do arquivo
        content: Conteúdo a salvar
        output_dir: Diretório de saída (padrão: arquivosgerados)
    """
    import os
    filepath = os.path.join(output_dir, filename)
    with open(filepath, 'a') as f:
        f.write(content + '\n')

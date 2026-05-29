# =========================================================
# Bitcoin Puzzle Helper
# ---------------------------------------------------------
# Fluxo:
# 1. Recebe uma senha/frase
# 2. Faz SHA256
# 3. Usa o hash como private key
# 4. Gera endereço Bitcoin
# 5. Compara com endereço alvo
#
# Requer:
# pip install ecdsa base58
# =========================================================

import hashlib
import ecdsa
import base58

# ---------------------------------------------------------
# CONFIG
# ---------------------------------------------------------

TARGET_ADDRESS = "16eht5osxarvsX9rFBuNgey18N3TFxeE1P"

# ---------------------------------------------------------
# SHA256
# ---------------------------------------------------------

def sha256(data: str) -> bytes:
    return hashlib.sha256(data.encode()).digest()

# ---------------------------------------------------------
# PRIVATE KEY -> PUBLIC KEY
# ---------------------------------------------------------

def private_to_public(private_key_bytes: bytes) -> bytes:

    sk = ecdsa.SigningKey.from_string(
        private_key_bytes,
        curve=ecdsa.SECP256k1
    )

    vk = sk.verifying_key

    return b"\x04" + vk.to_string()

# ---------------------------------------------------------
# PUBLIC KEY -> BTC ADDRESS
# ---------------------------------------------------------

def public_to_address(public_key: bytes) -> str:

    sha = hashlib.sha256(public_key).digest()

    ripemd = hashlib.new('ripemd160')
    ripemd.update(sha)

    hashed_public = ripemd.digest()

    # Mainnet prefix
    versioned = b'\x00' + hashed_public

    checksum = hashlib.sha256(
        hashlib.sha256(versioned).digest()
    ).digest()[:4]

    binary_address = versioned + checksum

    return base58.b58encode(binary_address).decode()

# ---------------------------------------------------------
# PRIVATE KEY -> WIF
# ---------------------------------------------------------

def private_to_wif(private_key_bytes: bytes) -> str:

    extended = b'\x80' + private_key_bytes

    checksum = hashlib.sha256(
        hashlib.sha256(extended).digest()
    ).digest()[:4]

    final = extended + checksum

    return base58.b58encode(final).decode()

# ---------------------------------------------------------
# TESTA SENHA
# ---------------------------------------------------------

def test_password(password: str):

    print(f"\n[+] Senha: {password}")

    private_key = sha256(password)

    print("[+] SHA256:")
    print(private_key.hex())

    wif = private_to_wif(private_key)

    print("\n[+] WIF:")
    print(wif)

    public_key = private_to_public(private_key)

    address = public_to_address(public_key)

    print("\n[+] BTC Address:")
    print(address)

    if address == TARGET_ADDRESS:
        print("\n🎉 MATCH ENCONTRADO!")
    else:
        print("\n[-] Não corresponde.")

# ---------------------------------------------------------
# MAIN
# ---------------------------------------------------------

if __name__ == "__main__":

    while True:

        pwd = input("\nDigite a senha/frase: ")

        if pwd.lower() == "exit":
            break

        test_password(pwd)
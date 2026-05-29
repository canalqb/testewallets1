#!/usr/bin/env python3
"""
Conversor de Mini Private Key Bitcoin

O formato de mini private key é usado para aplicações críticas de espaço como
códigos QR e bitcoins físicos.

IMPORTANTE: A conversão de private key completa para mini key é UNIDIRECIONAL.
Você não pode converter uma private key existente em uma mini key.
Mini keys devem ser geradas do zero usando força bruta.

USO:
-----
# Converter uma mini key existente para private key e formatos WIF
python mini_private_key_converter.py <mini_key>

# Gerar uma mini key aleatória única
python mini_private_key_converter.py --generate

# Gerar lote de mini keys aleatórias (padrão: LOOP_COUNT chaves)
python mini_private_key_converter.py --batch [quantidade] [arquivo_saida]

# Gerar mini keys sequencialmente dentro de um range (2^n a 2^(n+1)-1)
python mini_private_key_converter.py --sequential
# Ou especificar quantidade e arquivo de saída
python mini_private_key_converter.py --sequential [quantidade] [arquivo_saida]

# Gerar mini keys em escala (n=1 a n=256, cada em arquivo separado)
python mini_private_key_converter.py --scale
# Ou especificar n_inicial, n_final, e quantidade
python mini_private_key_converter.py --scale [n_inicial] [n_final] [quantidade]

EXEMPLOS:
--------
# Converter uma mini key
python mini_private_key_converter.py Sj3HoR4AK1DeModojWhWsXiH2cuL9g

# Gerar 100 mini keys aleatórias
python mini_private_key_converter.py --batch 100 chaves_aleatorias.txt

# Gerar mini keys para range n=50
python mini_private_key_converter.py --sequential

# Gerar mini keys para n=1 a n=10 com 100 chaves cada
python mini_private_key_converter.py --scale 1 10 100

# Gerar mini keys para n=1 a n=256 com LOOP_COUNT chaves cada
python mini_private_key_converter.py --scale
"""

import hashlib
import secrets
import psutil
import os

# Variável de loop - quantidade de chaves a gerar
LOOP_COUNT = 10000

BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def get_memory_usage():
    """Obter o uso atual de memória do processo em MB."""
    process = psutil.Process(os.getpid())
    mem_info = process.memory_info()
    return mem_info.rss / 1024 / 1024  # Convert to MB


def base58_encode(data: bytes) -> str:
    """Codificar bytes para Base58."""
    n = int.from_bytes(data, 'big')
    result = ''
    while n > 0:
        n, remainder = divmod(n, 58)
        result = BASE58[remainder] + result
    # Add leading zeros
    for byte in data:
        if byte == 0:
            result = '1' + result
        else:
            break
    return result


def base58_decode(s: str) -> bytes:
    """Decodificar string Base58 para bytes."""
    n = 0
    for char in s:
        n = n * 58 + BASE58.index(char)
    # Convert to bytes
    result = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    # Handle leading zeros
    for char in s:
        if char == '1':
            result = b'\x00' + result
        else:
            break
    return result


def private_key_to_wif(private_key_hex: str, compressed: bool = True) -> str:
    """
    Converter uma private key (hex) para Wallet Import Format (WIF).
    
    Args:
        private_key_hex: String hex de 64 caracteres
        compressed: Se True, gerar WIF comprimido (prefixo K/L), senão não comprimido (prefixo 5)
        
    Returns:
        Private key codificada em WIF
    """
    # Convert hex to bytes
    private_key_bytes = bytes.fromhex(private_key_hex)
    
    # Add prefix (0x80 for mainnet)
    if compressed:
        # Compressed: 0x80 + private_key + 0x01
        extended_key = b'\x80' + private_key_bytes + b'\x01'
    else:
        # Uncompressed: 0x80 + private_key
        extended_key = b'\x80' + private_key_bytes
    
    # Calculate checksum (first 4 bytes of SHA256(SHA256(extended_key)))
    checksum = hashlib.sha256(hashlib.sha256(extended_key).digest()).digest()[:4]
    
    # Append checksum
    final_key = extended_key + checksum
    
    # Base58 encode
    return base58_encode(final_key)


def check_mini_key(mini_key: str) -> bool:
    """
    Verificar se uma mini private key é válida.
    
    Args:
        mini_key: String de mini private key (30 caracteres começando com 'S')
        
    Returns:
        True se válida, False caso contrário
    """
    if len(mini_key) != 30:
        return False
    
    if not mini_key.startswith('S'):
        return False
    
    # Check if all characters are valid Base58
    for char in mini_key:
        if char not in BASE58:
            return False
    
    # Validate check character: SHA256(mini_key + '?')[0] must be 0x00
    test_string = mini_key + '?'
    hash_result = hashlib.sha256(test_string.encode('ascii')).digest()
    
    return hash_result[0] == 0x00


def mini_private_key_to_private(mini_key: str) -> str:
    """
    Converter uma mini private key para private key padrão (formato hex).
    
    A private key é derivada calculando SHA256 da mini key (sem '?').
    
    Args:
        mini_key: String de mini private key (30 caracteres começando com 'S')
        
    Returns:
        String hex de 64 caracteres representando a private key
        
    Raises:
        ValueError: Se a mini key for inválida
    """
    if not check_mini_key(mini_key):
        raise ValueError("Invalid mini private key")
    
    # The private key is SHA256 of the mini key (without the '?')
    private_key = hashlib.sha256(mini_key.encode('ascii')).hexdigest()
    
    return private_key


def generate_mini_private_key() -> tuple[str, str]:
    """
    Gerar uma nova mini private key aleatória e sua private key correspondente.
    
    Mini keys são geradas por força bruta: criar strings aleatórias de 30 caracteres
    começando com 'S' e manter apenas as que passam na verificação SHA256.
    Aproximadamente 99% dos candidatos são rejeitados.
    
    Returns:
        Tupla de (mini_private_key, private_key_hex)
    """
    while True:
        # Generate random 29 characters (plus 'S' prefix = 30 total)
        random_chars = ''.join([
            BASE58[secrets.randbelow(len(BASE58))]
            for _ in range(29)
        ])
        candidate = 'S' + random_chars
        
        # Check if valid
        if check_mini_key(candidate):
            # Derive the private key
            private_key = mini_private_key_to_private(candidate)
            return candidate, private_key


def number_to_mini_key(n: int) -> str:
    """
    Converter um número para formato de candidato a mini key.
    
    Args:
        n: Número para converter
        
    Returns:
        String de 30 caracteres começando com 'S'
    """
    # Convert number to bytes (big-endian)
    byte_length = (n.bit_length() + 7) // 8
    data = n.to_bytes(byte_length, 'big')
    
    # Base58 encode
    encoded = base58_encode(data)
    
    # Ensure it starts with 'S' and is 30 characters
    # If not, pad or adjust
    if not encoded.startswith('S'):
        # Add 'S' prefix and adjust length
        encoded = 'S' + encoded[:29]
    
    # Ensure exactly 30 characters
    if len(encoded) < 30:
        encoded = encoded.ljust(30, BASE58[0])
    elif len(encoded) > 30:
        encoded = encoded[:30]
    
    return encoded


def mini_key_to_integer(mini_key: str) -> list:
    """
    Tentar extrair o inteiro original de uma mini key testando em cada range de n.
    
    Isso testa a mini key em cada range de n (1 a 256) para encontrar onde ela se encaixa.
    
    Args:
        mini_key: A mini key para decodificar
        
    Returns:
        Lista de tuplas (n, start, end, number) onde a mini key se encaixa no range
    """
    try:
        # Remove 'S' prefix
        without_prefix = mini_key[1:]
        
        # Try to decode as base58 (this is approximate)
        decoded = base58_decode(without_prefix)
        
        # Convert to integer
        number = int.from_bytes(decoded, 'big')
        
        # Retornar apenas os ranges onde o número se encaixa
        ranges = []
        for n in range(1, 257):
            start = 2 ** n
            end = 2 ** (n + 1) - 1
            
            # Validar se o inteiro está dentro do range
            if start <= number <= end:
                ranges.append((n, start, end, number))
        
        return ranges
    except:
        return []


def generate_batch_mini_keys_sequential(n: int, count: int = 100, output_file: str = "mini_keys_batch.txt") -> None:
    """
    Gerar mini private keys convertendo limites de range e encontrando intermediários.
    
    Args:
        n: Potência de 2 para início do range (2**n a 2**(n+1)-1)
        count: Número de mini keys para gerar
        output_file: Arquivo para salvar os resultados
    """
    start = 2 ** n
    end = 2 ** (n + 1) - 1
    
    # Mostrar uso de memória inicial
    mem_start = get_memory_usage()
    print(f"Gerando {count} mini private keys por divisão de range...")
    print(f"Range: {start} a {end} (2^{n} a 2^{n+1}-1)")
    print(f"Uso de memória inicial: {mem_start:.2f} MB")
    print()
    
    # Calcular o passo numérico
    step = (end - start) // count if count > 0 else 1
    
    keys = []
    found = 0
    attempts = 0
    file_index = 1
    mem_limit_mb = 10  # Limite de aumento de memória em MB para criar novo arquivo
    base_filename = output_file.rsplit('.', 1)[0] if '.' in output_file else output_file
    file_extension = output_file.rsplit('.', 1)[1] if '.' in output_file else 'txt'
    
    def save_keys_to_file(keys_to_save, filename, current_file_index):
        """Salvar chaves em arquivo e limpar memória."""
        if not keys_to_save:
            return
        
        # Criar nome do arquivo com sufixo
        if current_file_index == 1:
            actual_filename = output_file
        else:
            actual_filename = f"{base_filename}_{current_file_index}.{file_extension}"
        
        with open(actual_filename, 'w') as f:
            f.write("Bitcoin Mini Private Keys Batch\n")
            f.write("=" * 80 + "\n")
            f.write(f"n = {n}\n")
            f.write(f"n+1 = {n + 1}\n")
            f.write(f"inicio = 2^{n} = {start}\n")
            f.write(f"fim = 2^{n+1}-1 = {end}\n")
            f.write(f"passo inicial = {(end - start) // count if count > 0 else 1}\n")
            f.write(f"arquivo parte = {current_file_index}\n")
            f.write("=" * 80 + "\n\n")
            
            for key in keys_to_save:
                f.write(f"Mini Key:        {key['mini_key']}\n")
                f.write(f"Private Key (hex): {key['private_key_hex']}\n")
                f.write(f"inteiro: {key['integer']}\n")
                f.write(f"p2pkh:{key['wif_compressed']}\n")
                f.write(f"p2wpkh-p2sh:{key['wif_compressed']}\n")
                f.write(f"p2wpkh:{key['wif_compressed']}\n")
                f.write(f"WIF Uncompressed: {key['wif_uncompressed']}\n")
                f.write("-" * 80 + "\n\n")
        
        print(f"\n  ✓ {len(keys_to_save)} chaves salvas em '{actual_filename}'")
    
    while found < count:
        for i in range(count):
            # Calcular o número intermediário
            current = start + (i * step)
            
            # Converter para mini key
            candidate = number_to_mini_key(current)
            
            # Validar mini key (sem olhar para o inteiro)
            if check_mini_key(candidate):
                private_key = mini_private_key_to_private(candidate)
                wif_compressed = private_key_to_wif(private_key, compressed=True)
                wif_uncompressed = private_key_to_wif(private_key, compressed=False)
                
                keys.append({
                    'index': found + 1,
                    'mini_key': candidate,
                    'private_key_hex': private_key,
                    'wif_compressed': wif_compressed,
                    'wif_uncompressed': wif_uncompressed,
                    'integer': current
                })
                
                found += 1
                
                if found % 10 == 0:
                    mem_current = get_memory_usage()
                    print(f"Geradas {found}/{count} keys... Memória: {mem_current:.2f} MB", end='\r')
                    
                    # Verificar se atingiu limite de aumento de memória
                    if mem_current - mem_start > mem_limit_mb:
                        print(f"\n  Limite de memória atingido (+{mem_limit_mb} MB). Salvando arquivo {file_index}...")
                        save_keys_to_file(keys, output_file, file_index)
                        keys = []  # Limpar memória
                        file_index += 1
                        import gc
                        gc.collect()  # Forçar coleta de lixo
                
                if found >= count:
                    break
        
        # Se não encontrou suficientes, ajustar o passo para buscar em posições diferentes
        if found < count:
            step = step // 2 if step > 1 else 1
            if step == 0:
                break
        
        attempts += 1
        if attempts > 100:
            print(f"\nAviso: Limite de tentativas atingido. Encontradas {found} chaves.")
            break
    
    # Salvar chaves restantes se houver
    if keys:
        save_keys_to_file(keys, output_file, file_index)
    
    # Mostrar uso de memória final
    mem_end = get_memory_usage()
    mem_used = mem_end - mem_start
    
    print(f"\n✓ Concluído! {found} mini keys geradas em {file_index} arquivo(s)")
    print(f"Uso de memória final: {mem_end:.2f} MB")
    print(f"Memória utilizada: {mem_used:.2f} MB")


def generate_batch_mini_keys_scale(start_n: int = 1, end_n: int = 256, count: int = 100) -> None:
    """
    Gerar mini private keys para um range de valores de n, cada em arquivo separado.
    
    Args:
        start_n: Valor inicial de n (padrão: 1)
        end_n: Valor final de n (padrão: 256)
        count: Número de mini keys para gerar por valor de n
    """
    print(f"Gerando mini keys em escala: n={start_n} até n={end_n}")
    print(f"Quantidade por n: {count}")
    print(f"Total de arquivos: {end_n - start_n + 1}")
    print(f"Isso pode levar muito tempo...")
    print()
    
    total_files = end_n - start_n + 1
    success_count = 0
    
    # Criar arquivo de relatório
    report_file = "relatorio_escala.txt"
    report_data = []
    
    for n in range(start_n, end_n + 1):
        output_file = f"mini_keys_n={n}.txt"
        
        print(f"\n{'='*80}")
        print(f"Processando n={n} ({n - start_n + 1}/{total_files})")
        print(f"{'='*80}")
        
        try:
            # Chamar a função de geração para este n específico
            start = 2 ** n
            end = 2 ** (n + 1) - 1
            step = (end - start) // count if count > 0 else 1
            
            keys = []
            found = 0
            attempts = 0
            
            while found < count:
                for i in range(count):
                    current = start + (i * step)
                    candidate = number_to_mini_key(current)
                    
                    if check_mini_key(candidate):
                        private_key = mini_private_key_to_private(candidate)
                        wif_compressed = private_key_to_wif(private_key, compressed=True)
                        wif_uncompressed = private_key_to_wif(private_key, compressed=False)
                        
                        keys.append({
                            'index': found + 1,
                            'mini_key': candidate,
                            'private_key_hex': private_key,
                            'wif_compressed': wif_compressed,
                            'wif_uncompressed': wif_uncompressed,
                            'integer': current
                        })
                        
                        found += 1
                        
                        if found % 10 == 0:
                            mem_current = get_memory_usage()
                            print(f"  n={n}: Geradas {found}/{count} keys... Memória: {mem_current:.2f} MB", end='\r')
                        
                        if found >= count:
                            break
                
                if found < count:
                    step = step // 2 if step > 1 else 1
                    if step == 0:
                        break
                
                attempts += 1
                if attempts > 100:
                    print(f"\n  n={n}: Limite de tentativas atingido. Encontradas {found} chaves.")
                    break
            
            # Save to file
            with open(output_file, 'w') as f:
                f.write("Bitcoin Mini Private Keys Batch\n")
                f.write("=" * 80 + "\n")
                f.write(f"n = {n}\n")
                f.write(f"n+1 = {n + 1}\n")
                f.write(f"inicio = 2^{n} = {start}\n")
                f.write(f"fim = 2^{n+1}-1 = {end}\n")
                f.write(f"passo inicial = {(end - start) // count if count > 0 else 1}\n")
                f.write("=" * 80 + "\n\n")
                
                for key in keys:
                    f.write(f"Mini Key:        {key['mini_key']}\n")
                    f.write(f"Private Key (hex): {key['private_key_hex']}\n")
                    f.write(f"inteiro: {key['integer']}\n")
                    f.write(f"p2pkh:{key['wif_compressed']}\n")
                    f.write(f"p2wpkh-p2sh:{key['wif_compressed']}\n")
                    f.write(f"p2wpkh:{key['wif_compressed']}\n")
                    f.write(f"WIF Uncompressed: {key['wif_uncompressed']}\n")
                    f.write("-" * 80 + "\n\n")
            
            print(f"\n  n={n}: ✓ {found} mini keys salvas em '{output_file}'")
            success_count += 1
            
            # Adicionar dados ao relatório
            report_data.append({
                'n': n,
                'found': found,
                'requested': count,
                'file': output_file,
                'start': start,
                'end': end,
                'success': True
            })
            
        except Exception as e:
            print(f"\n  n={n}: ✗ Erro: {e}")
            
            # Adicionar dados ao relatório (com erro)
            report_data.append({
                'n': n,
                'found': 0,
                'requested': count,
                'file': output_file,
                'start': start,
                'end': end,
                'success': False,
                'error': str(e)
            })
    
    # Salvar relatório
    with open(report_file, 'w', encoding='utf-8') as f:
        f.write("Relatório de Geração de Mini Keys em Escala\n")
        f.write("=" * 80 + "\n")
        f.write(f"Range de n: {start_n} a {end_n}\n")
        f.write(f"Quantidade solicitada por n: {count}\n")
        f.write(f"Total de ranges processados: {total_files}\n")
        f.write(f"Arquivos gerados com sucesso: {success_count}/{total_files}\n")
        f.write("=" * 80 + "\n\n")
        
        total_found = 0
        total_requested = total_files * count
        
        f.write("Estatísticas por Range:\n")
        f.write("-" * 80 + "\n")
        f.write(f"{'n':<5} | {'Encontradas':<12} | {'Solicitadas':<12} | {'Arquivo':<25} | {'Status':<10}\n")
        f.write("-" * 80 + "\n")
        
        for data in report_data:
            status = "Sucesso" if data['success'] else "Erro"
            f.write(f"{data['n']:<5} | {data['found']:<12} | {data['requested']:<12} | {data['file']:<25} | {status:<10}\n")
            total_found += data['found']
        
        f.write("-" * 80 + "\n")
        f.write(f"{'TOTAL':<5} | {total_found:<12} | {total_requested:<12} | {'':<25} | {'':<10}\n")
        f.write("=" * 80 + "\n\n")
        
        f.write("Detalhes por Range:\n")
        f.write("=" * 80 + "\n")
        
        for data in report_data:
            f.write(f"\nRange n={data['n']}:\n")
            f.write(f"  Início: 2^{data['n']} = {data['start']}\n")
            f.write(f"  Fim: 2^{data['n']+1}-1 = {data['end']}\n")
            f.write(f"  Mini keys encontradas: {data['found']}/{data['requested']}\n")
            f.write(f"  Arquivo: {data['file']}\n")
            if data['success']:
                f.write(f"  Status: Sucesso\n")
            else:
                f.write(f"  Status: Erro - {data.get('error', 'Desconhecido')}\n")
            f.write("-" * 80 + "\n")
    
    print(f"\n{'='*80}")
    print(f"Processamento concluído!")
    print(f"Arquivos gerados com sucesso: {success_count}/{total_files}")
    print(f"Relatório salvo em '{report_file}'")
    print(f"{'='*80}")


def main():
    """Função principal com exemplo de uso."""
    print("Conversor de Mini Private Key Bitcoin")
    print("=" * 50)
    print()
    print("IMPORTANTE: A conversão de private key para mini key é UNIDIRECIONAL.")
    print("Você não pode converter uma private key existente em uma mini key.")
    print("Mini keys devem ser geradas do zero usando força bruta.")
    print()
    
    # Exemplo: Gerar uma nova mini private key
    print("Gerando uma nova mini private key aleatória...")
    print("(Isso pode levar um momento pois ~99% dos candidatos são rejeitados)")
    print()
    
    try:
        new_mini, new_private = generate_mini_private_key()
        print(f"✓ Mini Private Key Gerada: {new_mini}")
        print(f"✓ Private Key Derivada (hex): {new_private}")
        print()
        
        # Verificar convertendo de volta
        print("Verificando conversão...")
        verified_private = mini_private_key_to_private(new_mini)
        if verified_private == new_private:
            print("✓ Verificação bem-sucedida!")
        else:
            print("✗ Verificação falhou!")
            
    except Exception as e:
        print(f"Erro ao gerar nova chave: {e}")
    
    print()
    print("=" * 50)
    print()
    print("Para converter uma mini private key existente para private key:")
    print("  python mini_private_key_converter.py <mini_key>")
    print()
    print("Para gerar uma nova mini private key:")
    print("  python mini_private_key_converter.py --generate")


def find_power_of_2_range(number: int) -> tuple[int, int, int, int]:
    """
    Encontrar o range de potência de 2 ao redor de um número.
    
    Args:
        number: O número para encontrar o range
        
    Returns:
        Tupla de (n, n+1, start, end) onde:
        - n: expoente para limite inferior (2^n)
        - n+1: expoente para limite superior (2^(n+1)-1)
        - start: 2^n
        - end: 2^(n+1)-1
    """
    if number <= 0:
        return 0, 1, 1, 1
    
    # Find n such that 2^n <= number < 2^(n+1)
    n = number.bit_length() - 1
    start = 2 ** n
    end = 2 ** (n + 1) - 1
    
    return n, n + 1, start, end


def save_single_mini_key_info(mini_key: str, output_file: str = "mini_key_info.txt") -> None:
    """
    Salvar informações da mini key com range de potência de 2 em um arquivo.
    
    Args:
        mini_key: A mini key para analisar
        output_file: Arquivo para salvar os resultados
    """
    # Convert mini key to private key
    private_key = mini_private_key_to_private(mini_key)
    
    # Try to extract the integer from mini key and find all possible ranges
    ranges = mini_key_to_integer(mini_key)
    
    # If extraction failed or returned empty list, use private key integer
    if not ranges:
        private_key_int = int(private_key, 16)
        n, n_plus_1, start, end = find_power_of_2_range(private_key_int)
        ranges = [(n, start, end, private_key_int)]
    
    # Get WIF formats
    wif_compressed = private_key_to_wif(private_key, compressed=True)
    wif_uncompressed = private_key_to_wif(private_key, compressed=False)
    
    # Save to file
    with open(output_file, 'w') as f:
        for n, start, end, number in ranges:
            f.write(f"Range n={n}: 2^{n} = {start} a 2^{n+1}-1 = {end}\n")
            f.write(f"Private Key (hex): {private_key}\n")
            f.write(f"inteiro: {number}\n")
            f.write(f"p2pkh:{wif_compressed}\n")
            f.write(f"p2wpkh-p2sh:{wif_compressed}\n")
            f.write(f"p2wpkh:{wif_compressed}\n")
            f.write(f"WIF Uncompressed: {wif_uncompressed}\n")
            f.write("-" * 80 + "\n")
    
    print(f"✓ Informações salvas em '{output_file}'")
    print(f"\nMini Key: {mini_key}")
    print(f"Private Key (hex): {private_key}")
    print(f"\nRanges onde a mini key se encaixa:")
    print("=" * 80)
    for n, start, end, number in ranges:
        print(f"Range n={n}: 2^{n} = {start} a 2^{n+1}-1 = {end}")
        print(f"  Inteiro: {number}")
    print("=" * 80)
    print(f"\nWIFs:")
    print(f"  p2pkh:          {wif_compressed}")
    print(f"  p2wpkh-p2sh:     {wif_compressed}")
    print(f"  p2wpkh:          {wif_compressed}")
    print(f"  WIF Uncompressed: {wif_uncompressed}")


def main_with_args():
    """Tratar argumentos de linha de comando."""
    import sys
    
    if len(sys.argv) < 2:
        main()
        return
    
    if sys.argv[1] == "--generate":
        print("Gerando nova mini private key...")
        mini_key, private_key = generate_mini_private_key()
        print(f"Mini Private Key: {mini_key}")
        print(f"Private Key (hex): {private_key}")
        print(f"WIF Comprimido:   {private_key_to_wif(private_key, compressed=True)}")
        print(f"WIF Não Comprimido: {private_key_to_wif(private_key, compressed=False)}")
    elif sys.argv[1] == "--batch":
        # Gerar lote de mini keys (aleatórias)
        count = LOOP_COUNT
        output_file = "mini_keys_batch.txt"
        
        if len(sys.argv) > 2:
            try:
                count = int(sys.argv[2])
            except ValueError:
                print("Erro: quantidade deve ser um número")
                sys.exit(1)
        
        if len(sys.argv) > 3:
            output_file = sys.argv[3]
        
        generate_batch_mini_keys(count, output_file)
    elif sys.argv[1] == "--sequential":
        # Gerar mini keys sequencialmente dentro de um range
        n = int(input("Digite o valor de n para o range (2^n a 2^(n+1)-1): "))
        count = LOOP_COUNT
        output_file = "mini_keys_batch.txt"
        
        if len(sys.argv) > 2:
            try:
                count = int(sys.argv[2])
            except ValueError:
                pass  # Usar padrão se não for número
        
        if len(sys.argv) > 3:
            output_file = sys.argv[3]
        
        generate_batch_mini_keys_sequential(n, count, output_file)
    elif sys.argv[1] == "--scale":
        # Gerar mini keys em escala (n=1 a n=256)
        start_n = 1
        end_n = 256
        count = LOOP_COUNT
        
        if len(sys.argv) > 2:
            try:
                start_n = int(sys.argv[2])
            except ValueError:
                pass
        
        if len(sys.argv) > 3:
            try:
                end_n = int(sys.argv[3])
            except ValueError:
                pass
        
        if len(sys.argv) > 4:
            try:
                count = int(sys.argv[4])
            except ValueError:
                pass
        
        generate_batch_mini_keys_scale(start_n, end_n, count)
    else:
        # Assumir que é uma mini key para converter
        mini_key = sys.argv[1]
        try:
            save_single_mini_key_info(mini_key)
        except ValueError as e:
            print(f"Erro: {e}")
            sys.exit(1)


if __name__ == "__main__":
    main_with_args()

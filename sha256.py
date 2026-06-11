"""
SHA-256 — Implementação pura em Python
Baseada no padrão FIPS 180-4
Sem uso de bibliotecas externas (nem hashlib)
Disciplina: Criptografia e Segurança de Sistemas Computacionais
"""

import struct


# Primeiros 32 bits da parte fracionária da raiz cúbica
# dos primeiros 64 números primos
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

# Primeiros 32 bits da parte fracionária da raiz quadrada
# dos primeiros 8 números primos (2,3,5,7,11,13,17,19)
H0 = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

MASK32 = 0xFFFFFFFF


def rotr(x: int, n: int) -> int:
    """Rotação circular à direita de n bits em uma palavra de 32 bits."""
    return ((x >> n) | (x << (32 - n))) & MASK32

def sigma0(x: int) -> int:
    """σ₀: usada na expansão da agenda de mensagem."""
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)

def sigma1(x: int) -> int:
    """σ₁: usada na expansão da agenda de mensagem."""
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)

def SIGMA0(x: int) -> int:
    """Σ₀: usada na função de compressão."""
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)

def SIGMA1(x: int) -> int:
    """Σ₁: usada na função de compressão."""
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)

def Ch(x: int, y: int, z: int) -> int:
    """Choose: escolhe bits de y onde x=1, e de z onde x=0."""
    return (x & y) ^ (~x & z) & MASK32

def Maj(x: int, y: int, z: int) -> int:
    """Majority: retorna o bit majoritário entre x, y e z."""
    return (x & y) ^ (x & z) ^ (y & z)

def add32(*args: int) -> int:
    """Soma módulo 2³²."""
    return sum(args) & MASK32


def pad_message(msg_bytes: bytes) -> bytes:
    """
    Aplica o padding FIPS 180-4:
    1. Adiciona bit '1' (byte 0x80)
    2. Adiciona zeros até comprimento ≡ 448 (mod 512) bits
    3. Adiciona o comprimento original em 64 bits big-endian
    """
    L = len(msg_bytes) * 8
    msg = bytearray(msg_bytes)
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0x00)
    msg += struct.pack(">Q", L)
    return bytes(msg)


def sha256(message) -> str:
    """
    Calcula o hash SHA-256 de uma mensagem.

    Args:
        message: string ou bytes

    Returns:
        Hash SHA-256 como string hexadecimal de 64 caracteres
    """
    if isinstance(message, str):
        msg_bytes = message.encode("utf-8")
    else:
        msg_bytes = message

    padded = pad_message(msg_bytes)
    H = list(H0)

    for i in range(len(padded) // 64):
        bloco = padded[i * 64:(i + 1) * 64]

        # W[0..15] vêm diretamente do bloco; W[16..63] são calculados
        W = [0] * 64
        for t in range(16):
            W[t] = struct.unpack(">I", bloco[t * 4:t * 4 + 4])[0]
        for t in range(16, 64):
            W[t] = add32(sigma1(W[t-2]), W[t-7], sigma0(W[t-15]), W[t-16])

        a, b, c, d, e, f, g, h = H

        # 64 rodadas de compressão
        for t in range(64):
            T1 = add32(h, SIGMA1(e), Ch(e, f, g), K[t], W[t])
            T2 = add32(SIGMA0(a), Maj(a, b, c))
            h=g; g=f; f=e; e=add32(d, T1)
            d=c; c=b; b=a; a=add32(T1, T2)

        # Adiciona os valores comprimidos aos registradores acumulados
        H[0]=add32(H[0],a); H[1]=add32(H[1],b)
        H[2]=add32(H[2],c); H[3]=add32(H[3],d)
        H[4]=add32(H[4],e); H[5]=add32(H[5],f)
        H[6]=add32(H[6],g); H[7]=add32(H[7],h)

    return "".join(f"{v:08x}" for v in H)


def verificar_implementacao():
    """Verifica a implementação contra valores conhecidos (hashlib)."""
    import hashlib
    casos = [
        "", "abc", "hello world",
        "The quick brown fox jumps over the lazy dog",
        "SHA-256 implementado em Python puro!",
        "a" * 55, "a" * 56, "a" * 64, "a" * 1000,
    ]
    print("=" * 70)
    print("  VERIFICAÇÃO DA IMPLEMENTAÇÃO SHA-256")
    print("  Comparando com hashlib (implementação de referência)")
    print("=" * 70)
    todos_ok = True
    for msg in casos:
        res = sha256(msg)
        ref = hashlib.sha256(msg.encode()).hexdigest()
        ok  = res == ref
        if not ok:
            todos_ok = False
        status  = "✓" if ok else "✗ ERRO"
        preview = repr(msg[:20] + ("..." if len(msg) > 20 else ""))
        print(f"  {status}  {preview:<28}  →  {res[:16]}...")
    print()
    print("  Todos os testes passaram!" if todos_ok else "  ATENÇÃO: Alguns testes falharam!")
    print()


def demonstrar_algoritmo():
    """Mostra os detalhes internos passo a passo para 'abc'."""
    msg = "abc"
    msg_bytes = msg.encode("utf-8")

    print("=" * 70)
    print("  DEMONSTRAÇÃO PASSO A PASSO — SHA-256('abc')")
    print("=" * 70)

    print(f"\n[1] Mensagem original: '{msg}'")
    print(f"    Bytes (hex): {msg_bytes.hex()}")
    print(f"    Comprimento: {len(msg_bytes)} bytes = {len(msg_bytes)*8} bits")

    padded = pad_message(msg_bytes)
    print(f"\n[2] Após padding:")
    print(f"    Comprimento: {len(padded)} bytes ({len(padded)//64} bloco(s) de 512 bits)")
    hex_pad = padded.hex()
    print(f"    {hex_pad[:32]}  ← dados + 0x80")
    print(f"    {hex_pad[32:96]}  ← zeros")
    print(f"    {hex_pad[96:]}  ← comprimento (64 bits)")

    W = [0] * 64
    for t in range(16):
        W[t] = struct.unpack(">I", padded[t*4:t*4+4])[0]
    for t in range(16, 64):
        W[t] = add32(sigma1(W[t-2]), W[t-7], sigma0(W[t-15]), W[t-16])

    print(f"\n[3] Agenda de mensagem W[0..15]:")
    for t in range(16):
        print(f"    W[{t:02d}] = {W[t]:08x}")
    print(f"\n    W[16..19] (calculados via σ₀, σ₁):")
    for t in range(16, 20):
        print(f"    W[{t:02d}] = {W[t]:08x}")

    print(f"\n[4] Registradores iniciais H[0..7]:")
    for i, v in enumerate(H0):
        print(f"    H[{i}] = {v:08x}")

    a, b, c, d, e, f, g, h = H0
    print(f"\n[5] Primeiras 4 rodadas de compressão:")
    print(f"    {'t':>3}  {'a':>10}  {'e':>10}  {'T1':>10}  {'T2':>10}")
    print(f"    {'-'*46}")
    for t in range(4):
        T1 = add32(h, SIGMA1(e), Ch(e,f,g), K[t], W[t])
        T2 = add32(SIGMA0(a), Maj(a,b,c))
        h=g; g=f; f=e; e=add32(d,T1)
        d=c; c=b; b=a; a=add32(T1,T2)
        print(f"    {t:>3}  {a:>10x}  {e:>10x}  {T1:>10x}  {T2:>10x}")

    print(f"\n[6] Hash SHA-256 final:")
    print(f"    sha256('abc') = {sha256(msg)}")
    print()


def efeito_avalanche():
    """Demonstra que uma mudança mínima na entrada muda ~50% dos bits."""
    print("=" * 70)
    print("  EFEITO AVALANCHE")
    print("  Uma mudança mínima na entrada → ~50% dos bits mudam na saída")
    print("=" * 70)
    pares = [
        ("hello world", "Hello world"),
        ("abc",         "abd"),
        ("sha256",      "sha257"),
    ]
    for m1, m2 in pares:
        h1 = sha256(m1)
        h2 = sha256(m2)
        bits_diff = sum(bin(int(c1,16)^int(c2,16)).count("1") for c1,c2 in zip(h1,h2))
        pct = bits_diff / 256 * 100
        print(f"\n  '{m1}' → {h1[:32]}...")
        print(f"  '{m2}' → {h2[:32]}...")
        print(f"  Bits diferentes: {bits_diff}/256 ({pct:.1f}%)")
    print()


def menu_interativo():
    while True:
        print("\nO que deseja fazer?")
        print("  [1] Calcular SHA-256 de um texto digitado")
        print("  [2] Verificar implementação (testes automáticos)")
        print("  [3] Demonstração passo a passo (SHA-256 de 'abc')")
        print("  [4] Demonstrar efeito avalanche")
        print("  [0] Sair")

        opcao = input("\nEscolha: ").strip()

        if opcao == '1':
            texto = input("\nDigite o texto: ")
            resultado = sha256(texto)
            print(f"\nTexto   : {texto}")
            print(f"SHA-256 : {resultado}")
            print(f"Tamanho : 256 bits ({len(resultado)} caracteres hex)")

        elif opcao == '2':
            verificar_implementacao()

        elif opcao == '3':
            demonstrar_algoritmo()

        elif opcao == '4':
            efeito_avalanche()

        elif opcao == '0':
            print("\nEncerrando. Até mais!")
            break

        else:
            print("Opção inválida.")


if __name__ == "__main__":
    print("=" * 70)
    print("  SHA-256 — Implementação pura em Python (FIPS 180-4)")
    print("=" * 70)
    menu_interativo()
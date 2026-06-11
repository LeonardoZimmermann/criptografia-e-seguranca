import os
import hashlib
import getpass


# S-Box: substituição não-linear de 256 entradas (padrão AES)
SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]

# S-Box inversa: gerada automaticamente a partir da S-Box
INV_SBOX = [0] * 256
for i, v in enumerate(SBOX):
    INV_SBOX[v] = i

# Constantes de rodada usadas na expansão de chave
RCON = [0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]


def xtime(a):
    """Multiplicação por 2 em GF(2^8) com polinômio irredutível 0x11b."""
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff

def gf_mul(a, b):
    """Multiplicação genérica em GF(2^8) pelo método Russian Peasant."""
    r = 0
    for _ in range(8):
        if b & 1: r ^= a
        a = xtime(a)
        b >>= 1
    return r


def sub_bytes(e):
    """Substitui cada byte pelo valor correspondente na S-Box."""
    return [[SBOX[b] for b in l] for l in e]

def inv_sub_bytes(e):
    """Substitui cada byte pelo valor correspondente na S-Box inversa."""
    return [[INV_SBOX[b] for b in l] for l in e]

def shift_rows(e):
    """Desloca as linhas para a esquerda: linha i desloca i posições."""
    return [e[0], e[1][1:]+e[1][:1], e[2][2:]+e[2][:2], e[3][3:]+e[3][:3]]

def inv_shift_rows(e):
    """Inverso do ShiftRows: desloca as linhas para a direita."""
    return [e[0], e[1][-1:]+e[1][:-1], e[2][-2:]+e[2][:-2], e[3][-3:]+e[3][:-3]]

def mix_columns(e):
    """Mistura as colunas usando multiplicação de matriz em GF(2^8)."""
    n = [[0]*4 for _ in range(4)]
    for c in range(4):
        col = [e[r][c] for r in range(4)]
        n[0][c] = gf_mul(2,col[0])^gf_mul(3,col[1])^col[2]^col[3]
        n[1][c] = col[0]^gf_mul(2,col[1])^gf_mul(3,col[2])^col[3]
        n[2][c] = col[0]^col[1]^gf_mul(2,col[2])^gf_mul(3,col[3])
        n[3][c] = gf_mul(3,col[0])^col[1]^col[2]^gf_mul(2,col[3])
    return n

def inv_mix_columns(e):
    """Inverso do MixColumns usando a matriz inversa em GF(2^8)."""
    n = [[0]*4 for _ in range(4)]
    for c in range(4):
        col = [e[r][c] for r in range(4)]
        n[0][c] = gf_mul(14,col[0])^gf_mul(11,col[1])^gf_mul(13,col[2])^gf_mul(9,col[3])
        n[1][c] = gf_mul(9,col[0])^gf_mul(14,col[1])^gf_mul(11,col[2])^gf_mul(13,col[3])
        n[2][c] = gf_mul(13,col[0])^gf_mul(9,col[1])^gf_mul(14,col[2])^gf_mul(11,col[3])
        n[3][c] = gf_mul(11,col[0])^gf_mul(13,col[1])^gf_mul(9,col[2])^gf_mul(14,col[3])
    return n

def add_round_key(e, k):
    """XOR do estado com a subchave da rodada atual."""
    return [[e[r][c]^k[r][c] for c in range(4)] for r in range(4)]

def b2s(bloco):
    """Converte 16 bytes em matriz 4×4 (column-major, padrão AES)."""
    return [[bloco[r+4*c] for c in range(4)] for r in range(4)]

def s2b(e):
    """Converte matriz 4×4 de volta para 16 bytes."""
    return bytes([e[r][c] for c in range(4) for r in range(4)])


def expandir_chave(chave):
    """Expande a chave de 32 bytes em 15 subchaves de rodada (AES-256 = 14 rodadas)."""
    Nk, Nr = 8, 14
    W = [list(chave[4*i:4*i+4]) for i in range(Nk)]
    for i in range(Nk, 4*(Nr+1)):
        temp = list(W[i-1])
        if i % Nk == 0:
            # RotWord + SubWord + XOR com Rcon
            temp = [SBOX[temp[1]],SBOX[temp[2]],SBOX[temp[3]],SBOX[temp[0]]]
            temp[0] ^= RCON[i//Nk]
        elif i % Nk == 4:
            temp = [SBOX[b] for b in temp]
        W.append([W[i-Nk][j]^temp[j] for j in range(4)])
    return [b2s(bytes(sum(W[r*4:r*4+4],[]))) for r in range(Nr+1)]


def cifrar_bloco(bloco, sk):
    """Cifra um bloco de 16 bytes com AES-256 (14 rodadas)."""
    e = add_round_key(b2s(bloco), sk[0])
    for r in range(1, 14):
        e = add_round_key(mix_columns(shift_rows(sub_bytes(e))), sk[r])
    # Última rodada não aplica MixColumns
    return s2b(add_round_key(shift_rows(sub_bytes(e)), sk[14]))

def decifrar_bloco(bloco, sk):
    """Decifra um bloco de 16 bytes com AES-256."""
    e = add_round_key(b2s(bloco), sk[14])
    for r in range(13, 0, -1):
        e = inv_mix_columns(add_round_key(inv_sub_bytes(inv_shift_rows(e)), sk[r]))
    return s2b(add_round_key(inv_sub_bytes(inv_shift_rows(e)), sk[0]))


def pkcs7_pad(d):
    """Adiciona padding PKCS#7 para alinhar a blocos de 16 bytes."""
    n = 16 - len(d) % 16
    return d + bytes([n]*n)

def pkcs7_unpad(d):
    """Remove o padding PKCS#7."""
    n = d[-1]
    if n < 1 or n > 16: raise ValueError("Padding inválido")
    return d[:-n]

def aes_cbc_cifrar(texto, chave, iv):
    """Cifra usando AES-256 no modo CBC. Cada bloco é XORado com o anterior antes de cifrar."""
    sk = expandir_chave(chave)
    dados = pkcs7_pad(texto)
    out, prev = b'', iv
    for i in range(0, len(dados), 16):
        xb = bytes(a^b for a,b in zip(dados[i:i+16], prev))
        bc = cifrar_bloco(xb, sk)
        out += bc
        prev = bc
    return out

def aes_cbc_decifrar(cifrado, chave, iv):
    """Decifra usando AES-256 no modo CBC."""
    sk = expandir_chave(chave)
    out, prev = b'', iv
    for i in range(0, len(cifrado), 16):
        bloco = cifrado[i:i+16]
        bd = decifrar_bloco(bloco, sk)
        out += bytes(a^b for a,b in zip(bd, prev))
        prev = bloco
    return pkcs7_unpad(out)

def derivar_chave(senha, salt, it=100_000):
    """Deriva uma chave AES-256 a partir da senha usando PBKDF2-HMAC-SHA256.
    100.000 iterações tornam ataques de força bruta muito mais lentos.
    """
    return hashlib.pbkdf2_hmac('sha256', senha.encode('utf-8'), salt, it, dklen=32)


def cifrar_arquivo(caminho, senha):
    with open(caminho, 'rb') as f:
        conteudo = f.read()
    salt = os.urandom(16)
    iv   = os.urandom(16)
    print("  Derivando chave (PBKDF2, 100k iterações)...", end=' ', flush=True)
    chave = derivar_chave(senha, salt)
    print("OK")
    print("  Cifrando...", end=' ', flush=True)
    ciphertext = aes_cbc_cifrar(conteudo, chave, iv)
    print("OK")
    # Formato do arquivo: [salt 16B] + [IV 16B] + [ciphertext]
    saida = caminho + '.cifrado'
    with open(saida, 'wb') as f:
        f.write(salt + iv + ciphertext)
    return saida

def decifrar_arquivo(caminho, senha):
    with open(caminho, 'rb') as f:
        dados = f.read()
    if len(dados) < 32:
        raise ValueError("Arquivo inválido.")
    # Extrai salt, IV e ciphertext pelo formato conhecido
    salt, iv, ct = dados[:16], dados[16:32], dados[32:]
    print("  Derivando chave...", end=' ', flush=True)
    chave = derivar_chave(senha, salt)
    print("OK")
    print("  Decifrando...", end=' ', flush=True)
    texto = aes_cbc_decifrar(ct, chave, iv)
    print("OK")
    return texto

def executar_testes():
    print("\n" + "─" * 55)
    print("  Teste NIST AES-256 ECB")
    print("─" * 55)
    chave_nist = bytes.fromhex(
        '000102030405060708090a0b0c0d0e0f'
        '101112131415161718191a1b1c1d1e1f'
    )
    pt  = bytes.fromhex('00112233445566778899aabbccddeeff')
    esp = bytes.fromhex('8ea2b7ca516745bfeafc49904b496089')
    sk  = expandir_chave(chave_nist)
    ob  = cifrar_bloco(pt, sk)
    st  = "✓ SUCESSO" if ob == esp else "✗ FALHA"
    print(f"  Cifragem   : {st}")
    ob2 = decifrar_bloco(esp, sk)
    st2 = "✓ SUCESSO" if ob2 == pt else "✗ FALHA"
    print(f"  Decifragem : {st2}")
    msg = b"Teste CBC round-trip!"
    k2  = os.urandom(32)
    iv2 = os.urandom(16)
    st3 = "✓ SUCESSO" if aes_cbc_decifrar(aes_cbc_cifrar(msg,k2,iv2),k2,iv2)==msg else "✗ FALHA"
    print(f"  CBC        : {st3}")


def menu_interativo():
    print("=" * 55)
    print("  Cofre de Senhas — AES-256-CBC")
    print("=" * 55)

    while True:
        print("\nO que deseja fazer?")
        print("  [1] Cifrar um arquivo")
        print("  [2] Decifrar um arquivo")
        print("  [3] Cifrar um texto digitado")
        print("  [4] Executar testes NIST")
        print("  [0] Sair")

        opcao = input("\nEscolha: ").strip()

        if opcao == '1':
            caminho = input("\nCaminho do arquivo a cifrar: ").strip()
            if not os.path.exists(caminho):
                print(f"\n✗  Arquivo não encontrado: {caminho}")
                continue
            senha = getpass.getpass("  Senha: ")
            conf  = getpass.getpass("  Confirme a senha: ")
            if senha != conf:
                print("\n✗  Senhas não conferem.")
                continue
            try:
                saida = cifrar_arquivo(caminho, senha)
                print(f"\n✓  Arquivo cifrado salvo em: {saida}")
                print(f"   Formato: [salt 16B] + [IV 16B] + [ciphertext]")
            except Exception as e:
                print(f"\n✗  Erro: {e}")

        elif opcao == '2':
            caminho = input("\nCaminho do arquivo cifrado: ").strip()
            if not os.path.exists(caminho):
                print(f"\n✗  Arquivo não encontrado: {caminho}")
                continue
            senha = getpass.getpass("  Senha: ")
            try:
                texto = decifrar_arquivo(caminho, senha)
                print("\n" + "─" * 55)
                print("Conteúdo decifrado:")
                print("─" * 55)
                try:
                    print(texto.decode('utf-8'))
                except UnicodeDecodeError:
                    print(f"[Arquivo binário — {len(texto)} bytes]")
                print("─" * 55)

                salvar = input("\nDeseja salvar o conteúdo decifrado em um arquivo? [s/N]: ").strip().lower()
                if salvar == 's':
                    destino = input("Nome do arquivo de saída: ").strip()
                    with open(destino, 'wb') as f:
                        f.write(texto)
                    print(f"✓  Salvo em: {destino}")
            except Exception as e:
                print(f"\n✗  Falha: {e} (senha errada ou arquivo corrompido?)")

        elif opcao == '3':
            texto = input("\nDigite o texto a cifrar: ").strip()
            senha = getpass.getpass("  Senha: ")
            salt  = os.urandom(16)
            iv    = os.urandom(16)
            chave = derivar_chave(senha, salt)
            ct    = aes_cbc_cifrar(texto.encode('utf-8'), chave, iv)
            pacote = salt + iv + ct
            print(f"\nTexto original   : {texto}")
            print(f"Cifrado (hex)    : {pacote.hex()}")

            decifrar_agora = input("\nDeseja decifrar agora para confirmar? [S/n]: ").strip().lower()
            if decifrar_agora != 'n':
                chave2     = derivar_chave(senha, salt)
                recuperado = aes_cbc_decifrar(ct, chave2, iv).decode('utf-8')
                print(f"Texto decifrado  : {recuperado}")
                print(f"Resultado: {'✓ CORRETO' if recuperado == texto else '✗ ERRO'}")

        elif opcao == '4':
            executar_testes()

        elif opcao == '0':
            print("\nEncerrando. Até mais!")
            break

        else:
            print("Opção inválida.")


if __name__ == '__main__':
    menu_interativo()
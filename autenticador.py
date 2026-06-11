import os
from sha256 import sha256
from rsa import gerar_chaves, pow_mod


# ── Funções de assinatura digital ────────────────────────────────────────────

def hash_documento(caminho: str) -> str:
    """Lê o documento em binário e retorna seu hash SHA-256."""
    with open(caminho, "rb") as f:
        dados = f.read()
    return sha256(dados)


def assinar_documento(caminho: str, chave_privada: dict) -> str:
    """
    Assina digitalmente um documento.

    Passos:
      1. Calcula SHA-256 do arquivo
      2. Converte o hash em inteiro e reduz mod n
      3. Assinar = cifrar o hash com a chave PRIVADA: S = hash^d mod n
    Retorna a assinatura como string hexadecimal.
    """
    hash_hex  = hash_documento(caminho)
    n, d      = chave_privada["n"], chave_privada["d"]
    hash_int  = int(hash_hex, 16) % n

    # S = hash^d mod n  (operação com chave privada)
    assinatura = pow_mod(hash_int, d, n)
    return hex(assinatura)[2:]


def verificar_assinatura(caminho: str, assinatura_hex: str, chave_publica: dict) -> bool:
    """
    Verifica a autenticidade de um documento.

    Processo:
      1. Recalcula o hash SHA-256 do documento recebido
      2. Decifra a assinatura com a chave PÚBLICA: hash_orig = S^e mod n
      3. Compara os dois hashes — iguais = documento autêntico
    """
    n, e          = chave_publica["n"], chave_publica["e"]
    hash_atual    = int(hash_documento(caminho), 16) % n
    assinatura    = int(assinatura_hex, 16)

    # hash_original = S^e mod n  (operação com chave pública)
    hash_original = pow_mod(assinatura, e, n)

    return hash_atual == hash_original


def salvar_assinatura(caminho: str, assinatura_hex: str) -> str:
    """Salva a assinatura em um arquivo .sig ao lado do documento."""
    caminho_sig = caminho + ".sig"
    with open(caminho_sig, "w") as f:
        f.write(assinatura_hex)
    return caminho_sig


def carregar_assinatura(caminho_sig: str) -> str:
    """Carrega a assinatura de um arquivo .sig."""
    with open(caminho_sig, "r") as f:
        return f.read().strip()


# ── Menu interativo ───────────────────────────────────────────────────────────

def main():
    print("=" * 65)
    print("  AUTENTICADOR DE DOCUMENTOS — Assinatura Digital RSA+SHA256")
    print("=" * 65)

    chaves = None

    while True:
        print("\n  1. Gerar par de chaves RSA")
        print("  2. Assinar um documento")
        print("  3. Verificar autenticidade de um documento")
        print("  4. Ver hash SHA-256 de um documento")
        print("  0. Sair")

        opcao = input("\n  Escolha uma opção: ").strip()

        if opcao == "1":
            print("\n  Digite dois primos e o expoente público.")
            print("  Sugestão: p=257, q=263, e=65537")
            try:
                p = int(input("  p = ").strip())
                q = int(input("  q = ").strip())
                e = int(input("  e = ").strip())
                chaves = gerar_chaves(p, q, e)
                pub  = chaves["publica"]
                priv = chaves["privada"]
                print(f"\n  Chave pública  → (n={pub['n']}, e={pub['e']})")
                print(f"  Chave privada  → (n={priv['n']}, d={priv['d']})")
                print(f"\n  ✓  Par de chaves gerado com sucesso!")
            except ValueError as err:
                print(f"\n  ✗  Erro: {err}")

        elif opcao == "2":
            if not chaves:
                print("\n  ⚠  Gere o par de chaves primeiro (opção 1).")
                continue
            caminho = input("\n  Caminho do documento a assinar: ").strip()
            if not os.path.isfile(caminho):
                print(f"\n  ✗  Arquivo não encontrado: {caminho}")
                continue

            print("\n  Calculando hash SHA-256...")
            hash_hex = hash_documento(caminho)
            print(f"  Hash do documento : {hash_hex}")

            print("\n  Assinando com chave privada RSA (S = hash^d mod n)...")
            assinatura = assinar_documento(caminho, chaves["privada"])
            print(f"  Assinatura        : {assinatura[:50]}...")

            caminho_sig = salvar_assinatura(caminho, assinatura)
            print(f"\n  ✓  Assinatura salva em: {caminho_sig}")
            print(f"     Compartilhe o documento + o arquivo .sig para verificação.")

        elif opcao == "3":
            if not chaves:
                print("\n  ⚠  Gere o par de chaves primeiro (opção 1).")
                continue
            caminho = input("\n  Caminho do documento a verificar: ").strip()
            if not os.path.isfile(caminho):
                print(f"\n  ✗  Arquivo não encontrado: {caminho}")
                continue

            print("\n  Como fornecer a assinatura?")
            print("    [1] Carregar de um arquivo .sig")
            print("    [2] Colar a assinatura manualmente")
            sub = input("  Escolha: ").strip()

            if sub == "1":
                caminho_sig = input("  Caminho do arquivo .sig: ").strip()
                if not os.path.isfile(caminho_sig):
                    print(f"\n  ✗  Arquivo não encontrado: {caminho_sig}")
                    continue
                assinatura = carregar_assinatura(caminho_sig)
            elif sub == "2":
                assinatura = input("  Cole a assinatura: ").strip()
            else:
                print("  Opção inválida.")
                continue

            print("\n  Recalculando hash do documento...")
            hash_atual = hash_documento(caminho)
            print(f"  Hash atual : {hash_atual}")

            print("  Verificando com chave pública (hash_orig = S^e mod n)...")
            autentico = verificar_assinatura(caminho, assinatura, chaves["publica"])

            print("\n" + "─" * 65)
            if autentico:
                print("  ✓  DOCUMENTO AUTÊNTICO")
                print("     A assinatura confere. O documento não foi alterado.")
            else:
                print("  ✗  DOCUMENTO INVÁLIDO")
                print("     A assinatura não confere. O documento foi alterado")
                print("     ou a assinatura pertence a outra chave.")
            print("─" * 65)

        elif opcao == "4":
            caminho = input("\n  Caminho do documento: ").strip()
            if not os.path.isfile(caminho):
                print(f"\n  ✗  Arquivo não encontrado: {caminho}")
                continue
            hash_hex = hash_documento(caminho)
            print(f"\n  Arquivo : {os.path.basename(caminho)}")
            print(f"  Tamanho : {os.path.getsize(caminho):,} bytes")
            print(f"  SHA-256 : {hash_hex}")

        elif opcao == "0":
            print("\n  Encerrando.\n")
            break

        else:
            print("\n  Opção inválida.\n")


if __name__ == "__main__":
    main()
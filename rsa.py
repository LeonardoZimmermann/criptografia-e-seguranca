import math


def pow_mod(base: int, exp: int, m: int) -> int:
    """Exponenciação modular rápida: (base ^ exp) mod m.
    Usada na cifragem C = M^e mod n e na decifragem M = C^d mod n.
    """
    base %= m
    result = 1
    while exp > 0:
        if exp & 1:
            result = (result * base) % m
        exp >>= 1
        base = (base * base) % m
    return result


def egcd(a: int, b: int):
    """Algoritmo de Euclides estendido.
    Retorna (g, x, y) tal que a*x + b*y = g (onde g = mdc(a, b)).
    """
    if b == 0:
        return a, 1, 0
    g, x, y = egcd(b, a % b)
    return g, y, x - (a // b) * y


def mod_inverse(e: int, phi: int) -> int:
    """Inverso modular: encontra d tal que (e * d) ≡ 1 (mod phi)."""
    g, x, _ = egcd(e, phi)
    if g != 1:
        raise ValueError(f"e={e} não é coprimo com φ(n)={phi}; não há inverso modular.")
    return ((x % phi) + phi) % phi


def is_prime(n: int) -> bool:
    """Teste de primalidade simples (suficiente para uso didático)."""
    if n < 2:
        return False
    for i in range(2, int(n ** 0.5) + 1):
        if n % i == 0:
            return False
    return True


def gerar_chaves(p: int, q: int, e: int) -> dict:
    """Gera o par de chaves RSA (pública e privada).

    Parâmetros
    ----------
    p, q : primos distintos
    e    : expoente público (deve ser coprimo com φ(n))

    Retorno
    -------
    dict com:
        "publica"  → {"n": ..., "e": ...}   — pode ser divulgada
        "privada"  → {"n": ..., "d": ...}   — mantida em segredo
        "_info"    → {"p", "q", "phi"}       — apenas para fins didáticos
    """
    if not is_prime(p) or not is_prime(q):
        raise ValueError("p e q devem ser números primos.")
    if p == q:
        raise ValueError("p e q devem ser distintos.")

    n   = p * q
    phi = (p - 1) * (q - 1)

    if math.gcd(e, phi) != 1:
        raise ValueError(f"e={e} não é coprimo com φ(n)={phi}. Escolha outro valor de e.")

    d = mod_inverse(e, phi)

    return {
        "publica": {"n": n, "e": e},
        "privada": {"n": n, "d": d},
        "_info":   {"p": p, "q": q, "phi": phi},
    }


def cifrar(M: int, chave_publica: dict) -> int:
    """Cifra um inteiro com a chave pública. C = M^e mod n"""
    n, e = chave_publica["n"], chave_publica["e"]
    if M >= n:
        raise ValueError(f"Mensagem M={M} deve ser menor que n={n}.")
    return pow_mod(M, e, n)


def decifrar(C: int, chave_privada: dict) -> int:
    """Decifra um inteiro com a chave privada. M = C^d mod n"""
    n, d = chave_privada["n"], chave_privada["d"]
    return pow_mod(C, d, n)


def cifrar_texto(texto: str, chave_publica: dict) -> list:
    """Cifra cada caractere do texto pelo seu código Unicode."""
    return [str(cifrar(ord(ch), chave_publica)) for ch in texto]


def decifrar_texto(blocos: list, chave_privada: dict) -> str:
    """Reconstrói o texto a partir de blocos cifrados."""
    return "".join(chr(decifrar(int(b), chave_privada)) for b in blocos)


def menu_interativo():
    print("=" * 60)
    print("  RSA — Implementação Didática")
    print("=" * 60)

    chaves = None

    while True:
        print("\nO que deseja fazer?")
        print("  [1] Ver exemplo didático da aula  (p=11, q=17, e=7)")
        print("  [2] Gerar chaves com primos próprios")
        print("  [3] Cifrar uma mensagem (número)")
        print("  [4] Decifrar uma mensagem (número)")
        print("  [5] Cifrar um texto")
        print("  [6] Decifrar um texto")
        print("  [0] Sair")

        opcao = input("\nEscolha: ").strip()

        if opcao == '1':
            print("\n" + "─" * 55)
            print("  Exemplo didático — p=11, q=17, e=7")
            print("─" * 55)

            chaves = gerar_chaves(p=11, q=17, e=7)
            info = chaves["_info"]
            pub  = chaves["publica"]
            priv = chaves["privada"]

            print(f"\n  p       = {info['p']}    q    = {info['q']}")
            print(f"  n       = p × q  = {pub['n']}")
            print(f"  φ(n)    = (p−1)(q−1) = {info['phi']}")
            print(f"  Chave pública  (n, e) = ({pub['n']}, {pub['e']})")
            print(f"  Chave privada  (n, d) = ({priv['n']}, {priv['d']})")
            print(f"  ↳ d = 23 conforme previsto na aula ✓")

            M = 65
            C = cifrar(M, pub)
            D = decifrar(C, priv)
            print(f"\n  Mensagem original M = {M} (código ASCII de 'A')")
            print(f"  Cifrada  C = M^e mod n = {M}^{pub['e']} mod {pub['n']} = {C}")
            print(f"  Decifrada M = C^d mod n = {C}^{priv['d']} mod {priv['n']} = {D}")
            print(f"  Recuperou corretamente? {'SIM ✓' if M == D else 'NÃO ✗'}")

            texto = "RSA"
            cifrado   = cifrar_texto(texto, pub)
            decifrado = decifrar_texto(cifrado, priv)
            print(f"\n  Texto original          : \"{texto}\"")
            print(f"  Cifrado (por caractere) : {cifrado}")
            print(f"  Decifrado               : \"{decifrado}\"")
            print(f"  Correto? {'SIM ✓' if texto == decifrado else 'NÃO ✗'}")

        elif opcao == '2':
            print("\n  Digite dois números primos distintos e o expoente público.")
            print("  Dica: use p=257, q=263, e=65537 para um exemplo mais robusto.")
            try:
                p = int(input("  p = ").strip())
                q = int(input("  q = ").strip())
                e = int(input("  e = ").strip())
                chaves = gerar_chaves(p, q, e)
                pub  = chaves["publica"]
                priv = chaves["privada"]
                info = chaves["_info"]
                print(f"\n  n = {pub['n']}")
                print(f"  φ(n) = {info['phi']}")
                print(f"  Chave pública  (n={pub['n']}, e={pub['e']})")
                print(f"  Chave privada  (n={priv['n']}, d={priv['d']})")
                print(f"\n  ✓  Chaves geradas com sucesso!")
            except ValueError as err:
                print(f"\n  ✗  Erro: {err}")

        elif opcao == '3':
            if not chaves:
                print("\n  ⚠  Gere ou carregue as chaves primeiro (opções 1 ou 2).")
                continue
            try:
                M = int(input(f"\n  Número a cifrar (deve ser < {chaves['publica']['n']}): ").strip())
                C = cifrar(M, chaves["publica"])
                print(f"\n  C = {M}^{chaves['publica']['e']} mod {chaves['publica']['n']} = {C}")
            except ValueError as err:
                print(f"\n  ✗  Erro: {err}")

        elif opcao == '4':
            if not chaves:
                print("\n  ⚠  Gere ou carregue as chaves primeiro (opções 1 ou 2).")
                continue
            try:
                C = int(input("\n  Número cifrado a decifrar: ").strip())
                M = decifrar(C, chaves["privada"])
                print(f"\n  M = {C}^{chaves['privada']['d']} mod {chaves['privada']['n']} = {M}")
            except ValueError as err:
                print(f"\n  ✗  Erro: {err}")

        elif opcao == '5':
            if not chaves:
                print("\n  ⚠  Gere ou carregue as chaves primeiro (opções 1 ou 2).")
                continue
            texto = input("\n  Texto a cifrar: ").strip()
            try:
                cifrado = cifrar_texto(texto, chaves["publica"])
                print(f"\n  Texto original          : \"{texto}\"")
                print(f"  Cifrado (por caractere) : {cifrado[:8]}{'...' if len(cifrado)>8 else ''}")
                print(f"\n  (Blocos completos: {cifrado})")
            except ValueError as err:
                print(f"\n  ✗  Erro: {err}")

        elif opcao == '6':
            if not chaves:
                print("\n  ⚠  Gere ou carregue as chaves primeiro (opções 1 ou 2).")
                continue
            print("\n  Cole os blocos cifrados separados por vírgula:")
            entrada = input("  > ").strip()
            try:
                blocos = [b.strip() for b in entrada.split(',')]
                recuperado = decifrar_texto(blocos, chaves["privada"])
                print(f"\n  Texto recuperado: \"{recuperado}\"")
            except Exception as err:
                print(f"\n  ✗  Erro: {err}")

        elif opcao == '0':
            print("\nEncerrando. Até mais!")
            break
        else:
            print("  Opção inválida.")


if __name__ == "__main__":
    menu_interativo()
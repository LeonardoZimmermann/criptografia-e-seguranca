import requests
import time
import threading
from rsa import gerar_chaves, cifrar_texto, decifrar_texto

SERVIDOR = "http://localhost:5000"


# ── Comunicação com o servidor ────────────────────────────────────────────────

def registrar_usuario(nome: str, chave_publica: dict) -> bool:
    """Registra o usuário e sua chave pública no servidor."""
    try:
        r = requests.post(f"{SERVIDOR}/registrar", json={
            "usuario": nome,
            "n": chave_publica["n"],
            "e": chave_publica["e"],
        }, timeout=5)
        return r.status_code == 200
    except requests.ConnectionError:
        return False


def obter_chave_publica(usuario: str) -> dict | None:
    """Busca a chave pública de outro usuário no servidor."""
    try:
        r = requests.get(f"{SERVIDOR}/chave/{usuario}", timeout=5)
        if r.status_code == 200:
            dados = r.json()
            return {"n": dados["n"], "e": dados["e"]}
        return None
    except requests.ConnectionError:
        return None


def enviar_mensagem(de: str, para: str, texto: str) -> bool:
    """
    Cifra a mensagem com a chave pública do destinatário
    e envia ao servidor via WebHook POST.
    """
    chave_dest = obter_chave_publica(para)
    if not chave_dest:
        print(f"  ✗  Usuário '{para}' não encontrado no servidor.")
        return False

    # Cifra com a chave pública do destinatário
    cifrado = cifrar_texto(texto, chave_dest)

    try:
        r = requests.post(f"{SERVIDOR}/mensagem", json={
            "de":      de,
            "para":    para,
            "cifrado": cifrado,
        }, timeout=5)
        return r.status_code == 200
    except requests.ConnectionError:
        return False


def receber_mensagens(usuario: str, chave_privada: dict) -> list:
    """
    Busca mensagens pendentes no servidor e decifra
    cada uma com a chave privada local.
    """
    try:
        r = requests.get(f"{SERVIDOR}/mensagem/{usuario}", timeout=5)
        if r.status_code != 200:
            return []
        mensagens = r.json().get("mensagens", [])
        resultado = []
        for msg in mensagens:
            try:
                texto = decifrar_texto(msg["cifrado"], chave_privada)
                resultado.append({"de": msg["de"], "texto": texto})
            except Exception:
                resultado.append({"de": msg["de"], "texto": "[erro ao decifrar]"})
        return resultado
    except requests.ConnectionError:
        return []


def listar_usuarios() -> list:
    """Lista usuários registrados no servidor."""
    try:
        r = requests.get(f"{SERVIDOR}/usuarios", timeout=5)
        return r.json().get("usuarios", []) if r.status_code == 200 else []
    except requests.ConnectionError:
        return []


# ── Listener em background ────────────────────────────────────────────────────

def iniciar_listener(nome: str, chave_privada: dict, intervalo: int = 3):
    """
    Thread que verifica novas mensagens a cada `intervalo` segundos
    e as exibe automaticamente no terminal.
    """
    def loop():
        while True:
            mensagens = receber_mensagens(nome, chave_privada)
            for msg in mensagens:
                print(f"\n  📨 [{msg['de']} → {nome}]: {msg['texto']}")
                print(f"  > ", end="", flush=True)
            time.sleep(intervalo)

    t = threading.Thread(target=loop, daemon=True)
    t.start()


# ── Interface do cliente ──────────────────────────────────────────────────────

def main():
    print("=" * 60)
    print("  Chat RSA — Cliente com WebHook")
    print("=" * 60)
    print(f"  Servidor: {SERVIDOR}")

    # Verifica conexão com o servidor
    try:
        requests.get(f"{SERVIDOR}/usuarios", timeout=3)
    except requests.ConnectionError:
        print(f"\n  ✗  Servidor não encontrado em {SERVIDOR}")
        print(f"     Execute primeiro: python servidor_chat.py")
        return

    print("  ✓  Servidor conectado!\n")

    # Configuração do usuário
    nome = input("  Seu nome de usuário: ").strip()
    if not nome:
        print("  Nome inválido.")
        return

    print("\n  Configure suas chaves RSA.")
    print("  Sugestão: p=269, q=271, e=65537  (ou p=257, q=263, e=65537)")
    try:
        p = int(input("  p = ").strip())
        q = int(input("  q = ").strip())
        e = int(input("  e = ").strip())
        chaves = gerar_chaves(p, q, e)
    except ValueError as err:
        print(f"  ✗  Erro: {err}")
        return

    pub  = chaves["publica"]
    priv = chaves["privada"]
    print(f"\n  Chave pública: (n={pub['n']}, e={pub['e']})")
    print(f"  Chave privada: (n={priv['n']}, d={str(priv['d'])[:20]}...)")

    # Registra no servidor
    print(f"\n  Registrando '{nome}' no servidor...", end=" ")
    if registrar_usuario(nome, pub):
        print("✓")
    else:
        print("✗  Falha ao registrar.")
        return

    # Inicia listener em background
    iniciar_listener(nome, priv, intervalo=3)

    print(f"\n  Bem-vindo, {nome}!")
    print(f"  Mensagens recebidas aparecem automaticamente.")
    print(f"  Comandos:")
    print(f"    <destinatário> <mensagem>  — enviar mensagem cifrada")
    print(f"    /usuarios                  — ver quem está online")
    print(f"    /sair                      — encerrar")
    print()

    while True:
        try:
            entrada = input("> ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\n  Encerrando.")
            break

        if not entrada:
            continue

        if entrada.lower() == "/sair":
            print("  Encerrando. Até logo!")
            break

        if entrada.lower() == "/usuarios":
            usuarios = listar_usuarios()
            outros = [u for u in usuarios if u != nome]
            if outros:
                print(f"  Usuários online: {', '.join(outros)}")
            else:
                print("  Nenhum outro usuário online.")
            continue

        # Formato: <destinatário> <mensagem>
        partes = entrada.split(" ", 1)
        if len(partes) < 2:
            print("  Uso: <destinatário> <mensagem>")
            continue

        destinatario, texto = partes[0], partes[1]

        if destinatario == nome:
            print("  Você não pode enviar mensagem para si mesmo.")
            continue

        print(f"  🔒 Cifrando com chave pública de {destinatario}...", end=" ")
        ok = enviar_mensagem(nome, destinatario, texto)
        if ok:
            print(f"✓ Enviado")
        else:
            print(f"✗ Falha no envio")


if __name__ == "__main__":
    main()
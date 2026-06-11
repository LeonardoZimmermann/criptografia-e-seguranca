"""
Chat RSA — Servidor (WebHook)
Disciplina: Criptografia e Segurança de Sistemas Computacionais

Responsabilidades do servidor:
  - Registra os usuários e suas chaves públicas
  - Recebe mensagens cifradas via POST /mensagem
  - Entrega mensagens ao destinatário via GET /mensagem/<usuario>
  - Nunca vê o conteúdo das mensagens (só trafega cifrado)

Executar: python servidor_chat.py
Porta padrão: 5000
"""

from flask import Flask, request, jsonify

app = Flask(__name__)

# Chaves públicas registradas: { nome -> {"n": ..., "e": ...} }
chaves_publicas = {}

# Caixa de entrada: { destinatario -> [ {de, mensagem_cifrada}, ... ] }
caixa_entrada = {}


@app.route("/registrar", methods=["POST"])
def registrar():
    """
    Registra um usuário e sua chave pública.
    Body JSON: { "usuario": "Alice", "n": 123, "e": 65537 }
    """
    dados = request.json
    usuario = dados.get("usuario")
    n       = dados.get("n")
    e       = dados.get("e")

    if not usuario or not n or not e:
        return jsonify({"erro": "Campos obrigatórios: usuario, n, e"}), 400

    chaves_publicas[usuario] = {"n": n, "e": e}
    caixa_entrada.setdefault(usuario, [])
    print(f"[SERVIDOR] Usuário registrado: {usuario} (n={str(n)[:20]}...)")
    return jsonify({"status": "ok", "mensagem": f"{usuario} registrado com sucesso"})


@app.route("/chave/<usuario>", methods=["GET"])
def obter_chave(usuario):
    """
    Retorna a chave pública de um usuário.
    Qualquer um pode consultar — chaves públicas são abertas.
    """
    if usuario not in chaves_publicas:
        return jsonify({"erro": f"Usuário '{usuario}' não encontrado"}), 404
    chave = chaves_publicas[usuario]
    return jsonify({"usuario": usuario, "n": chave["n"], "e": chave["e"]})


@app.route("/mensagem", methods=["POST"])
def enviar_mensagem():
    """
    Recebe uma mensagem cifrada e deposita na caixa do destinatário.
    Body JSON: { "de": "Bob", "para": "Alice", "cifrado": [123, 456, ...] }
    O servidor nunca vê o conteúdo — só trafega os blocos cifrados.
    """
    dados      = request.json
    remetente  = dados.get("de")
    destinat   = dados.get("para")
    cifrado    = dados.get("cifrado")

    if not remetente or not destinat or cifrado is None:
        return jsonify({"erro": "Campos obrigatórios: de, para, cifrado"}), 400

    if destinat not in caixa_entrada:
        return jsonify({"erro": f"Destinatário '{destinat}' não registrado"}), 404

    caixa_entrada[destinat].append({"de": remetente, "cifrado": cifrado})
    print(f"[SERVIDOR] Mensagem de {remetente} → {destinat} ({len(cifrado)} blocos cifrados)")
    return jsonify({"status": "ok", "mensagem": "Entregue ao destinatário"})


@app.route("/mensagem/<usuario>", methods=["GET"])
def receber_mensagens(usuario):
    """
    Retorna e limpa as mensagens pendentes do usuário.
    Apenas o dono do usuário consegue decifrar o conteúdo.
    """
    if usuario not in caixa_entrada:
        return jsonify({"erro": f"Usuário '{usuario}' não encontrado"}), 404

    mensagens = caixa_entrada[usuario]
    caixa_entrada[usuario] = []  # limpa após entrega
    return jsonify({"usuario": usuario, "mensagens": mensagens})


@app.route("/usuarios", methods=["GET"])
def listar_usuarios():
    """Lista todos os usuários registrados."""
    return jsonify({"usuarios": list(chaves_publicas.keys())})


if __name__ == "__main__":
    print("=" * 55)
    print("  Chat RSA — Servidor WebHook")
    print("=" * 55)
    print("  Endpoints:")
    print("  POST /registrar          → registrar usuário + chave pública")
    print("  GET  /chave/<usuario>    → obter chave pública")
    print("  POST /mensagem           → enviar mensagem cifrada")
    print("  GET  /mensagem/<usuario> → receber mensagens pendentes")
    print("  GET  /usuarios           → listar usuários online")
    print()
    print("  Rodando em http://localhost:5000")
    print("=" * 55)
    app.run(host="0.0.0.0", port=5000, debug=False)
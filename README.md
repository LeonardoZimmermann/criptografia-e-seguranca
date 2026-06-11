# Criptografia e Segurança de Sistemas Computacionais

Implementações práticas dos algoritmos estudados na disciplina.
Todos os algoritmos foram desenvolvidos **do zero em Python puro**, sem uso de bibliotecas externas para a lógica criptográfica.

---

## Estrutura da pasta

```
📁 projeto/
├── sha256.py         → Algoritmo SHA-256 implementado do zero
├── autenticador.py   → Autenticador de arquivos usando SHA-256
├── rsa.py            → Algoritmo RSA implementado do zero
├── chat_rsa.py       → Chat com mensagens cifradas via RSA
├── cofre.py          → Cofre de senhas com AES-256-CBC
├── mensagem.txt      → Arquivo de exemplo para testes
└── contrato.txt      → Arquivo de exemplo para testes
```

> **Dependência:** `autenticador.py` e `chat_rsa.py` importam de `sha256.py` e `rsa.py` respectivamente. Mantenha todos os arquivos na mesma pasta.

---

## Como executar

Todos os arquivos possuem menu interativo. Basta rodar:

```bash
python sha256.py
python autenticador.py
python rsa.py
python chat_rsa.py
python cofre.py
```

Requisito: **Python 3.8+** — sem necessidade de `pip install`.

---

## Arquivos

### `sha256.py` — Algoritmo SHA-256

Implementação completa do padrão **FIPS 180-4** sem usar `hashlib`.

**O que implementa:**
- Padding da mensagem (bit `1` + zeros + tamanho em 64 bits)
- Expansão da agenda de mensagem W[0..63]
- 64 rodadas de compressão com as funções Ch, Maj, Σ₀, Σ₁, σ₀, σ₁
- Rotação circular de 32 bits (ROTR)

**Menu interativo:**
| Opção | Descrição |
|-------|-----------|
| 1 | Calcular SHA-256 de um texto digitado |
| 2 | Verificar implementação (testes automáticos vs hashlib) |
| 3 | Demonstração passo a passo de SHA-256('abc') |
| 4 | Demonstrar efeito avalanche |

---

### `autenticador.py` — Autenticador de Arquivos

Usa o `sha256.py` para gerar e verificar a integridade de qualquer arquivo.

**Como funciona:**
1. Lê o arquivo em bytes
2. Calcula o SHA-256 com a implementação própria
3. Compara com o hash original — qualquer alteração no arquivo muda completamente o hash

**Menu interativo:**
| Opção | Descrição |
|-------|-----------|
| 1 | Gerar hash SHA-256 de um arquivo (salva em `.sha256`) |
| 2 | Verificar autenticidade (digitar hash ou carregar `.sha256`) |
| 3 | Calcular hash de um texto digitado |

**Exemplo de uso com os arquivos de teste:**
```
Arquivo: mensagem.txt
SHA-256: ce359da62c46fee38dba8bea427e49e818c29dd347bbc6319edc8467493efaea

Arquivo: contrato.txt
SHA-256: 2e32ab467abaf1f3d5f05b30ffd2caabcc2d22baf4fb6f9aa22e311eee399597
```

---

### `rsa.py` — Algoritmo RSA

Implementação didática completa da criptografia assimétrica RSA.

**O que implementa:**
- Teste de primalidade
- Algoritmo de Euclides estendido (`egcd`)
- Inverso modular
- Exponenciação modular rápida (Square-and-Multiply)
- Geração de par de chaves `(n, e)` / `(n, d)`
- Cifragem `C = Mᵉ mod n` e decifragem `M = Cᵈ mod n`
- Cifragem de texto caractere a caractere (via código Unicode)

**Menu interativo:**
| Opção | Descrição |
|-------|-----------|
| 1 | Exemplo didático da aula (p=11, q=17, e=7 → d=23) |
| 2 | Gerar chaves com primos próprios |
| 3 | Cifrar um número |
| 4 | Decifrar um número |
| 5 | Cifrar um texto |
| 6 | Decifrar um texto |

**Exemplo didático (igual ao da aula):**
```
p = 11,  q = 17
n = p × q  = 187
φ(n) = (p−1)(q−1) = 160
e = 7   →   d = 23
Chave pública : (187, 7)
Chave privada : (187, 23)
```

---

### `chat_rsa.py` — Chat com RSA

Simula uma conversa cifrada entre **Bob** e **Alice**, alternando turnos automaticamente.

**Como funciona:**
1. Cada usuário tem seu próprio par de chaves RSA
2. A mensagem é cifrada com a **chave pública do destinatário**
3. Somente o destinatário consegue decifrar com sua **chave privada**
4. O terminal mostra o que trafegaria pela rede (ilegível) e o que o destinatário lê

**Execução:**
```bash
python chat_rsa.py
```
Digite as mensagens no terminal. O programa alterna automaticamente entre Bob e Alice. Digite `sair` para encerrar.

---

### `cofre.py` — Cofre de Senhas (AES-256-CBC)

Cifra e decifra arquivos usando **AES-256 no modo CBC**, implementado do zero.

**O que implementa:**
- S-Box e S-Box inversa (256 entradas)
- SubBytes / InvSubBytes
- ShiftRows / InvShiftRows
- MixColumns / InvMixColumns (aritmética em GF(2⁸))
- AddRoundKey
- Expansão de chave (Key Schedule) — 14 rodadas para AES-256
- Modo CBC com PKCS#7 padding
- Derivação de chave via **PBKDF2-HMAC-SHA256** (100.000 iterações)

**Formato do arquivo cifrado:**
```
[salt — 16 bytes] + [IV — 16 bytes] + [ciphertext]
```

**Menu interativo:**
| Opção | Descrição |
|-------|-----------|
| 1 | Cifrar um arquivo (pede senha) |
| 2 | Decifrar um arquivo (pede senha) |
| 3 | Cifrar um texto digitado e ver o resultado em hex |
| 4 | Executar testes com vetor oficial NIST AES-256 |

---

## Arquivos de teste

### `mensagem.txt`
Mensagem confidencial fictícia entre Leonardo e Evellyn.
Ideal para demonstrar o **cofre (AES)** e o **autenticador (SHA-256)**.

### `contrato.txt`
Contrato de confidencialidade fictício assinado digitalmente.
Ideal para demonstrar a **verificação de integridade**: edite uma letra e mostre que o hash muda completamente.

---

## Conceitos abordados

| Conceito | Onde aparece |
|----------|-------------|
| Hash criptográfico | `sha256.py`, `autenticador.py` |
| Efeito avalanche | `sha256.py` (opção 4) |
| Criptografia assimétrica | `rsa.py`, `chat_rsa.py` |
| Par de chaves pública/privada | `rsa.py`, `chat_rsa.py` |
| Criptografia simétrica | `cofre.py` |
| Derivação de chave (PBKDF2) | `cofre.py` |
| Integridade de arquivos | `autenticador.py` |
| Modo de operação CBC | `cofre.py` |
| Aritmética modular | `rsa.py` |
| Aritmética em GF(2⁸) | `cofre.py` |

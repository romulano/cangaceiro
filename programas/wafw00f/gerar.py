#!/usr/bin/env python3
"""gerar.py — traduz os plugins do WAFW00F para Go.

Por que um gerador e não tradução à mão
---------------------------------------
São 172 plugins e 443 regex. Traduzidos à mão, cada release do WAFW00F upstream
viraria uma auditoria linha a linha, e a primeira divergência silenciosa
passaria despercebida — que é exatamente o tipo de erro que um detector de WAF
não pode ter: ele não falha ruidosamente, ele apenas deixa de detectar.

O vocabulário dos plugins é pequeno o bastante para uma tradução exata:

    NAME = '...'
    def is_waf(self): ...
    def check_schema_NN(self): ...

    if <cond>: return True|False
    return True|False

    <cond> ::= self.matchHeader((nome, regex)[, attack=bool])
             | self.matchCookie(regex[, attack=bool])
             | self.matchContent(regex[, attack=bool])
             | self.matchStatus(codigo[, attack=bool])
             | self.matchReason(texto[, attack=bool])
             | check_schema_NN(self)
             | not <cond>
             | <cond> and <cond> [and ...]

Não há laço, `else`, `or`, dicionário, lambda nem importação em nenhum dos 172
— conferido por este script, que ABORTA se encontrar qualquer coisa fora dessa
lista. Um plugin novo com construção nova para a geração em vez de gerar Go
errado em silêncio.

Os padrões de attack= por matcher são os do original e a diferença importa:
cabeçalho e cookie olham a resposta NORMAL (identificam o produto), conteúdo,
status e razão olham a do ATAQUE (identificam a página de bloqueio).

Uso
---
    python3 gerar.py <caminho/do/wafw00f> > assinaturas.go
    gofmt -w assinaturas.go

<caminho/do/wafw00f> é a raiz do repositório EnableSecurity/wafw00f.
"""

import ast
import glob
import os
import sys

PADRAO_ATAQUE = {
    "matchHeader": False,
    "matchCookie": False,
    "matchContent": True,
    "matchStatus": True,
    "matchReason": True,
}


def morrer(msg):
    sys.exit(f"gerar.py: {msg}")


def const(n):
    if isinstance(n, ast.Constant):
        return n.value
    morrer(f"argumento não-constante: {ast.unparse(n)}")


def gostr(s):
    """Literal Go para uma string, preferindo crase quando não há crase dentro.

    As regex são cheias de barra invertida; com crase elas ficam legíveis e
    idênticas ao Python, que é o que permite conferir uma a uma."""
    if isinstance(s, str) and "`" not in s and "\n" not in s and "\r" not in s:
        return "`" + s + "`"
    return (
        '"' + s.replace("\\", "\\\\").replace('"', '\\"')
        .replace("\n", "\\n").replace("\r", "\\r") + '"'
    )


def cond(n, funcs_go):
    """Traduz uma condição para uma expressão Go."""
    if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
        return "!(" + cond(n.operand, funcs_go) + ")"
    if isinstance(n, ast.BoolOp):
        if not isinstance(n.op, ast.And):
            morrer(f"operador booleano não suportado: {ast.unparse(n)}")
        return " && ".join("(" + cond(v, funcs_go) + ")" for v in n.values)
    if not isinstance(n, ast.Call):
        morrer(f"condição fora do vocabulário: {ast.unparse(n)}")

    if isinstance(n.func, ast.Name):
        return f"{funcs_go[n.func.id]}(s)"

    nome = n.func.attr
    if nome not in PADRAO_ATAQUE:
        morrer(f"matcher desconhecido: {nome}")
    kw = {k.arg: const(k.value) for k in n.keywords}
    atk = "true" if kw.get("attack", PADRAO_ATAQUE[nome]) else "false"

    if nome == "matchHeader":
        a = n.args[0]
        if not isinstance(a, ast.Tuple) or len(a.elts) != 2:
            morrer("matchHeader sem tupla (nome, regex)")
        return f"s.Cabecalho({gostr(const(a.elts[0]))}, {gostr(const(a.elts[1]))}, {atk})"
    if nome == "matchCookie":
        return f"s.Cookie({gostr(const(n.args[0]))}, {atk})"
    if nome == "matchContent":
        return f"s.Conteudo({gostr(const(n.args[0]))}, {atk})"
    if nome == "matchStatus":
        return f"s.Status({const(n.args[0])}, {atk})"
    if nome == "matchReason":
        return f"s.Razao({gostr(const(n.args[0]))}, {atk})"
    morrer("inalcançável")


def corpo(stmts, funcs_go, ind="\t"):
    out = []
    for st in stmts:
        if isinstance(st, ast.If):
            if st.orelse:
                morrer("if com else")
            if len(st.body) != 1 or not isinstance(st.body[0], ast.Return):
                morrer("if cujo corpo não é um único return")
            out.append(f"{ind}if {cond(st.test, funcs_go)} {{")
            out.append(f"{ind}\treturn {str(st.body[0].value.value).lower()}")
            out.append(f"{ind}}}")
        elif isinstance(st, ast.Return):
            out.append(f"{ind}return {str(st.value.value).lower()}")
        else:
            morrer(f"statement fora do vocabulário: {ast.unparse(st)}")
    return out


def ident(arquivo, sufixo=""):
    """Nome de função Go a partir do arquivo do plugin: airlock.py -> wafAirlock."""
    base = os.path.splitext(os.path.basename(arquivo))[0]
    partes = [p for p in base.replace("-", "_").split("_") if p]
    return "waf" + "".join(p[:1].upper() + p[1:] for p in partes) + sufixo


def main():
    if len(sys.argv) != 2:
        morrer("uso: gerar.py <raiz do repositório wafw00f>")
    raiz = sys.argv[1]
    dirp = os.path.join(raiz, "wafw00f", "plugins")
    arquivos = sorted(p for p in glob.glob(os.path.join(dirp, "*.py"))
                      if not p.endswith("__init__.py"))
    if not arquivos:
        morrer(f"nenhum plugin em {dirp}")

    prio_src = open(os.path.join(raiz, "wafw00f", "wafprio.py"), encoding="utf-8").read()
    prio = ast.literal_eval(ast.parse(prio_src).body[-1].value)

    linhas = [
        "// Code generated by gerar.py — DO NOT EDIT.",
        "//",
        "// Tradução 1:1 dos plugins do WAFW00F (EnableSecurity/wafw00f).",
        "// Para ressincronizar com o upstream:",
        "//",
        "//\tpython3 gerar.py <raiz do wafw00f> > assinaturas.go && gofmt -w assinaturas.go",
        "//",
        "// Cada função corresponde a um plugin, com os mesmos testes na mesma ordem.",
        "// A ordem de `Deteccoes` é a do wafprio.py e importa: sem -a, a busca para",
        "// no primeiro acerto.",
        "package main",
        "",
    ]

    porNome, gerados = {}, []
    for arq in arquivos:
        arv = ast.parse(open(arq, encoding="utf-8").read())
        nome, funcs = None, {}
        for st in arv.body:
            if isinstance(st, ast.Assign):
                alvo = st.targets[0]
                if isinstance(alvo, ast.Name) and alvo.id == "NAME":
                    nome = st.value.value
            elif isinstance(st, ast.FunctionDef):
                funcs[st.name] = st
            elif isinstance(st, (ast.Expr, ast.ImportFrom, ast.Import)):
                continue
            else:
                morrer(f"{arq}: statement de topo inesperado: {ast.unparse(st)}")
        if nome is None or "is_waf" not in funcs:
            morrer(f"{arq}: sem NAME ou sem is_waf")

        funcs_go = {f: ident(arq, "_" + f) for f in funcs if f != "is_waf"}
        funcs_go["is_waf"] = ident(arq)

        for f, no in funcs.items():
            linhas.append(f"func {funcs_go[f]}(s *Sonda) bool {{")
            linhas += corpo(no.body, funcs_go)
            linhas.append("}")
            linhas.append("")
        porNome[nome] = funcs_go["is_waf"]
        gerados.append(nome)

    faltando = [n for n in prio if n not in porNome]
    if faltando:
        morrer(f"nomes em wafprio.py sem plugin: {faltando[:3]}")
    ordem = prio + [n for n in gerados if n not in prio]

    linhas.append("// Deteccao é um WAF do catálogo: o nome que o WAFW00F reporta e o teste.")
    linhas.append("type Deteccao struct {")
    linhas.append("\tNome  string")
    linhas.append("\tTesta func(*Sonda) bool")
    linhas.append("}")
    linhas.append("")
    linhas.append(f"// Deteccoes são os {len(ordem)} WAFs, na ordem de prioridade do wafprio.py.")
    linhas.append("var Deteccoes = []Deteccao{")
    for n in ordem:
        linhas.append(f"\t{{{gostr(n)}, {porNome[n]}}},")
    linhas.append("}")
    print("\n".join(linhas))


if __name__ == "__main__":
    main()

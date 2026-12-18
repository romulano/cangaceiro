#!/usr/bin/env python3
"""Servidor de EXEMPLO do contrato de integração do cangaceiro (v1), lendo AO VIVO uma
rodada do modo persistente do cve-php. Cada requisição relê o estado.json, então o que
o cve-php comprovar aparece para o cangaceiro sem cópia nem import.

    python3 servidor_exemplo_cvephp.py /mnt/dados/cve-php/artefatos/persistente/<execucao> [--porta 8792] [--token X]

URL base para cadastrar no cangaceiro: http://127.0.0.1:8792
Rotas: GET /catalogo · GET /itens?framework=&framework-version=&linguagem=&local=&q=&incluir_refutados=1 · GET /itens/<id_externo>
É um ponto de partida: o definitivo deve morar no próprio cve-php (ex.: /api/cangaceiro/...).
"""
import argparse, json, re, urllib.parse
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REFUTADOS = {"REFUTADO", "REFUTADO_POR_EXECUCAO", "INVALIDO"}


def carregar(rodada):
    est = json.load(open(f"{rodada}/estado.json", encoding="utf-8"))
    try:
        laudo = open(f"{rodada}/laudo.md", encoding="utf-8").read()
    except OSError:
        laudo = ""
    sev = {}
    for bloco in laudo.split("\n### ")[1:]:
        m = re.match(r"\[(\w+)\]", bloco)
        n = re.search(r"nonce da execução\*\*: `([0-9a-f]+)`", bloco)
        if m and n:
            sev[n.group(1)] = m.group(1).lower().replace("í", "i").replace("é", "e")
    exec_id = est["execucao"]
    tag = (est.get("tag_atual") or "").lstrip("v")
    itens = []
    for i in est.get("itens", []):
        if i.get("estado") != "avaliado":
            continue
        h, poc, ex = i["hipotese"], i.get("poc") or {}, i.get("execucao") or {}
        itens.append({
            "id_externo": f"{exec_id}/{i.get('nonce') or re.sub(r'[^A-Za-z0-9._-]+', '_', h['onde'])}",
            "titulo": f"{h.get('classe', '')} em {h['onde'].split(' ')[0]} — {h['efeito'][:110]}",
            "tags": {"componente": f"Illuminate/{i.get('parte', '')}", "cwe": h.get("classe", "")},
            "severidade": sev.get(i.get("nonce") or "", "medio"),
            "situacao": i.get("veredito") or "",
            "onde": h["onde"], "entrada": h.get("entrada", ""), "mecanismo": h.get("mecanismo", ""),
            "efeito": h.get("efeito", ""), "precondicao": h.get("precondicao", ""), "como_testar": h.get("como_testar", ""),
            "poc": (poc.get("o_que_observar", "") + "\n\nArquivo: " + str(ex.get("arquivo") or "")).strip(),
            "referencias": [f"http://127.0.0.1:8791/#/rodada/persistente/{exec_id}"],
            "extra": {"nonce": i.get("nonce"), "parte": i.get("parte"), "linha_do_efeito": ex.get("linha_do_efeito")},
        })
    fonte = {"id": "cve-php", "nome": "cve-php (auditoria de código PHP)", "tipo": "analise-codigo",
             "url": f"http://127.0.0.1:8791/#/rodada/persistente/{exec_id}",
             "descricao": f"modo persistente · {est.get('alvo')} {tag} · rodada {exec_id} (ao vivo)"}
    padrao = {"framework": "laravel", "framework-version": tag, "linguagem": "php"}
    return fonte, padrao, itens


class Handler(BaseHTTPRequestHandler):
    rodada, token = "", ""

    def responder(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.token and self.headers.get("Authorization") != f"Bearer {self.token}":
            return self.responder(401, {"erro": "token"})
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        fonte, padrao, itens = carregar(self.rodada)
        base = {"cangaceiro_integracao": "1", "fonte": fonte}
        if u.path == "/catalogo":
            vivos = [i for i in itens if i["situacao"] not in REFUTADOS]
            return self.responder(200, {**base, "catalogo": [{
                "framework": "laravel", "linguagem": "php", "versoes": [padrao["framework-version"]],
                "itens": len(vivos), "por_severidade": dict(Counter(i["severidade"] for i in vivos))}]})
        if u.path == "/itens":
            fw, lang = q.get("framework", ""), q.get("linguagem", "")
            if (fw and fw not in ("laravel", "laravel/framework")) or (lang and lang != "php"):
                return self.responder(200, {**base, "tags_padrao": padrao, "itens": []})
            sel = [i for i in itens if q.get("incluir_refutados") == "1" or i["situacao"] not in REFUTADOS]
            termos = q.get("q", "").lower().split()
            if termos:
                sel = [i for i in sel if any(t in json.dumps(i, ensure_ascii=False).lower() for t in termos)]
            # versão/local: o cangaceiro também filtra; aqui só a parte barata.
            return self.responder(200, {**base, "tags_padrao": padrao, "itens": sel})
        if u.path.startswith("/itens/"):
            alvo = urllib.parse.unquote(u.path[len("/itens/"):])
            for i in itens:
                if i["id_externo"] == alvo:
                    return self.responder(200, {**base, "tags_padrao": padrao, "item": i})
            return self.responder(404, {"erro": "item não encontrado"})
        return self.responder(404, {"erro": "rota fora do contrato"})

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("rodada")
    ap.add_argument("--porta", type=int, default=8792)
    ap.add_argument("--token", default="")
    a = ap.parse_args()
    Handler.rodada, Handler.token = a.rodada.rstrip("/"), a.token
    print(f"contrato cangaceiro v1 em http://127.0.0.1:{a.porta} (rodada {a.rodada})", flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.porta), Handler).serve_forever()

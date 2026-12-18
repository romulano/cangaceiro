#!/usr/bin/env python3
"""casos.py — monta os casos do teste diferencial e colhe o gabarito no original.

Ideia
-----
Para cada matcher de cada plugin (são ~500), monta UMA resposta sintética que
aquele matcher reconhece, roda o WAFW00F DE VERDADE sobre ela e anota quais WAFs
ele detectou. O Go roda os mesmos casos e os conjuntos têm de bater.

O gabarito vem do original, nunca de mim: as funções `is_waf` executadas aqui são
as do repositório do WAFW00F, e os matchers são os da classe WAFW00F. O que este
script faz é só (a) fabricar a entrada e (b) evitar que a classe toque a rede.

Fabricar a entrada
------------------
Uma assinatura é uma regex; para exercitá-la é preciso uma string que ela case.
`exemplo()` deriva essa string da própria regex, percorrendo a árvore que o
`re` monta: literal vira o caractere, classe vira um membro, repetição vira uma
ocorrência, alternativa vira o primeiro ramo. O resultado é conferido com
`re.search` antes de virar caso — padrão que não gera exemplo conferível é
pulado e contado, em vez de virar um caso que não testa nada.

Saída: JSON no stdout, uma lista de casos {nome, normal, ataque, esperado}.
"""

import ast
import glob
import json
import os
import re
import sys

try:
    import re._parser as sre_parse
except ImportError:
    import sre_parse


def _um_de(itens):
    """Escolhe um caractere concreto de uma classe (o [abc] ou o \\d da regex)."""
    for tipo, val in itens:
        t = str(tipo).split('.')[-1]
        if t == 'LITERAL':
            return chr(val)
        if t == 'RANGE':
            return chr(val[0])
        if t == 'CATEGORY':
            c = str(val).split('.')[-1]
            return {'CATEGORY_DIGIT': '5', 'CATEGORY_WORD': 'a', 'CATEGORY_SPACE': ' ',
                    'CATEGORY_NOT_DIGIT': 'a', 'CATEGORY_NOT_WORD': '-',
                    'CATEGORY_NOT_SPACE': 'a'}.get(c, 'a')
    return 'a'


def _percorrer(no):
    saida = []
    for tipo, val in no:
        t = str(tipo).split('.')[-1]
        if t == 'LITERAL':
            saida.append(chr(val))
        elif t == 'NOT_LITERAL':
            saida.append('a' if chr(val) != 'a' else 'b')
        elif t == 'ANY':
            saida.append('x')
        elif t == 'IN':
            negado = val and str(val[0][0]).split('.')[-1] == 'NEGATE'
            if negado:
                proibidos = {chr(v) for tt, v in val[1:]
                             if str(tt).split('.')[-1] == 'LITERAL'}
                saida.append(next(c for c in 'abcdefghijkxyz' if c not in proibidos))
            else:
                saida.append(_um_de(val))
        elif t in ('MAX_REPEAT', 'MIN_REPEAT'):
            minimo, _, sub = val
            for _ in range(max(minimo, 1)):
                saida.append(_percorrer(sub))
        elif t == 'SUBPATTERN':
            saida.append(_percorrer(val[3]))
        elif t == 'BRANCH':
            saida.append(_percorrer(val[1][0]))
        elif t in ('AT', 'ATOMIC_GROUP', 'ASSERT'):
            if t == 'ATOMIC_GROUP':
                saida.append(_percorrer(val))
        elif t == 'ASSERT_NOT':
            pass
        elif t == 'GROUPREF':
            pass
        else:
            raise ValueError(f'nó de regex não suportado: {t}')
    return ''.join(saida)


def exemplo(padrao):
    """String que a regex casa, ou None quando não deu para derivar."""
    try:
        s = _percorrer(sre_parse.parse(padrao))
    except Exception:
        return None
    return s if re.search(padrao, s, re.I) else None


def matchers_do_plugin(caminho):
    """Devolve os matchers do plugin, como (tipo, args...), na ordem do arquivo."""
    arv = ast.parse(open(caminho, encoding='utf-8').read())
    achados, nome = [], None
    padrao_ataque = {'matchHeader': False, 'matchCookie': False,
                     'matchContent': True, 'matchStatus': True, 'matchReason': True}
    for st in arv.body:
        if isinstance(st, ast.Assign) and getattr(st.targets[0], 'id', None) == 'NAME':
            nome = st.value.value
    for no in ast.walk(arv):
        if not (isinstance(no, ast.Call) and isinstance(no.func, ast.Attribute)):
            continue
        m = no.func.attr
        if m not in padrao_ataque:
            continue
        kw = {k.arg: k.value.value for k in no.keywords}
        atk = kw.get('attack', padrao_ataque[m])
        if m == 'matchHeader':
            a = no.args[0]
            achados.append(('header', a.elts[0].value, a.elts[1].value, atk))
        elif m == 'matchCookie':
            achados.append(('cookie', no.args[0].value, atk))
        elif m == 'matchContent':
            achados.append(('corpo', no.args[0].value, atk))
        elif m == 'matchStatus':
            achados.append(('status', no.args[0].value, atk))
        elif m == 'matchReason':
            achados.append(('razao', no.args[0].value, atk))
    return nome, achados


def resposta_base():
    return {'status': 200, 'razao': 'OK', 'headers': {}, 'corpo': ''}


def montar(matcher):
    """Uma resposta normal e uma de ataque em que só ESTE matcher tem sinal."""
    normal, ataque = resposta_base(), resposta_base()
    tipo = matcher[0]
    alvo = None
    if tipo == 'header':
        _, nome, padrao, atk = matcher
        v = exemplo(padrao)
        if v is None:
            return None
        alvo = ataque if atk else normal
        alvo['headers'].setdefault(nome, []).append(v)
    elif tipo == 'cookie':
        _, padrao, atk = matcher
        v = exemplo(padrao)
        if v is None:
            return None
        alvo = ataque if atk else normal
        alvo['headers'].setdefault('Set-Cookie', []).append(v)
    elif tipo == 'corpo':
        _, padrao, atk = matcher
        v = exemplo(padrao)
        if v is None:
            return None
        alvo = ataque if atk else normal
        alvo['corpo'] = '<html>lixo antes ' + v + ' lixo depois</html>'
    elif tipo == 'status':
        _, codigo, atk = matcher
        alvo = ataque if atk else normal
        alvo['status'] = codigo
    elif tipo == 'razao':
        _, texto, atk = matcher
        alvo = ataque if atk else normal
        alvo['razao'] = texto
    return normal, ataque


class RespostaFalsa:
    """O bastante da resposta do requests para os matchers do WAFW00F."""

    class Headers(dict):
        def get(self, k, d=None):
            for kk, vv in self.items():
                if kk.lower() == k.lower():
                    return vv
            return d

        def __contains__(self, k):
            return any(kk.lower() == str(k).lower() for kk in self.keys())

    def __init__(self, d):
        self.status_code = d['status']
        self.reason = d['razao']
        self.text = d['corpo']
        self.url = 'https://exemplo.invalido/'
        self.headers = self.Headers({k: ', '.join(v) for k, v in d['headers'].items()})


def main():
    if len(sys.argv) != 2:
        sys.exit('uso: casos.py <raiz do repositório wafw00f>')
    raiz = sys.argv[1]
    sys.path.insert(0, raiz)

    from wafw00f.lib import evillib
    evillib.waftoolsengine.Request = lambda self, *a, **k: None
    from wafw00f.main import WAFW00F

    motor = WAFW00F(target='https://exemplo.invalido/')

    plugins = sorted(p for p in glob.glob(os.path.join(raiz, 'wafw00f', 'plugins', '*.py'))
                     if not p.endswith('__init__.py'))

    casos, pulados = [], 0
    for p in plugins:
        nome, matchers = matchers_do_plugin(p)
        for i, m in enumerate(matchers):
            montado = montar(m)
            if montado is None:
                pulados += 1
                continue
            normal, ataque = montado
            motor.rq = RespostaFalsa(normal)
            motor.attackres = RespostaFalsa(ataque)
            esperado = [waf for waf in motor.checklist if motor.wafdetections[waf](motor)]
            casos.append({
                'nome': f'{os.path.basename(p)}#{i}:{m[0]}',
                'normal': normal, 'ataque': ataque, 'esperado': esperado,
            })

    print(json.dumps(casos))
    print(f'{len(casos)} casos, {pulados} matcher(s) sem exemplo derivável',
          file=sys.stderr)


if __name__ == '__main__':
    main()

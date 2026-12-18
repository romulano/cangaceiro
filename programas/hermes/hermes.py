#!/usr/bin/env python3
"""hermes — ponte HTTP local entre o analista e o CLI do Claude Code."""

import argparse
import errno
import json
import os
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSAO = "1.0"

MAX_CORPO = 8 << 20

MODELOS_GENERICOS = {"", "claude-code", "default", "padrao", "padrão"}

ESFORCOS = ("low", "medium", "high", "xhigh", "max")


class Resultado:
    """O que uma chamada ao `claude -p` produziu, com o bastante para a trilha
    explicar de onde veio: resposta sem custo nem duração é afirmação sem autor."""

    def __init__(self):
        self.ok = False
        self.texto = ""
        self.erro = ""
        self.stdout = ""
        self.stderr = ""
        self.saida = 0
        self.dur_ms = 0
        self.custo = 0.0
        self.turnos = 0
        self.sessao = ""
        self.modelo = ""
        self.tokens_in = 0
        self.tokens_out = 0
        self.limite_turnos = False


class Trabalho:
    """Uma chamada que continua viva depois que o cliente foi embora.

    Existe porque nem toda pergunta cabe no prazo de uma requisição HTTP. Uma
    forja pede ao modelo o código INTEIRO de uma ferramenta nova; o ctfmotor
    reserva 30 minutos para isso (`-forja-teto`), e o caminho até aqui
    estrangulava em 240s — `FALHOU: a chamada passou de 240s e foi encerrada`,
    com o trabalho jogado fora justamente quando era mais caro.

    O ticket resolve sem esticar requisição nenhuma: passou do prazo de
    RESPOSTA, o hermes devolve um `id` e o `claude` segue trabalhando até o
    prazo de TRABALHO. O cliente volta em `GET /jobs/<id>` quando quiser.
    """

    def __init__(self, ident, rota):
        self.id = ident
        self.rota = rota
        self.pronto = threading.Event()
        self.r = None
        self.criado = time.time()
        self.fim = 0.0
        self.promovido = False

    def esperar(self, prazo):
        """O Resultado, ou None se o prazo de resposta acabou antes."""
        return self.r if self.pronto.wait(prazo) else None

    def estado(self):
        return "pronto" if self.pronto.is_set() else "executando"

    def decorrido_ms(self):
        fim = self.fim or time.time()
        return int((fim - self.criado) * 1000)


class Ponte:
    def __init__(self, cfg):
        self.cfg = cfg
        self.vaga = threading.BoundedSemaphore(cfg.paralelas)
        self.lock = threading.Lock()
        self.em_voo = 0
        self.chamadas = 0
        self.falhas = 0
        self.custo = 0.0
        self.inicio = time.time()
        self.dir = cfg.dir or tempfile.mkdtemp(prefix="hermes-")
        os.makedirs(self.dir, exist_ok=True)
        self.dir_proprio = not cfg.dir
        self.jobs = {}
        self.jobs_lock = threading.Lock()

    def fechar(self):
        if self.dir_proprio:
            shutil.rmtree(self.dir, ignore_errors=True)

    def versao_claude(self):
        try:
            p = subprocess.run([self.cfg.claude, "--version"],
                               capture_output=True, text=True, timeout=20)
            return p.stdout.strip() or p.stderr.strip()
        except Exception as e:
            return f"indisponível: {e}"

    def argv(self, sistema_arq, modelo, permissao, turnos, negadas, ferramentas, esforco):
        a = [
            self.cfg.claude, "-p",
            "--output-format", "json",
            "--permission-prompts", "none",
            "--permission-mode", permissao,
            "--max-turns", str(turnos),
            "--no-session-persistence",
            "--strict-mcp-config",
            "--disable-slash-commands",
            "--setting-sources", "",
        ]
        if modelo:
            a += ["--model", modelo]
        if esforco:
            a += ["--effort", esforco]
        if sistema_arq:
            a += ["--system-prompt-file", sistema_arq]
        if negadas:
            a += ["--disallowed-tools", ",".join(negadas)]
        elif ferramentas:
            a += ["--tools", ferramentas]
        else:
            a += ["--tools", ""]
        return a

    def submeter(self, rota, sistema, prompt, **kw):
        """Dispara a chamada numa thread e devolve o Trabalho que a representa.

        `vivo` é embrulhado: enquanto o trabalho é síncrono, o cliente sumir
        continua cancelando (é o que impede pagar inferência para um socket
        morto). Depois de promovido a ticket o cliente DEVE sumir — foi ele que
        pediu o ticket —, e o vigia passa a responder "vivo" para sempre.
        """
        t = Trabalho(uuid.uuid4().hex[:16], rota)
        vivo = kw.pop("vivo", None)
        kw["vivo"] = (lambda: t.promovido or vivo()) if vivo is not None else None

        def corpo():
            try:
                t.r = self.chamar(sistema, prompt, **kw)
            except Exception as e:
                r = Resultado()
                r.erro = f"{type(e).__name__}: {e}"
                t.r = r
            finally:
                t.fim = time.time()
                t.pronto.set()
                if t.promovido:
                    r = t.r
                    estado = "ok" if r.ok else "FALHOU: " + primeiras_linhas(r.erro, 1)
                    log(f"{rota} ticket {t.id} terminou em {r.dur_ms/1000:.1f}s  "
                        f"US$ {r.custo:.4f}  in={r.tokens_in} out={r.tokens_out}  {estado}")

        threading.Thread(target=corpo, daemon=True).start()
        return t

    def promover(self, t):
        """Guarda o trabalho como ticket e devolve quantos há na memória."""
        t.promovido = True
        with self.jobs_lock:
            self.jobs[t.id] = t
            self._varrer()
            return len(self.jobs)

    def buscar_job(self, ident):
        with self.jobs_lock:
            self._varrer()
            return self.jobs.get(ident)

    def _varrer(self):
        """Some com o que já foi lido e com o que envelheceu. Chamada sempre com
        o lock tomado."""
        agora = time.time()
        for k, t in list(self.jobs.items()):
            if t.pronto.is_set() and agora - t.fim > self.cfg.job_ttl:
                del self.jobs[k]
        if len(self.jobs) > self.cfg.jobs_max:
            for k, _ in sorted(self.jobs.items(), key=lambda kv: kv[1].criado)[
                    :len(self.jobs) - self.cfg.jobs_max]:
                del self.jobs[k]

    def chamar(self, sistema, prompt, *, modelo="", permissao="", turnos=0,
               negadas=None, timeout=0, esforco="", vivo=None):
        cfg = self.cfg
        permissao = permissao or cfg.permissao
        turnos = turnos or cfg.turnos
        timeout = min(timeout or cfg.timeout, cfg.timeout_max)
        if modelo.strip().lower() in MODELOS_GENERICOS:
            modelo = cfg.modelo
        esforco = (esforco or cfg.esforco or "").strip()
        if esforco and esforco not in ESFORCOS:
            r = Resultado()
            r.erro = f"esforço {esforco!r} não existe (use: {', '.join(ESFORCOS)})"
            return r

        r = Resultado()
        r.modelo = modelo or "(padrão do CLI)"

        t0 = time.time()
        restante = self.esperar_vaga(timeout, vivo)
        if restante is None:
            r.dur_ms = int((time.time() - t0) * 1000)
            r.erro = ("fila cheia: nenhuma vaga livre dentro do prazo desta chamada"
                      if vivo is None or vivo() else
                      "o cliente desistiu da chamada enquanto ela esperava na fila")
            return r
        with self.lock:
            self.em_voo += 1
            self.chamadas += 1

        sistema_arq = ""
        try:
            if sistema.strip():
                fd, sistema_arq = tempfile.mkstemp(prefix="sistema-", suffix=".txt", dir=self.dir)
                with os.fdopen(fd, "w") as f:
                    f.write(sistema)
            argv = self.argv(sistema_arq, modelo, permissao, turnos, negadas or [],
                             cfg.ferramentas, esforco)
            if cfg.verboso:
                log("argv:", " ".join(argv))
            saida, erros, codigo, morto = self.rodar(argv, prompt, restante, vivo)
            r.dur_ms = int((time.time() - t0) * 1000)
            r.stdout, r.stderr, r.saida = saida, erros, codigo
            self.ler(r, saida, erros, codigo, morto, restante)
        except FileNotFoundError:
            r.dur_ms = int((time.time() - t0) * 1000)
            r.erro = (f"o CLI do Claude Code não está em {cfg.claude!r} — "
                      "instale-o ou aponte --claude para o caminho certo")
        except Exception as e:
            r.dur_ms = int((time.time() - t0) * 1000)
            r.erro = f"{type(e).__name__}: {e}"
        finally:
            if sistema_arq:
                try:
                    os.unlink(sistema_arq)
                except OSError:
                    pass
            with self.lock:
                self.em_voo -= 1
                self.custo += r.custo
                if not r.ok:
                    self.falhas += 1
            self.vaga.release()
        return r

    MIN_PROCESSO = 5

    def esperar_vaga(self, timeout, vivo):
        """Espera uma vaga sem passar do prazo da chamada e sem deixar de olhar
        para o cliente. Devolve os segundos que SOBRAM para o processo, ou None
        se não vale mais a pena subir o `claude`.

        A espera é fatiada porque o cliente pode desistir enquanto a chamada
        está na fila — e era aí que o hermes ficava cego: o vigia só nascia
        dentro de `rodar`, então uma chamada engavetada subia um Claude Code
        pago para um socket que já tinha fechado.
        """
        fim = time.time() + timeout
        if self.vaga.acquire(blocking=False):
            return timeout
        while True:
            if vivo is not None and not vivo():
                return None
            sobra = fim - time.time()
            if sobra <= self.MIN_PROCESSO:
                return None
            if self.vaga.acquire(timeout=min(0.5, sobra)):
                break
        sobra = fim - time.time()
        if sobra <= self.MIN_PROCESSO or (vivo is not None and not vivo()):
            self.vaga.release()
            return None
        return sobra

    def rodar(self, argv, prompt, timeout, vivo):
        """Roda o processo e devolve (stdout, stderr, código, motivo_da_morte)."""
        p = subprocess.Popen(
            argv, cwd=self.dir,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        )
        morto = ""
        parar = threading.Event()

        def vigia():
            while not parar.wait(0.5):
                if vivo is not None and not vivo():
                    nonlocal morto
                    morto = "o cliente desistiu da chamada antes da resposta"
                    self.matar(p)
                    return

        v = threading.Thread(target=vigia, daemon=True)
        v.start()
        try:
            saida, erros = p.communicate(prompt.encode(), timeout=timeout)
        except subprocess.TimeoutExpired:
            morto = f"a chamada passou de {timeout:.0f}s e foi encerrada"
            self.matar(p)
            saida, erros = p.communicate()
        finally:
            parar.set()
        return (saida or b"").decode("utf-8", "replace"), (erros or b"").decode("utf-8", "replace"), p.returncode, morto

    @staticmethod
    def matar(p):
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError, OSError):
            return
        try:
            p.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGKILL)
            except OSError:
                pass

    @staticmethod
    def ler(r, saida, erros, codigo, morto, timeout):
        """Traduz o que o `claude -p --output-format json` escreveu."""
        if morto:
            r.erro = morto
            return
        doc = None
        bruto = saida.strip()
        if bruto.startswith("{"):
            try:
                doc = json.loads(bruto)
            except json.JSONDecodeError:
                doc = None
        if doc is None:
            if codigo == 0 and bruto:
                r.ok, r.texto = True, bruto
            else:
                r.erro = primeiras_linhas(erros or bruto or
                                          f"o claude saiu com código {codigo} e não escreveu nada")
            return

        r.custo = float(doc.get("total_cost_usd") or 0.0)
        r.turnos = int(doc.get("num_turns") or 0)
        r.sessao = str(doc.get("session_id") or "")
        uso = doc.get("usage") or {}
        r.tokens_in = (int(uso.get("input_tokens") or 0)
                       + int(uso.get("cache_read_input_tokens") or 0)
                       + int(uso.get("cache_creation_input_tokens") or 0))
        r.tokens_out = int(uso.get("output_tokens") or 0)
        texto = doc.get("result")
        if not isinstance(texto, str):
            texto = ""
        subtipo = str(doc.get("subtype") or "")
        r.limite_turnos = subtipo == "error_max_turns"

        if doc.get("is_error") or codigo != 0 or subtipo not in ("success", ""):
            r.erro = primeiras_linhas(texto or erros or f"o claude falhou (subtype={subtipo!r}, saída {codigo})")
            return
        if not texto.strip():
            r.erro = "o claude respondeu sem texto nenhum"
            return
        r.ok, r.texto = True, texto


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"hermes/{VERSAO}"
    ponte = None
    cfg = None


    def log_message(self, fmt, *a):
        if self.cfg.verboso:
            log("http:", fmt % a)

    def responder(self, codigo, doc):
        corpo = json.dumps(doc, ensure_ascii=False).encode()
        try:
            self.send_response(codigo)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)
        except (BrokenPipeError, ConnectionResetError):
            log("cliente fechou a conexão antes da resposta")

    def erro(self, codigo, msg, tipo="invalid_request_error"):
        self.responder(codigo, {"error": {"message": msg, "type": tipo}})

    def corpo(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0:
            self.erro(400, "corpo vazio")
            return None
        if n > MAX_CORPO:
            self.erro(413, f"corpo de {n} bytes passa do teto de {MAX_CORPO}")
            return None
        try:
            return json.loads(self.rfile.read(n).decode("utf-8", "replace"))
        except json.JSONDecodeError as e:
            self.erro(400, f"corpo não é JSON válido: {e}")
            return None

    def autorizado(self):
        if not self.cfg.token:
            return True
        dado = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
        dado = dado or (self.headers.get("X-Token") or "").strip()
        if dado == self.cfg.token:
            return True
        self.erro(401, "token ausente ou errado", tipo="authentication_error")
        return False

    def vivo(self):
        """O cliente ainda está do outro lado? Um socket legível que devolve
        zero byte no MSG_PEEK é um socket fechado."""
        try:
            pronto, _, _ = select.select([self.connection], [], [], 0)
            if not pronto:
                return True
            return self.connection.recv(1, socket.MSG_PEEK) != b""
        except OSError as e:
            return e.errno == errno.EAGAIN
        except Exception:
            return True


    def do_GET(self):
        rota = self.path.split("?", 1)[0].rstrip("/") or "/"
        if rota in ("/healthz", "/health", "/"):
            p = self.ponte
            with p.lock:
                self.responder(200, {
                    "ok": True, "servico": "hermes", "versao": VERSAO,
                    "claude": p.versao_claude(), "modelo": self.cfg.modelo or "(padrão do CLI)",
                    "esforco": self.cfg.esforco or "(padrão do CLI)",
                    "em_voo": p.em_voo, "paralelas": self.cfg.paralelas,
                    "chamadas": p.chamadas, "falhas": p.falhas,
                    "custo_usd": round(p.custo, 6), "uptime_s": int(time.time() - p.inicio),
                    "tickets": len(p.jobs), "job_teto_s": self.cfg.job_teto,
                })
            return
        if rota == "/v1/models":
            agora = int(time.time())
            self.responder(200, {"object": "list", "data": [
                {"id": m, "object": "model", "created": agora, "owned_by": "hermes"}
                for m in ("claude-code", "opus", "sonnet", "haiku")
            ]})
            return
        if rota.startswith("/jobs/") or rota.startswith("/v1/jobs/"):
            self.job(rota.rsplit("/", 1)[-1])
            return
        self.erro(404, f"rota {rota} não existe (tente /v1/chat/completions, /run, /jobs/<id>, /healthz)")

    def do_POST(self):
        if not self.autorizado():
            return
        rota = self.path.split("?", 1)[0].rstrip("/") or "/"
        if rota == "/v1/chat/completions":
            self.chat()
        elif rota == "/run":
            self.run()
        else:
            self.erro(404, f"rota {rota} não existe (tente /v1/chat/completions ou /run)")

    def chat(self):
        req = self.corpo()
        if req is None:
            return
        msgs = req.get("messages")
        if not isinstance(msgs, list) or not msgs:
            self.erro(400, "faltou `messages`")
            return
        sistema, prompt = separar(msgs)
        if not prompt.strip():
            self.erro(400, "nenhuma mensagem de usuário com conteúdo")
            return
        self.despachar("/v1/chat/completions", req, sistema, prompt,
                       modelo=str(req.get("model") or ""),
                       timeout=int(req.get("timeout_seconds") or 0),
                       turnos=int(req.get("max_turns") or 0),
                       negadas=lista(req.get("disallowed_tools")),
                       permissao=str(req.get("permission_mode") or ""),
                       esforco=esforco_de(req))

    def run(self):
        req = self.corpo()
        if req is None:
            return
        prompt = texto_de(req.get("prompt"))
        if not prompt.strip():
            self.erro(400, "faltou `prompt`")
            return
        self.despachar("/run", req,
                       texto_de(req.get("system") or req.get("sistema") or ""), prompt,
                       modelo=str(req.get("model") or ""),
                       permissao=str(req.get("permission_mode") or ""),
                       turnos=int(req.get("max_turns") or 0),
                       negadas=lista(req.get("disallowed_tools")),
                       timeout=int(req.get("timeout_seconds") or 0),
                       esforco=esforco_de(req))


    def despachar(self, rota, req, sistema, prompt, **kw):
        """Roda a chamada e responde — direto, ou com um ticket se o cliente
        pediu agendamento e o prazo de resposta acabou antes do trabalho.

        `agendar` é opt-in de propósito. Um cliente que não conhece ticket
        receberia um 202 sem `choices` e quebraria em "campo não existe" no meio
        de uma corrida — o modo de falha mais caro que esta ponte tem.
        """
        prazo_resposta = min(kw.get("timeout") or self.cfg.timeout, self.cfg.timeout_max)
        agendar = bool(req.get("agendar") or req.get("async"))
        if agendar:
            kw["timeout"] = min(int(req.get("job_seconds") or 0) or self.cfg.job_teto,
                                self.cfg.job_teto)

        t = self.ponte.submeter(rota, sistema, prompt, vivo=self.vivo, **kw)
        r = t.esperar(prazo_resposta)
        if r is not None:
            self.registrar(rota, r)
            self.responder(*self.render(rota, r))
            return
        if not agendar:
            r = t.esperar(None)
            self.registrar(rota, r)
            self.responder(*self.render(rota, r))
            return
        n = self.ponte.promover(t)
        log(f"{rota} virou agendamento {t.id} depois de {prazo_resposta}s "
            f"({n} ticket(s) na memória)")
        self.responder(202, self.corpo_ticket(t))

    def render(self, rota, r):
        """(código, corpo) de um Resultado, na forma que a rota promete."""
        if rota == "/run":
            if r.ok:
                return 200, {
                    "ok": True, "result": r.texto,
                    "raw": {"stdout": r.texto, "stderr": "", "exit_code": r.saida},
                    "session_id": r.sessao, "custo_usd": r.custo,
                    "dur_ms": r.dur_ms, "num_turns": r.turnos,
                }
            return 200, {
                "ok": False, "result": "", "erro": r.erro,
                "raw": {"stdout": primeiras_linhas(r.stdout, 3), "stderr": r.erro,
                        "exit_code": r.saida},
                "dur_ms": r.dur_ms,
            }
        if not r.ok:
            return 502, {"error": {"message": r.erro, "type": "claude_code_error"}}
        return 200, {
            "id": "chatcmpl-" + uuid.uuid4().hex[:24],
            "object": "chat.completion",
            "created": int(time.time()),
            "model": r.modelo,
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": r.texto},
                "finish_reason": "length" if r.limite_turnos else "stop",
            }],
            "usage": {
                "prompt_tokens": r.tokens_in,
                "completion_tokens": r.tokens_out,
                "total_tokens": r.tokens_in + r.tokens_out,
            },
            "hermes": {"dur_ms": r.dur_ms, "custo_usd": r.custo,
                       "turnos": r.turnos, "sessao": r.sessao},
        }

    @staticmethod
    def corpo_ticket(t):
        """O que o cliente recebe enquanto o trabalho não terminou.

        `status` e `id` no primeiro nível para o analista poder decidir com um
        caminho por pontos, sem entender de HTTP. `object` mantém a resposta
        reconhecível para quem já fala OpenAI.
        """
        return {
            "id": t.id,
            "object": "hermes.job",
            "status": "executando",
            "rota": t.rota,
            "decorrido_ms": t.decorrido_ms(),
            "consultar_em": f"/jobs/{t.id}",
        }

    def job(self, ident):
        t = self.ponte.buscar_job(ident)
        if t is None:
            self.erro(404, f"ticket {ident} não existe (expirou, ou o hermes reiniciou)",
                      tipo="not_found")
            return
        if not t.pronto.is_set():
            self.responder(202, self.corpo_ticket(t))
            return
        self.responder(*self.render(t.rota, t.r))

    def registrar(self, rota, r):
        estado = "ok" if r.ok else "FALHOU: " + primeiras_linhas(r.erro, 1)
        log(f"{rota} {r.dur_ms/1000:.1f}s  US$ {r.custo:.4f}  "
            f"in={r.tokens_in} out={r.tokens_out} turnos={r.turnos}  {estado}")


def separar(msgs):
    """Reparte as mensagens no formato OpenAI em (prompt de sistema, prompt).

    Várias mensagens de sistema viram um bloco só; a conversa vira texto com o
    papel marcado, porque o `claude -p` recebe UM prompt e não uma lista."""
    sistema, conversa = [], []
    for m in msgs:
        if not isinstance(m, dict):
            continue
        papel = str(m.get("role") or "user")
        txt = texto_de(m.get("content"))
        if not txt.strip():
            continue
        if papel == "system":
            sistema.append(txt)
        else:
            conversa.append((papel, txt))
    if len(conversa) == 1:
        return "\n\n".join(sistema), conversa[0][1]
    junto = "\n\n".join(f"[{p}]\n{t}" for p, t in conversa)
    return "\n\n".join(sistema), junto


def texto_de(conteudo):
    """O `content` pode ser string ou lista de blocos — aceitar os dois evita
    que um cliente OpenAI comum quebre aqui por uma diferença de forma."""
    if isinstance(conteudo, str):
        return conteudo
    if isinstance(conteudo, list):
        partes = []
        for b in conteudo:
            if isinstance(b, str):
                partes.append(b)
            elif isinstance(b, dict) and isinstance(b.get("text"), str):
                partes.append(b["text"])
        return "\n".join(partes)
    if conteudo is None:
        return ""
    return str(conteudo)


def esforco_de(req):
    """`effort` é o nome do CLI, `esforco` o daqui, `reasoning_effort` o que um
    cliente compatível com OpenAI manda sem saber que existe um CLI atrás."""
    for chave in ("effort", "esforco", "esforço", "reasoning_effort"):
        v = req.get(chave)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def lista(v):
    if isinstance(v, list):
        return [str(x) for x in v if str(x).strip()]
    if isinstance(v, str) and v.strip():
        return [p.strip() for p in v.split(",") if p.strip()]
    return []


def primeiras_linhas(s, n=3):
    linhas = [l for l in (s or "").strip().splitlines() if l.strip()]
    if len(linhas) > n:
        linhas = linhas[:n] + ["…"]
    return " | ".join(linhas)


def log(*a):
    print("[hermes]", *a, file=sys.stderr, flush=True)


def flags(argv=None):
    p = argparse.ArgumentParser(
        prog="hermes",
        description="Ponte HTTP local entre o analista (ctfmotor) e o CLI do Claude Code.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""exemplos:
  hermes.py                       # 127.0.0.1:8765, sem ferramenta, modo plan
  hermes.py -m sonnet -n 4        # modelo mais barato, 4 chamadas em paralelo
  hermes.py -m claude-fable-5-1 -e max           # Fable 5.1 pensando o máximo
  hermes.py --ferramentas Read,Grep --turnos 4   # deixa o Claude ler arquivos
  curl -s localhost:8765/healthz  # está no ar?

o analista fala com ele sem configurar nada: o padrão de fábrica dele já é
http://127.0.0.1:8765/v1/chat/completions.""")
    p.add_argument("--addr", default=os.getenv("HERMES_ADDR", "127.0.0.1:8765"),
                   help="endereço de escuta (padrão: 127.0.0.1:8765)")
    p.add_argument("--claude", default=os.getenv("HERMES_CLAUDE", "claude"),
                   help="caminho do CLI do Claude Code")
    p.add_argument("-m", "--modelo", default=os.getenv("HERMES_MODELO", ""),
                   help="modelo (opus, sonnet, haiku…); vazio = o padrão do CLI")
    p.add_argument("-e", "--esforco", default=os.getenv("HERMES_ESFORCO", ""),
                   choices=["", *ESFORCOS],
                   help="quanto o modelo pensa antes de responder (low…max); vazio = o padrão do CLI")
    p.add_argument("-n", "--paralelas", type=int, default=int(os.getenv("HERMES_PARALELAS", "2")),
                   help="chamadas simultâneas ao claude (padrão: 2)")
    p.add_argument("-t", "--timeout", type=int, default=240,
                   help="prazo padrão de uma chamada, em segundos (padrão: 240)")
    p.add_argument("--timeout-max", type=int, default=900,
                   help="teto do prazo que o cliente pode pedir (padrão: 900)")
    p.add_argument("--job-teto", type=int, default=1800,
                   help="quanto um trabalho promovido a ticket pode rodar, em segundos "
                        "(padrão: 1800; a forja do ctfmotor pede 30min)")
    p.add_argument("--job-ttl", type=int, default=900,
                   help="quanto um ticket pronto fica guardado esperando ser lido (padrão: 900s)")
    p.add_argument("--jobs-max", type=int, default=64,
                   help="quantos tickets cabem na memória (padrão: 64)")
    p.add_argument("--turnos", type=int, default=3,
                   help="--max-turns do claude (padrão: 3)")
    p.add_argument("--permissao", default="plan",
                   choices=["plan", "manual", "dontAsk", "acceptEdits", "auto", "bypassPermissions"],
                   help="--permission-mode do claude (padrão: plan)")
    p.add_argument("--ferramentas", default="",
                   help="ferramentas liberadas (ex.: Read,Grep ou 'default'); vazio = nenhuma")
    p.add_argument("--dir", default="",
                   help="diretório de trabalho do claude; vazio = um temporário só dele")
    p.add_argument("--token", default=os.getenv("HERMES_TOKEN", ""),
                   help="exige Authorization: Bearer <token> nos POSTs")
    p.add_argument("-v", "--verboso", action="store_true", help="loga o argv de cada chamada")
    p.add_argument("-V", "--version", action="version", version=f"hermes {VERSAO}")
    return p.parse_args(argv)


def main(argv=None):
    cfg = flags(argv)
    if ":" not in cfg.addr:
        cfg.addr = "127.0.0.1:" + cfg.addr
    host, porta = cfg.addr.rsplit(":", 1)
    cfg.paralelas = max(1, cfg.paralelas)

    ponte = Ponte(cfg)
    Handler.ponte, Handler.cfg = ponte, cfg

    versao = ponte.versao_claude()
    if versao.startswith("indisponível"):
        log(f"!! {cfg.claude}: {versao}")
        log("!! o servidor sobe assim mesmo, mas toda chamada vai falhar até o CLI existir")

    srv = ThreadingHTTPServer((host, int(porta)), Handler)
    srv.daemon_threads = True
    log(f"hermes {VERSAO} no ar em http://{host}:{porta}  (claude: {versao})")
    log(f"     /v1/chat/completions   compatível com OpenAI — backend `hermes` do analista")
    log(f"     /run                   legado {{ok,result}} — backend `hermes-run`")
    log(f"     modelo={cfg.modelo or '(padrão)'} esforco={cfg.esforco or '(padrão)'} "
        f"paralelas={cfg.paralelas} "
        f"timeout={cfg.timeout}s ferramentas={cfg.ferramentas or 'nenhuma'} permissao={cfg.permissao}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        log("encerrando")
    finally:
        srv.server_close()
        ponte.fechar()
    return 0


if __name__ == "__main__":
    sys.exit(main())

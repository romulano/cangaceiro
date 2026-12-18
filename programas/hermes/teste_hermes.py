#!/usr/bin/env python3
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hermes

FALSO = r'''#!/usr/bin/env python3
import json, os, stat, sys, time
log = os.environ["FALSO_LOG"]
modo = os.environ.get("FALSO_MODO", "ok")
if "--version" in sys.argv:
    print("9.9.9 (falso)"); sys.exit(0)
argv = sys.argv[1:]
entrada = sys.stdin.read()
sistema, modo_arq = None, None
if "--system-prompt-file" in argv:
    p = argv[argv.index("--system-prompt-file") + 1]
    sistema = open(p).read()
    modo_arq = stat.S_IMODE(os.stat(p).st_mode)
json.dump({"argv": argv, "stdin": entrada, "cwd": os.getcwd(),
           "sistema": sistema, "modo_arq": modo_arq}, open(log, "w"))
if modo == "demora":
    time.sleep(60); sys.exit(0)
time.sleep(float(os.environ.get("FALSO_ESPERA", "0")))
if modo == "lixo":
    print("texto puro, sem json nenhum"); sys.exit(0)
if modo == "lixo-com-erro":
    print("meia resposta"); print("estourou o contexto", file=sys.stderr); sys.exit(1)
if modo == "erro":
    print(json.dumps({"type": "result", "subtype": "error_during_execution",
                      "is_error": True, "result": "credit balance is too low",
                      "num_turns": 1, "total_cost_usd": 0.0})); sys.exit(1)
if modo == "avisa":
    print("aviso: sua versao esta velha", file=sys.stderr)
print(json.dumps({"type": "result", "subtype": "success", "is_error": False,
                  "result": "RESPOSTA: " + entrada.strip()[:40],
                  "session_id": "sess-1", "num_turns": 1, "total_cost_usd": 0.0042,
                  "duration_ms": 12, "usage": {"input_tokens": 10, "output_tokens": 3,
                                               "cache_read_input_tokens": 5}}))
'''


class Base(unittest.TestCase):
    def sobe(self, *extra, modo="ok", espera=0):
        d = tempfile.mkdtemp(prefix="teste-hermes-")
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", d]))
        falso = os.path.join(d, "claude-falso")
        with open(falso, "w") as f:
            f.write(FALSO)
        os.chmod(falso, 0o755)
        self.log = os.path.join(d, "chamada.json")
        os.environ["FALSO_LOG"], os.environ["FALSO_MODO"] = self.log, modo
        os.environ["FALSO_ESPERA"] = str(espera)

        cfg = hermes.flags(["--claude", falso, *extra])
        self.ponte = hermes.Ponte(cfg)
        hermes.Handler.ponte, hermes.Handler.cfg = self.ponte, cfg
        srv = ThreadingHTTPServer(("127.0.0.1", 0), hermes.Handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(self.ponte.fechar)
        self.base = f"http://127.0.0.1:{srv.server_address[1]}"
        return self.base

    def post(self, rota, doc, cabecalhos=None):
        req = urllib.request.Request(self.base + rota, data=json.dumps(doc).encode(),
                                     headers={"Content-Type": "application/json",
                                              **(cabecalhos or {})})
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def get(self, rota):
        try:
            with urllib.request.urlopen(self.base + rota, timeout=30) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def chamada(self):
        with open(self.log) as f:
            return json.load(f)


class ContratoV1(Base):
    """O caminho padrão do analista: backend `hermes`, resposta em
    choices.0.message.content. Errar esse campo não dá erro na largada — dá
    "campo não existe" no meio da corrida, com a chamada já paga."""

    def test_resposta_no_caminho_que_o_analista_le(self):
        self.sobe()
        codigo, doc = self.post("/v1/chat/completions", {
            "model": "claude-code", "temperature": 0,
            "messages": [{"role": "system", "content": "voce e um analista"},
                         {"role": "user", "content": "julgue este achado"}]})
        self.assertEqual(codigo, 200)
        texto = doc["choices"][0]["message"]["content"]
        self.assertTrue(texto.startswith("RESPOSTA: julgue este achado"), texto)
        self.assertEqual(doc["choices"][0]["finish_reason"], "stop")
        self.assertEqual(doc["usage"]["prompt_tokens"], 15)
        self.assertEqual(doc["usage"]["completion_tokens"], 3)
        self.assertEqual(doc["hermes"]["custo_usd"], 0.0042)

    def test_o_prompt_nao_passa_por_argv(self):
        """A razão de existir do stdin aqui: o prompt carrega a -ia-instrucao da
        corrida, e ela costuma trazer a senha da conta de teste. argv é público
        na máquina inteira (`ps`)."""
        self.sobe()
        segredo = "a conta de teste e admin/Senha123"
        self.post("/v1/chat/completions", {
            "messages": [{"role": "system", "content": "sistema: " + segredo},
                         {"role": "user", "content": "pergunta: " + segredo}]})
        c = self.chamada()
        self.assertNotIn(segredo, " ".join(c["argv"]))
        self.assertIn(segredo, c["stdin"])
        self.assertIn(segredo, c["sistema"])
        self.assertEqual(c["modo_arq"], 0o600, oct(c["modo_arq"]))

    def test_claude_sobe_sem_ferramenta_e_sem_contexto_de_projeto(self):
        self.sobe()
        self.post("/v1/chat/completions", {"messages": [{"role": "user", "content": "oi"}]})
        argv = self.chamada()["argv"]
        self.assertIn("--tools", argv)
        self.assertEqual(argv[argv.index("--tools") + 1], "")
        for f in ("--no-session-persistence", "--strict-mcp-config",
                  "--disable-slash-commands", "--permission-prompts"):
            self.assertIn(f, argv)
        self.assertEqual(argv[argv.index("--permission-mode") + 1], "plan")
        self.assertNotEqual(self.chamada()["cwd"], os.getcwd())

    def test_ferramentas_variadicas_ficam_no_fim(self):
        """`--tools` e `--disallowed-tools` engolem o que vem depois. Foi assim
        que a primeira medição do CLI perdeu o prompt."""
        self.sobe("--ferramentas", "Read,Grep")
        self.post("/v1/chat/completions", {"messages": [{"role": "user", "content": "oi"}],
                                           "disallowed_tools": ["Bash", "Write"]})
        argv = self.chamada()["argv"]
        self.assertEqual(argv[-2:], ["--disallowed-tools", "Bash,Write"])

    def test_modelo_generico_nao_vira_flag(self):
        """`claude-code` é o rótulo que o analista põe no campo model, não um
        modelo — repassá-lo faria o CLI recusar a chamada."""
        self.sobe()
        self.post("/v1/chat/completions", {"model": "claude-code",
                                           "messages": [{"role": "user", "content": "oi"}]})
        self.assertNotIn("--model", self.chamada()["argv"])
        self.post("/v1/chat/completions", {"model": "sonnet",
                                           "messages": [{"role": "user", "content": "oi"}]})
        argv = self.chamada()["argv"]
        self.assertEqual(argv[argv.index("--model") + 1], "sonnet")

    def test_esforco_vai_como_flag_e_o_pedido_vence_a_do_servidor(self):
        """`-e max` é o piso; uma chamada pode pedir mais (ou menos) por
        tarefa — julgar um achado merece esforço que somar duas listas não."""
        self.sobe("-m", "claude-fable-5-1", "-e", "high")
        self.post("/v1/chat/completions", {"messages": [{"role": "user", "content": "oi"}]})
        argv = self.chamada()["argv"]
        self.assertEqual(argv[argv.index("--model") + 1], "claude-fable-5-1")
        self.assertEqual(argv[argv.index("--effort") + 1], "high")
        self.post("/v1/chat/completions", {"messages": [{"role": "user", "content": "oi"}],
                                           "effort": "max"})
        argv = self.chamada()["argv"]
        self.assertEqual(argv[argv.index("--effort") + 1], "max")
        self.post("/run", {"prompt": "oi", "reasoning_effort": "low"})
        argv = self.chamada()["argv"]
        self.assertEqual(argv[argv.index("--effort") + 1], "low")

    def test_esforco_inventado_morre_antes_de_abrir_processo(self):
        self.sobe()
        codigo, doc = self.post("/v1/chat/completions",
                                {"messages": [{"role": "user", "content": "oi"}],
                                 "effort": "maximo"})
        self.assertEqual(codigo, 502)
        self.assertIn("não existe", doc["error"]["message"])
        self.assertFalse(os.path.exists(self.log), "abriu processo para um esforço inválido")

    def test_falha_da_ia_vira_erro_legivel(self):
        self.sobe(modo="erro")
        codigo, doc = self.post("/v1/chat/completions",
                                {"messages": [{"role": "user", "content": "oi"}]})
        self.assertEqual(codigo, 502)
        self.assertIn("credit balance", doc["error"]["message"])

    def test_corpo_sem_mensagem_e_recusado_antes_de_gastar(self):
        self.sobe()
        codigo, doc = self.post("/v1/chat/completions", {"messages": []})
        self.assertEqual(codigo, 400)
        self.assertFalse(os.path.exists(self.log), "chamou o claude para um corpo inválido")


class ContratoRun(Base):
    """O caminho legado, backend `hermes-run`: texto em `result`, ok em `ok`,
    erro em `raw.stderr`."""

    def test_sucesso(self):
        self.sobe()
        codigo, doc = self.post("/run", {"prompt": "julgue isto", "permission_mode": "plan",
                                         "max_turns": 3, "timeout_seconds": 240,
                                         "disallowed_tools": ["Bash", "Write", "Edit"]})
        self.assertEqual(codigo, 200)
        self.assertTrue(doc["ok"])
        self.assertTrue(doc["result"].startswith("RESPOSTA: julgue isto"))
        self.assertEqual(doc["session_id"], "sess-1")

    def test_stderr_de_resposta_boa_nao_vaza_para_o_campo_de_erro(self):
        """O analista lê `raw.stderr` como ERRO. O CLI escreve aviso ali de vez
        em quando, e repassá-lo numa resposta boa faria o analista descartar uma
        resposta inteira — e isso não aparece como bug numa corrida, aparece
        como a IA falhando sem motivo."""
        self.sobe(modo="avisa")
        _, doc = self.post("/run", {"prompt": "oi"})
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["raw"]["stderr"], "")

    def test_falha_explica_no_lugar_certo(self):
        self.sobe(modo="erro")
        codigo, doc = self.post("/run", {"prompt": "oi"})
        self.assertEqual(codigo, 200)
        self.assertFalse(doc["ok"])
        self.assertIn("credit balance", doc["raw"]["stderr"])
        self.assertIn("credit balance", doc["erro"])


class Bordas(Base):
    def test_saida_sem_json_com_codigo_zero_ainda_e_resposta(self):
        self.sobe(modo="lixo")
        codigo, doc = self.post("/v1/chat/completions",
                                {"messages": [{"role": "user", "content": "oi"}]})
        self.assertEqual(codigo, 200)
        self.assertEqual(doc["choices"][0]["message"]["content"], "texto puro, sem json nenhum")

    def test_saida_sem_json_com_codigo_de_erro_e_falha(self):
        self.sobe(modo="lixo-com-erro")
        codigo, doc = self.post("/v1/chat/completions",
                                {"messages": [{"role": "user", "content": "oi"}]})
        self.assertEqual(codigo, 502)
        self.assertIn("estourou o contexto", doc["error"]["message"])

    def test_prazo_encerra_a_chamada_em_vez_de_pendurar(self):
        self.sobe("--timeout", "2", modo="demora")
        t0 = time.time()
        codigo, doc = self.post("/v1/chat/completions",
                                {"messages": [{"role": "user", "content": "oi"}]})
        gasto = time.time() - t0
        self.assertEqual(codigo, 502)
        self.assertIn("2s", doc["error"]["message"])
        self.assertLess(gasto, 20, "o prazo não encerrou a chamada")

    def test_prazo_pedido_nao_passa_do_teto(self):
        self.sobe("--timeout", "2", "--timeout-max", "3", modo="demora")
        t0 = time.time()
        codigo, _ = self.post("/v1/chat/completions",
                              {"messages": [{"role": "user", "content": "oi"}],
                               "timeout_seconds": 600})
        self.assertEqual(codigo, 502)
        self.assertLess(time.time() - t0, 20)

    def test_token_quando_configurado(self):
        self.sobe("--token", "abc")
        codigo, doc = self.post("/v1/chat/completions",
                                {"messages": [{"role": "user", "content": "oi"}]})
        self.assertEqual(codigo, 401)
        codigo, _ = self.post("/v1/chat/completions",
                              {"messages": [{"role": "user", "content": "oi"}]},
                              {"Authorization": "Bearer abc"})
        self.assertEqual(codigo, 200)

    def test_healthz_e_rota_desconhecida(self):
        self.sobe()
        codigo, doc = self.get("/healthz")
        self.assertEqual(codigo, 200)
        self.assertTrue(doc["ok"])
        self.assertIn("9.9.9", doc["claude"])
        codigo, _ = self.get("/nao-existe")
        self.assertEqual(codigo, 404)

    def test_uma_vaga_por_vez_quando_paralelas_e_um(self):
        self.sobe("-n", "1")
        ordem = []

        def bate():
            ordem.append(self.post("/v1/chat/completions",
                                   {"messages": [{"role": "user", "content": "oi"}]})[0])
        ts = [threading.Thread(target=bate) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(60)
        self.assertEqual(ordem, [200] * 4)


class Fila(Base):
    """O prazo de uma chamada é UM só, e vale da chegada à resposta.

    O defeito: `vaga.acquire(timeout=timeout)` e depois `rodar(..., timeout)`
    davam o prazo inteiro DUAS vezes. Com o padrão de 240s, uma chamada que
    esperasse 200s na fila ainda ganhava 240s de processo — 440s contra um
    analista que desiste em 240s (o teto por pergunta do `servir`) ou 300s (o
    http.Client). O log enchia de "cliente fechou a conexão antes da resposta"
    e a inferência do trecho final era paga para escrever num socket morto.
    """

    def ocupa_a_vaga(self):
        """Toma a única vaga e devolve uma função que a solta."""
        self.ponte.vaga.acquire()
        soltou = threading.Event()

        def solta():
            if not soltou.is_set():
                soltou.set()
                self.ponte.vaga.release()

        self.addCleanup(solta)
        return solta

    def test_espera_na_fila_sai_do_prazo_da_chamada(self):
        self.sobe("--timeout", "30", "-n", "1")
        solta = self.ocupa_a_vaga()
        threading.Timer(2.0, solta).start()

        t0 = time.time()
        restante = self.ponte.esperar_vaga(30, None)
        esperou = time.time() - t0

        self.assertIsNotNone(restante, "a vaga foi liberada; a chamada devia seguir")
        self.ponte.vaga.release()
        self.assertGreater(esperou, 1.5, "o teste não chegou a exercitar a fila")
        self.assertLess(restante, 30 - 1.5,
                        f"a fila comeu {esperou:.1f}s e o processo ainda recebeu {restante:.1f}s: "
                        "o prazo está sendo gasto duas vezes")
        self.assertGreater(restante, 30 - esperou - 1.0, "sobrou menos prazo do que o devido")

    def test_cliente_que_desiste_na_fila_nao_gasta_inferencia(self):
        self.sobe("--timeout", "30", "-n", "1", modo="demora")
        self.ocupa_a_vaga()
        os.unlink(self.log) if os.path.exists(self.log) else None

        t0 = time.time()
        r = self.ponte.chamar("sistema", "prompt", vivo=lambda: False)
        gasto = time.time() - t0

        self.assertFalse(r.ok)
        self.assertIn("desistiu", r.erro)
        self.assertLess(gasto, 5, "o hermes ficou preso na fila em vez de largar a chamada")
        self.assertFalse(os.path.exists(self.log),
                         "subiu um Claude Code pago para um cliente que já tinha ido embora")

    def test_prazo_curto_com_fila_ocupada_recusa_em_vez_de_subir_processo(self):
        self.sobe("--timeout", "3", "-n", "1", modo="demora")
        self.ocupa_a_vaga()
        os.unlink(self.log) if os.path.exists(self.log) else None

        t0 = time.time()
        r = self.ponte.chamar("sistema", "prompt")
        gasto = time.time() - t0

        self.assertFalse(r.ok)
        self.assertIn("fila cheia", r.erro)
        self.assertLess(gasto, 5)
        self.assertFalse(os.path.exists(self.log))


class Agendamento(Base):
    """Pergunta cara não morre no prazo da requisição: vira ticket.

    A forja pede ao modelo o código INTEIRO de uma ferramenta e o ctfmotor
    reserva 30 minutos para isso (`-forja-teto`), enquanto uma requisição HTTP
    razoável dura 4. O excedente virava `a chamada passou de 240s e foi
    encerrada` — trabalho jogado fora no ponto mais caro da corrida.
    """

    def ate_ficar_pronto(self, ident, limite=30):
        """Consulta o ticket como o analista faz, até sair de `executando`."""
        for _ in range(limite):
            codigo, doc = self.get(f"/jobs/{ident}")
            if doc.get("status") != "executando":
                return codigo, doc
            time.sleep(0.5)
        self.fail(f"o ticket {ident} nunca ficou pronto")

    def test_passar_do_prazo_vira_ticket_em_vez_de_matar_o_trabalho(self):
        self.sobe("--timeout", "1", espera=4)
        t0 = time.time()
        codigo, doc = self.post("/v1/chat/completions",
                                {"agendar": True,
                                 "messages": [{"role": "user", "content": "forje uma ferramenta"}]})
        self.assertEqual(codigo, 202, doc)
        self.assertEqual(doc["status"], "executando")
        self.assertTrue(doc["id"], "ticket sem identificador é inútil para consultar")
        self.assertLess(time.time() - t0, 3, "o 202 devia sair no prazo de RESPOSTA")

        codigo, doc = self.ate_ficar_pronto(doc["id"])
        self.assertEqual(codigo, 200, doc)
        self.assertIn("RESPOSTA:", doc["choices"][0]["message"]["content"])

    def test_ticket_pode_ser_lido_mais_de_uma_vez(self):
        self.sobe("--timeout", "1", espera=3)
        _, tk = self.post("/v1/chat/completions",
                          {"agendar": True, "messages": [{"role": "user", "content": "oi"}]})
        primeiro = self.ate_ficar_pronto(tk["id"])
        segundo = self.get(f"/jobs/{tk['id']}")
        self.assertEqual(primeiro[0], segundo[0])
        self.assertEqual(primeiro[1]["choices"][0]["message"]["content"],
                         segundo[1]["choices"][0]["message"]["content"])

    def test_rota_run_tambem_agenda_e_devolve_no_formato_dela(self):
        self.sobe("--timeout", "1", espera=3)
        codigo, tk = self.post("/run", {"agendar": True, "prompt": "oi"})
        self.assertEqual(codigo, 202, tk)
        codigo, doc = self.ate_ficar_pronto(tk["id"])
        self.assertEqual(codigo, 200)
        self.assertTrue(doc["ok"])
        self.assertIn("RESPOSTA:", doc["result"])

    def test_sem_agendar_o_prazo_continua_matando_a_chamada(self):
        """A regressão que importa: cliente que não conhece ticket não pode
        receber um 202 sem `choices` — quebraria em "campo não existe" no meio
        de uma corrida, o modo de falha mais caro desta ponte."""
        self.sobe("--timeout", "2", modo="demora")
        codigo, doc = self.post("/v1/chat/completions",
                                {"messages": [{"role": "user", "content": "oi"}]})
        self.assertEqual(codigo, 502)
        self.assertIn("2s", doc["error"]["message"])

    def test_ticket_que_nao_existe_diz_o_que_houve(self):
        self.sobe()
        codigo, doc = self.get("/jobs/naoexiste")
        self.assertEqual(codigo, 404)
        self.assertIn("expirou", doc["error"]["message"])


class Formato(unittest.TestCase):
    def test_separar_junta_sistemas_e_marca_os_papeis(self):
        s, p = hermes.separar([{"role": "system", "content": "a"},
                               {"role": "system", "content": "b"},
                               {"role": "user", "content": "pergunta"}])
        self.assertEqual(s, "a\n\nb")
        self.assertEqual(p, "pergunta")
        s, p = hermes.separar([{"role": "user", "content": "1"},
                               {"role": "assistant", "content": "2"},
                               {"role": "user", "content": "3"}])
        self.assertEqual(p, "[user]\n1\n\n[assistant]\n2\n\n[user]\n3")

    def test_conteudo_em_blocos(self):
        self.assertEqual(hermes.texto_de([{"type": "text", "text": "a"},
                                          {"type": "text", "text": "b"}]), "a\nb")
        self.assertEqual(hermes.texto_de("x"), "x")
        self.assertEqual(hermes.texto_de(None), "")

    def test_lista_aceita_string_e_lista(self):
        self.assertEqual(hermes.lista("Bash, Write"), ["Bash", "Write"])
        self.assertEqual(hermes.lista(["Bash"]), ["Bash"])
        self.assertEqual(hermes.lista(None), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)

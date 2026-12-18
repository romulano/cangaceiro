package main

const jsDestravar = `async () => {
  const dorme = ms => new Promise(r => setTimeout(r, ms));

  const autenticado = () => {
    const senha = document.querySelector('input[type=password]');
    const nav = document.querySelectorAll(
      'nav a, nav button, aside a, aside button, [role=navigation] a, [class*=sidebar] a').length;
    const saiu = /sair|logout|log out|encerrar sess/i.test(document.body.innerText);
    return !senha && (nav >= 3 || saiu);
  };

  // Já dentro (sessão do operador, ou cenário anterior): não mexe em nada.
  if (autenticado()) return true;
  if (!document.querySelector('input[type=password]')) return false;

  if (!window.__navprobeHook) {
    const orig = window.fetch;
    window.__navprobeFetchOriginal = orig;

    const corpo = {
      access_token: 'navprobe-token-sem-assinatura',
      refresh_token: 'navprobe-refresh',
      token_type: 'bearer',
      token: 'navprobe-token-sem-assinatura',
      authenticated: true, success: true, ok: true,
      user: {
        id: '00000000-0000-0000-0000-000000000001',
        login: 'navprobe', username: 'navprobe', name: 'navprobe',
        email: 'navprobe@exemplo.invalid',
        is_active: true, active: true, must_change_password: false,
        role: 'admin', role_name: 'Administrador', perfil: 'Administrador',
        roles: ['admin', 'Administrador'], permissions: ['*'], scopes: ['*'],
        is_admin: true, isAdmin: true, admin: true
      },
      tenant: { id: '00000000-0000-0000-0000-000000000002', slug: 'navprobe',
                name: 'navprobe', is_active: true }
    };
    const ehLogin = u => /\/(login|signin|sign-in|authenticate|auth\/token|sessions?)(\b|\/|\?|$)/i.test(u);

    window.fetch = function (input, init) {
      const u = typeof input === 'string' ? input : (input && input.url) || '';
      if (ehLogin(u)) {
        window.__navprobeUsou = true;
        return Promise.resolve(new Response(JSON.stringify(corpo), {
          status: 200, headers: { 'Content-Type': 'application/json' } }));
      }
      return orig.apply(this, arguments);
    };

    const abrir = XMLHttpRequest.prototype.open;
    const enviar = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.open = function (m, u) { this.__u = u; return abrir.apply(this, arguments); };
    XMLHttpRequest.prototype.send = function () {
      if (ehLogin(this.__u || '')) {
        window.__navprobeUsou = true;
        Object.defineProperty(this, 'readyState', { value: 4 });
        Object.defineProperty(this, 'status', { value: 200 });
        Object.defineProperty(this, 'responseText', { value: JSON.stringify(corpo) });
        Object.defineProperty(this, 'response', { value: JSON.stringify(corpo) });
        setTimeout(() => { this.onreadystatechange && this.onreadystatechange(); this.onload && this.onload(); }, 0);
        return;
      }
      return enviar.apply(this, arguments);
    };
    window.__navprobeHook = true;
  }

  // Preenche com credencial que NÃO existe: se a recusa viesse do servidor,
  // seria aqui que ela apareceria.
  const set = (el, v) => {
    const d = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value');
    d.set.call(el, v);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const senha = document.querySelector('input[type=password]');
  const form = senha.closest('form') || document;
  const texto = [...form.querySelectorAll('input')].find(i => i !== senha && i.type !== 'hidden');
  if (texto) set(texto, 'navprobe-usuario-inexistente');
  set(senha, 'navprobe-senha-invalida-' + Date.now());

  const botao = form.querySelector('button[type=submit]') ||
                form.querySelector('button') ||
                form.querySelector('input[type=submit]');
  if (botao) botao.click();
  else if (form.requestSubmit) form.requestSubmit();
  else return false;

  // A SPA precisa montar. Confere em intervalos em vez de dormir um valor fixo:
  // aplicação rápida não paga espera longa, e lenta não é reprovada por pressa.
  for (let i = 0; i < 20; i++) {
    await dorme(400);
    if (autenticado()) return true;
  }
  return autenticado();
}`

const jsLimparSessaoForjada = `() => {
  try {
    for (const k of Object.keys(localStorage)) {
      const v = localStorage.getItem(k) || '';
      if (v.indexOf('navprobe') !== -1) localStorage.removeItem(k);
    }
    for (const k of Object.keys(sessionStorage)) {
      const v = sessionStorage.getItem(k) || '';
      if (v.indexOf('navprobe') !== -1) sessionStorage.removeItem(k);
    }
  } catch (e) {}
  return true;
}`

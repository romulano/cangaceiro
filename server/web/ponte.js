"use strict";
/* Serviços que LEEM missões (ex.: Relatório de Ensino). O cangaceiro não envia nada:
   aqui só se autoriza quem pode pedir e se confere o que é entregue. */
async function pontePost(url,body){
  const r=await fetch(url,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const j=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(j.error||r.status);
  return j;
}
async function renderPonte(el){
  if(!el)return;
  let d;
  try{ d=await api('/api/ponte'); }catch(e){ el.innerHTML='<div class="muted">Leitura de missões indisponível.</div>'; return; }
  const escutas=d.escutas||[], servicos=d.servicos||[];
  el.innerHTML=`<div class="note" style="margin-bottom:10px">Um serviço externo pode <b>pedir</b> as missões <b>encerradas e com achado</b>, só para leitura e com IP, senhas, cookies e segredos trocados por marcadores. O cangaceiro nunca envia nada por conta própria.</div>
    <div style="margin-bottom:10px;font-size:12px">${escutas.length?escutas.map(e=>`<div style="color:${e.erro?'#ef4444':'#22c55e'}">● <span class="mono">http://${esc(e.endereco)}</span> ${e.erro?esc(e.erro):'no ar'}</div>`).join(''):'<span class="muted">Desligado. Para ligar, defina <span class="mono">CANGACEIRO_PONTE_ADDR=IP:8798</span> no .env e reinicie.</span>'}</div>
    ${servicos.length?`<div class="grid cards in-grid">${servicos.map(s=>`<div class="card"><h3 style="margin:0;font-size:13px">${esc(s.nome)}</h3>
      <div class="kv"><span class="k">autorizado em</span><span>${iWhen(s.criado)}</span></div>
      <div class="kv"><span class="k">último acesso</span><span>${iWhen(s.ultimo_acesso)}</span></div>
      <div class="kv"><span class="k">última missão lida</span><span class="mono">${esc(s.ultima_missao||'—')}</span></div>
      <button class="pill btn" style="margin-top:8px" data-ponte-del="${esc(s.id)}">revogar</button></div>`).join('')}</div>`:'<div class="muted" style="font-size:12px">Nenhum serviço autorizado.</div>'}
    <div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap"><button class="ibtn" id="ponte-novo">Autorizar serviço</button><button class="ibtn ghost" id="ponte-ver">Ver o que é entregue</button></div>`;
  $$('[data-ponte-del]',el).forEach(b=>b.onclick=()=>{
    const s=servicos.find(x=>x.id===b.dataset.ponteDel);
    showConfirm(`Revogar "${s.nome}"? O token dele para de funcionar na hora.`,async()=>{
      try{ await pontePost('/api/ponte/revogar',{id:s.id}); }catch(e){ showAlert('Não revoguei: '+e.message); }
      renderPonte(el);
    },{yesLabel:'Revogar'});
  });
  $('#ponte-novo',el).onclick=()=>ponteAutorizar(el);
  $('#ponte-ver',el).onclick=pontePrevia;
}
function ponteAutorizar(el){
  $('#drawer-body').innerHTML=`<h2>Autorizar serviço</h2>
    <div class="formgrid" style="margin-top:12px"><label>Nome do serviço<input id="ponte-nome" class="inp" maxlength="80" placeholder="Relatório de Ensino"></label></div>
    <div style="display:flex;gap:8px;margin-top:16px"><button class="ibtn" id="ponte-criar">Gerar token</button></div>
    <div id="ponte-msg" style="margin-top:12px;font-size:12px"></div>`;
  $('#ponte-criar').onclick=async()=>{
    const b=$('#ponte-criar'), msg=$('#ponte-msg'); b.disabled=true;
    try{
      const j=await pontePost('/api/ponte',{nome:$('#ponte-nome').value.trim()});
      msg.className=''; msg.innerHTML=`<b>Copie agora: este token não aparece de novo.</b><input class="inp mono" style="margin-top:8px;width:100%" readonly value="${esc(j.token)}">`;
      $('input',msg).onfocus=e=>e.target.select(); $('input',msg).focus();
      renderPonte(el);
    }catch(e){ msg.className='bad'; msg.textContent='Não autorizei: '+e.message; b.disabled=false; }
  };
  openDrawer(); setTimeout(()=>{const n=$('#ponte-nome'); if(n)n.focus();},50);
}
async function pontePrevia(){
  $('#drawer-body').innerHTML='<h2>O que é entregue</h2><div class="muted" id="ponte-pv">carregando…</div>'; openDrawer();
  const box=()=>$('#ponte-pv');
  let l;
  try{ l=(await api('/api/ponte/missoes')).missoes||[]; }catch(e){ if(box())box().textContent='erro ao listar as missões'; return; }
  if(!box())return;
  if(!l.length){ box().textContent='Nenhuma missão encerrada com achado.'; return; }
  box().className=''; box().innerHTML=`<div class="muted" style="font-size:12px;margin:8px 0">Dados sem formato conhecido, como um nome no meio de um texto, não são reconhecidos pela máscara. Confira aqui antes de autorizar um serviço.</div>
    <select class="inp" id="ponte-sel" style="width:100%">${l.map(m=>`<option value="${esc(m.id)}">${esc((m.fim||'').slice(0,10))} · ${esc(m.nome)}</option>`).join('')}</select>
    <div class="muted" id="ponte-info" style="font-size:12px;margin:8px 0"></div><pre class="mono" id="ponte-json" style="white-space:pre-wrap;word-break:break-word;font-size:11px;max-height:65vh;overflow:auto"></pre>`;
  const ver=async()=>{
    const id=$('#ponte-sel').value; $('#ponte-info').textContent='montando…'; $('#ponte-json').textContent='';
    let txt='',info='';
    try{ const d=await api('/api/ponte/previa?id='+encodeURIComponent(id)); txt=JSON.stringify(d,null,2);
      info=`${d.requisicoes.enviadas} de ${d.requisicoes.total} requisições · ${Math.round(txt.length/1024)} KB`; }
    catch(e){ info='Esta missão não pode ser lida agora (erro '+e.message+').'; }
    const s=$('#ponte-sel'); if(!s||s.value!==id)return;
    $('#ponte-info').textContent=info; $('#ponte-json').textContent=txt;
  };
  $('#ponte-sel').onchange=ver; ver();
}

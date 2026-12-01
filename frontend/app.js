let attacchi=[], idx=0, eseguiti=[];
let fasi={}, navigabile=false;
const $=id=>document.getElementById(id);
const esc=s=>(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;');
const wait=ms=>new Promise(r=>setTimeout(r,ms));
const STEPS=['scan','reason','exploit'];
const PAUSA=4000; // durata di ogni fase dello slideshow (ms)

function setStep(name){
  const i=STEPS.indexOf(name);
  STEPS.forEach((s,k)=>{
    const el=document.querySelector(`.step[data-step="${s}"]`);
    el.classList.toggle('done', k<i);
    el.classList.toggle('active', k===i);
  });
}

function showPhase(name){
  setStep(name);
  const exploit=(name==='exploit');
  $('gate').classList.toggle('hidden', !exploit);
  $('targetbar').classList.toggle('hidden', !exploit);
  $('riepilogo').innerHTML = exploit ? '' : (fasi[name]||'');
}

function vaiA(name){ if(navigabile) showPhase(name); }

function reset(){
  navigabile=false; attacchi=[]; eseguiti=[]; fasi={}; idx=0;
  $('flow').classList.add('hidden');
  $('risultati').classList.add('hidden');
  $('resetbar').classList.add('hidden');
  $('gate').classList.add('hidden');
  $('landing').classList.remove('hidden');
  $('btnAnalizza').disabled=false;
  window.scrollTo(0,0);
}

async function analizza(){
  const b=$('btnAnalizza'); b.disabled=true; navigabile=false;
  $('targetShow').textContent=$('target').value;
  $('landing').classList.add('hidden');
  $('flow').classList.remove('hidden');
  $('risultati').classList.add('hidden');
  $('resetbar').classList.add('hidden');
  $('gate').classList.add('hidden');
  $('targetbar').classList.add('hidden');
  setStep('scan');
  $('riepilogo').innerHTML='<p class="meta">Scanning in corso (nmap + enumeration web)...</p>';

  let d;
  try{
    const r=await fetch('/run',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({target:$('target').value})});
    d=await r.json();
  }catch(e){ $('riepilogo').innerHTML='<p class="meta">Errore: '+esc(''+e)+'</p>';
    b.disabled=false; $('resetbar').classList.remove('hidden'); return; }
  if(d.errore){ $('riepilogo').innerHTML='<p class="meta">Errore: '+esc(d.errore)+'</p>';
    b.disabled=false; $('resetbar').classList.remove('hidden'); return; }

  const surf=(d.superficie&&d.superficie.attack_surface)||[];
  fasi.scan='<h3>Fase 1 &middot; Scanning</h3>'
    +`<p class="meta">Vexel individua cosa e' esposto dal bersaglio: con <strong>nmap</strong> rileva porte aperte, `
    +`servizi e versioni; con l'<strong>enumerazione web</strong> mappa form, parametri ed endpoint. `
    +`Sono i possibili punti d'ingresso da cui partira' l'analisi. Rilevati ${surf.length} elementi.</p>`
    +surf.map(s=>`<div class="summary-item">`
        +`<span class="tag">${esc(s.endpoint||s.servizio||'?')}</span>`
        +`${esc(s.servizio||'')}${s.versione?(' &middot; '+esc(s.versione)):''}`
        +(s.porta?` &middot; porta ${esc(''+s.porta)}`:'')
        +(Array.isArray(s.candidato_vuln)&&s.candidato_vuln.length
           ?`<div class="meta">Possibili debolezze: ${s.candidato_vuln.map(esc).join(' &middot; ')}</div>`:'')
        +`</div>`).join('');

  attacchi=(d.attacchi||[]).map(x=>({vettore:x.vettore,codice:x.codice,checked:true}));
  fasi.reason='<h3>Fase 2 &middot; Reasoning</h3>'
    +`<p class="meta">Dalla superficie rilevata, Vexel sceglie i vettori d'attacco piu' promettenti `
    +`(scartando i falsi positivi dello scanner). Selezionati ${attacchi.length} vettori.</p>`
    +attacchi.map((a,i)=>`<div class="summary-item">`
        +`<span class="tag">${i+1}.</span><strong>${esc(a.vettore.vulnerabilita)}</strong>`
        +`<div class="meta">${esc(a.vettore.motivazione)}</div></div>`).join('');

  showPhase('scan');   await wait(PAUSA);
  showPhase('reason'); await wait(PAUSA);
  showPhase('exploit');
  if(!attacchi.length){ $('riepilogo').innerHTML='<p class="meta">Nessun vettore sfruttabile.</p>'; }
  else { idx=0; render(); }

  navigabile=true; b.disabled=false;
  $('resetbar').classList.remove('hidden');
}

function salvaCorrente(){ if(!attacchi.length)return;
  attacchi[idx].codice=$('codice').value; attacchi[idx].checked=$('chk').checked; }
function render(){ const a=attacchi[idx];
  $('contatore').textContent=`Attacco ${idx+1} / ${attacchi.length}`;
  $('vuln').textContent=a.vettore.vulnerabilita||'(vettore)';
  $('motiv').textContent=a.vettore.motivazione||'';
  $('codice').value=a.codice||''; $('chk').checked=!!a.checked;
  $('selinfo').textContent=`${attacchi.filter(x=>x.checked).length} selezionati`; }
function prev(){salvaCorrente(); idx=(idx-1+attacchi.length)%attacchi.length; render();}
function next(){salvaCorrente(); idx=(idx+1)%attacchi.length; render();}

function renderRisultati(){
  const lista=$('lista'); lista.innerHTML='';
  eseguiti.forEach((e,i)=>{
    const stato = e.stato || (e.ok?'breccia':'nessuna');   // compat con risultati vecchi
    const cls = stato==='breccia'?'ok':(stato==='errore'?'fail':'warn');
    const label = stato==='breccia'?'BRECCIA':(stato==='errore'?'ERRORE':'NESSUNA BRECCIA');
    const div=document.createElement('div');
    div.className='res '+cls;
    let h=`<div class="res-head"><span class="badge ${cls}">${label}</span>`
      +`<strong>${esc(e.vettore.vulnerabilita)}</strong></div>`
      +`<p class="verdict">${esc(e.motivo)}</p>`;
    // didascalia multi-ipotesi: spiega che il reasoning ha piu' ipotesi per questo vettore
    const ip=e.vettore.ipotesi||[], curIdx=(e.vettore.ipotesi_idx!=null?e.vettore.ipotesi_idx:0);
    if(ip.length>1){
      const rimaste=ip.length-1-curIdx;
      let cap=`Questo vettore ha <strong>${ip.length} ipotesi</strong> di vulnerabilita'; finora e' stata testata la ${curIdx+1}ª`;
      cap += stato==='breccia' ? ' (confermata).'
           : (rimaste>0 ? ` — ne restano ${rimaste}: premi «Riprova con le altre ipotesi» per provarle.`
                        : ' (ipotesi esaurite).');
      h+=`<p class="meta ipcap">${cap}</p>`
        +`<details class="iplist"><summary>Ipotesi considerate dal reasoning</summary><ol>`
        +ip.map((hh,k)=>`<li${k===curIdx?' class="cur"':''}>${esc(hh.vulnerabilita||'')}${k===curIdx?' ← testata':''}</li>`).join('')
        +`</ol></details>`;
    }
    if(stato==='breccia' && e.dati) h+=`<div class="dati"><span class="meta">Dati estratti:</span> <code>${esc(e.dati)}</code></div>`;
    h+=`<details><summary>Mostra prove (controllo vs attacco)</summary><pre>${esc(e.output)}</pre></details>`;
    if(stato==='breccia'){
      h+=`<div><button class="defend" onclick="ripara(${i})">&#128737; Ripara la vulnerabilita'</button></div>`
        +`<div class="fixbox hidden" id="fix-${i}"></div>`;
    } else {
      const testo = stato==='errore' ? 'Riprova (errore dello strumento)' : 'Riprova con le altre ipotesi';
      h+=`<label class="retry"><input type="checkbox" onchange="eseguiti[${i}].retry=this.checked;aggiornaBtn()"> ${testo}</label>`;
    }
    div.innerHTML=h; lista.appendChild(div);
  });
  aggiornaBtn();
}
function aggiornaBtn(){
  const n=eseguiti.filter(e=>!e.ok && e.retry).length;
  $('btnRetry').classList.toggle('hidden', n===0);
  $('btnRetry').textContent=`Riprova attacchi selezionati (${n})`;
}
async function esegui(){ salvaCorrente();
  const scelti=attacchi.filter(a=>a.checked);
  if(!scelti.length){alert('Seleziona almeno un attacco.');return;}
  $('risultati').classList.remove('hidden'); $('lista').textContent='Esecuzione nella sandbox...';
  $('btnRetry').classList.add('hidden');
  try{
    const r=await fetch('/execute',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({codici:scelti.map(a=>a.codice)})});
    const d=await r.json(); if(d.errore){$('lista').textContent='Errore: '+d.errore;return;}
    eseguiti=d.risultati.map((res,i)=>({...res, vettore:scelti[i].vettore, codice:scelti[i].codice, retry:false}));
    renderRisultati();
  }catch(e){$('lista').textContent='Errore: '+e;}
}
async function riprova(){
  const da=eseguiti.map((e,i)=>({e,i})).filter(o=>!o.e.ok && o.e.retry);
  if(!da.length) return;
  const btn=$('btnRetry'); btn.disabled=true; btn.textContent='Ritentativo in corso...';
  const payload={ target:$('target').value, ritenta: da.map(o=>({vettore:o.e.vettore, feedback:o.e.output})) };
  try{
    const r=await fetch('/retry',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(payload)});
    const d=await r.json(); if(d.errore){alert('Errore: '+d.errore);return;}
    d.risultati.forEach((nuovo,k)=>{ const i=da[k].i; eseguiti[i]={...eseguiti[i], ...nuovo, retry:false}; });
    renderRisultati();
  }catch(e){alert('Errore: '+e);}
  finally{ btn.disabled=false; }
}

/* ---- SELF-DEFENSE ---- */
async function ripara(i){
  const e=eseguiti[i], box=$('fix-'+i);
  box.classList.remove('hidden');
  box.innerHTML='<p class="meta">Genero la correzione del codice del bersaglio...</p>';
  try{
    const r=await fetch('/defend/propose',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({vulnerabilita:e.vettore.vulnerabilita})});
    const d=await r.json();
    if(d.errore||!d.fix){ box.innerHTML='<p class="meta">Impossibile proporre una correzione'
      +(d.errore?': '+esc(d.errore):'')+'.</p>'; return; }
    box.innerHTML=`<h4>Correzione proposta per target_app.py</h4>`
      +`<p class="meta">Rivedi (e modifica) il codice, poi applicalo. L'originale viene salvato in backup (.bak).</p>`
      +`<textarea id="fixcode-${i}" spellcheck="false">${esc(d.fix)}</textarea>`
      +`<div><button class="primary" onclick="applicaFix(${i})">Applica e verifica</button></div>`
      +`<div id="fixstat-${i}"></div>`;
  }catch(err){ box.innerHTML='<p class="meta">Errore: '+esc(''+err)+'</p>'; }
}
async function applicaFix(i){
  const e=eseguiti[i], nuovo=$('fixcode-'+i).value, stat=$('fixstat-'+i);
  stat.innerHTML='<p class="meta">Applico la correzione e ri-verifico lo stesso attacco...</p>';
  try{
    const r=await fetch('/defend/apply',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({nuovo_codice:nuovo, codice_attacco:e.codice})});
    const d=await r.json();
    if(d.errore){ stat.innerHTML='<p class="meta">'+esc(d.errore)+'</p>'; return; }
    stat.innerHTML = d.chiuso
      ? `<p><span class="badge ok">RIPARATO</span> La vulnerabilita' e' chiusa: lo stesso attacco ora fallisce.</p>`
        +`<details><summary>Mostra ri-verifica</summary><pre>${esc(d.output)}</pre></details>`
      : `<p><span class="badge fail">ANCORA VULNERABILE</span> ${esc(d.verdetto||'')}</p>`
        +`<details><summary>Mostra ri-verifica</summary><pre>${esc(d.output)}</pre></details>`;
  }catch(err){ stat.innerHTML='<p class="meta">Errore: '+esc(''+err)+'</p>'; }
}

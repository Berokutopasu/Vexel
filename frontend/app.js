let attacchi=[], idx=0, eseguiti=[];
let fasi={}, navigabile=false;
let esercizi=[], lezScelta='';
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
  navigabile=false; attacchi=[]; eseguiti=[]; fasi={}; idx=0; esercizi=[]; lezScelta='';
  $('lezioni').classList.add('hidden');
  $('esercizi').classList.add('hidden');
  $('flow').classList.add('hidden');
  $('risultati').classList.add('hidden');
  $('resetbar').classList.add('hidden');
  $('gate').classList.add('hidden');
  $('landing').classList.remove('hidden');
  $('btnAnalizza').disabled=false;
  window.scrollTo(0,0);
}

/* ---- FASE 1: scoperta lezioni (solo target multi-lezione come WebGoat) ---- */
async function analizza(){
  const b=$('btnAnalizza'); const tgt=$('target').value;
  if(!tgt){ alert('Inserisci un indirizzo valido.'); return; }
  const lbl=b.textContent; b.disabled=true; b.textContent='Ricognizione...'; navigabile=false;
  $('targetShow').textContent=tgt;
  // durante la ricognizione resto sul landing: niente pipe, niente picker (non so ancora cos'e')
  $('lezioni').classList.add('hidden'); $('esercizi').classList.add('hidden');
  $('flow').classList.add('hidden'); $('risultati').classList.add('hidden');
  $('resetbar').classList.remove('hidden');

  let d;
  try{
    const r=await fetch('/lessons',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({target:tgt})});
    d=await r.json();
  }catch(e){ d={}; }
  b.textContent=lbl; b.disabled=false;

  $('landing').classList.add('hidden');
  if(d && d.errore){
    $('flow').classList.remove('hidden'); setStep('scan');
    $('riepilogo').innerHTML='<p class="meta">Errore: '+esc(d.errore)+'</p>'; return;
  }
  if(d && Array.isArray(d.lezioni) && d.lezioni.length){
    mostraLezioni(d.lezioni); return;            // WebGoat: picker -> (scelta) -> pipe
  }
  await avviaRun({target:tgt});                  // non-WebGoat: SOLO pipe, picker mai mostrato
}

function mostraLezioni(lezioni){
  window._lezioni=lezioni;
  $('flow').classList.add('hidden'); $('esercizi').classList.add('hidden');
  $('lezioni').classList.remove('hidden');
  const items=lezioni.map((l,i)=>{
    const nome=l.replace('.lesson','');
    return `<button class="ghost lezbtn" data-nome="${esc(nome.toLowerCase())}" onclick="scegliLezione(${i})">${esc(nome)}</button>`;
  }).join('');
  $('listaLezioni').innerHTML =
    `<p class="meta">Vexel ha individuato <strong>${lezioni.length}</strong> lezioni. `
    + `Filtra e scegli su quale concentrare l'analisi (come lo scope di un pentest reale).</p>`
    + `<input class="lezsearch" id="lezSearch" placeholder="Filtra le lezioni..." oninput="filtraLezioni()" autocomplete="off">`
    + `<div class="lezgrid" id="lezGrid">${items}</div>`;
}

function filtraLezioni(){
  const q=($('lezSearch').value||'').toLowerCase().trim();
  document.querySelectorAll('#lezGrid .lezbtn').forEach(b=>{
    b.style.display = b.dataset.nome.includes(q) ? '' : 'none';
  });
}

/* ---- FASE 2: scansione mirata + stima di risolvibilita' ---- */
async function scegliLezione(i){
  const lez=window._lezioni[i];
  lezScelta=lez;
  $('lezioni').classList.add('hidden');
  $('esercizi').classList.remove('hidden');
  $('lezScelta').textContent=lez.replace('.lesson','');
  $('listaEsercizi').innerHTML='<p class="meta">Scansione mirata della lezione e stima di risolvibilita\'...</p>';
  let d;
  try{
    const r=await fetch('/assess',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({target:$('target').value, lezione:lez})});
    d=await r.json();
  }catch(e){ $('listaEsercizi').innerHTML='<p class="meta">Errore: '+esc(''+e)+'</p>'; return; }
  if(d.errore){ $('listaEsercizi').innerHTML='<p class="meta">Errore: '+esc(d.errore)+'</p>'; return; }
  mostraEsercizi(d.esercizi||[]);
}

const MAX_SEL=4;   // come il reasoning: al massimo 4 vettori per run

function mostraEsercizi(lista){
  esercizi=lista;
  const band={Alta:'ok', Media:'warn', Bassa:'fail'};
  if(!lista.length){
    $('listaEsercizi').innerHTML='<p class="meta">Nessun esercizio attaccabile trovato in questa lezione.</p>'
      +'<button class="ghost" onclick="tornaLezioni()">&#9664; altre lezioni</button>';
    return;
  }
  // preseleziona le "Alta" fino a MAX_SEL
  let pre=0;
  const rows=lista.map((e,i)=>{
    const cls=band[e.risolvibilita]||'warn';
    const def=(e.risolvibilita==='Alta' && pre<MAX_SEL); if(def) pre++;
    return `<div class="summary-item eserc">`
      +`<label class="eserc-sel"><input type="checkbox" class="esc-chk" data-i="${i}" ${def?'checked':''} onchange="aggiornaSel(this)"> `
      +`<span class="badge ${cls}">${esc(e.risolvibilita||'?')}</span> `
      +`<span class="tag">${esc(e.endpoint||'')}</span> <strong>${esc(e.classe||'')}</strong></label>`
      +`<div class="meta">${esc(e.motivo||'')}</div>`
      +`</div>`;
  }).join('');
  $('listaEsercizi').innerHTML =
    `<p class="meta">Stima della capacita' di Vexel di brecciare ciascun esercizio `
    + `(Alta/Media/Bassa, solo indicativa). Seleziona fino a <strong>${MAX_SEL}</strong> esercizi `
    + `(le "Alta" sono gia' preselezionate).</p>`
    + rows
    + `<div class="row" style="margin-top:.6rem">`
    +   `<button class="primary" onclick="attaccaSelezionati()">Attacca selezionati (<span id="selN">0</span>)</button>`
    +   `<button class="ghost" onclick="tornaLezioni()">&#9664; altre lezioni</button>`
    + `</div>`;
  aggiornaSel();
}

function aggiornaSel(cb){
  const chks=[...document.querySelectorAll('#listaEsercizi .esc-chk')];
  let n=chks.filter(c=>c.checked).length;
  if(n>MAX_SEL && cb){ cb.checked=false; n--; alert('Puoi selezionare al massimo '+MAX_SEL+' esercizi per run.'); }
  const selN=$('selN'); if(selN) selN.textContent=n;
}

function tornaLezioni(){ $('esercizi').classList.add('hidden'); $('lezioni').classList.remove('hidden'); }

function attaccaSelezionati(){
  const scelti=[...document.querySelectorAll('#listaEsercizi .esc-chk')].filter(c=>c.checked);
  if(!scelti.length){ alert('Seleziona almeno un esercizio.'); return; }
  const endpoints=scelti.slice(0,MAX_SEL).map(c=>esercizi[+c.dataset.i].endpoint);
  $('esercizi').classList.add('hidden');
  avviaRun({target:$('target').value, lezione:lezScelta, endpoints});
}

/* ---- FASE 3: pipeline exploit (slideshow esistente) ---- */
async function avviaRun(payload){
  navigabile=false;
  $('flow').classList.remove('hidden');
  $('risultati').classList.add('hidden');
  $('gate').classList.add('hidden');
  $('targetbar').classList.add('hidden');
  setStep('scan');
  $('riepilogo').innerHTML='<p class="meta">Scanning in corso (nmap + enumeration + browser headless)...</p>';

  let d;
  try{
    const r=await fetch('/run',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(payload)});
    d=await r.json();
  }catch(e){ $('riepilogo').innerHTML='<p class="meta">Errore: '+esc(''+e)+'</p>'; return; }
  if(d.errore){ $('riepilogo').innerHTML='<p class="meta">Errore: '+esc(d.errore)+'</p>'; return; }

  const surf=(d.superficie&&d.superficie.attack_surface)||[];
  fasi.scan='<h3>Fase 1 &middot; Scanning</h3>'
    +`<p class="meta">Vexel individua cosa e' esposto dal bersaglio: con <strong>nmap</strong> rileva porte aperte, `
    +`servizi e versioni; con l'<strong>enumerazione</strong> statica e a <strong>browser headless</strong> mappa form, `
    +`parametri ed endpoint (anche quelli costruiti via JavaScript). Rilevati ${surf.length} elementi.</p>`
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

  navigabile=true;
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
    const cls = stato==='breccia'?'ok':(stato==='potenziale'?'info':(stato==='errore'?'fail':'warn'));
    const label = stato==='breccia'?'BRECCIA':(stato==='potenziale'?'POTENZIALE':(stato==='errore'?'ERRORE':'NESSUNA BRECCIA'));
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
    if(e.retry_scartato) h+=`<p class="meta">Ipotesi alternative provate: nessun esito migliore, risultato precedente mantenuto.</p>`;
    if(stato!=='breccia'){
      const testo = stato==='errore' ? 'Riprova (errore dello strumento)' : 'Riprova con le altre ipotesi';
      h+=`<label class="retry"><input type="checkbox" onchange="eseguiti[${i}].retry=this.checked;aggiornaBtn()"> ${testo}</label>`;
    }
    div.innerHTML=h; lista.appendChild(div);
  });
  aggiornaBtn();
  if(eseguiti.length) $('btnReport').classList.remove('hidden');
  $('risultati').scrollIntoView({behavior:'smooth', block:'start'});
}
function aggiornaBtn(){
  const nonBrecc=eseguiti.filter(e=>e.stato!=='breccia');
  const haUntried=e=>(((e.vettore&&e.vettore.ipotesi&&e.vettore.ipotesi.length)||1)-1) > ((e.vettore&&e.vettore.ipotesi_idx)||0);
  const restanoIpotesi=nonBrecc.some(haUntried);
  const selDaRitentare=eseguiti.filter(e=>!e.ok && e.retry).length;

  // 1) finche' restano ipotesi alternative: retry per-vettore (selezionato con le checkbox)
  const showPerVett = selDaRitentare>0 && restanoIpotesi;
  $('btnRetry').classList.toggle('hidden', !showPerVett);
  $('btnRetry').textContent=`Riprova attacchi selezionati (${selDaRitentare})`;

  // 2) ipotesi esaurite ma restano vettori non riusciti: il pulsante diventa RETRY TOTALE
  const showTot = nonBrecc.length>0 && !restanoIpotesi;
  $('btnRetryAll').classList.toggle('hidden', !showTot);
  $('btnRetryAll').textContent=`\u{1F517} Riprova tutto con i dati raccolti (${nonBrecc.length})`;
  const note=$('retryAllNote'); if(note) note.classList.toggle('hidden', !showTot);
}
async function esegui(){ salvaCorrente();
  const scelti=attacchi.filter(a=>a.checked);
  if(!scelti.length){alert('Seleziona almeno un attacco.');return;}
  $('risultati').classList.remove('hidden'); $('lista').textContent='Esecuzione nella sandbox...';
  $('btnRetry').classList.add('hidden'); $('btnReport').classList.add('hidden');
  $('btnRetryAll').classList.add('hidden');
  $('risultati').scrollIntoView({behavior:'smooth'});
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
  $('btnReport').classList.add('hidden');
  const payload={ target:$('target').value, ritenta: da.map(o=>({vettore:o.e.vettore, feedback:o.e.output})) };
  try{
    const r=await fetch('/retry',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(payload)});
    const d=await r.json(); if(d.errore){alert('Errore: '+d.errore);return;}
    const RANK={breccia:3, potenziale:2, nessuna:1, errore:0};
    d.risultati.forEach((nuovo,k)=>{
      const i=da[k].i, vecchio=eseguiti[i];
      const tot=(vecchio.vettore&&vecchio.vettore.ipotesi&&vecchio.vettore.ipotesi.length)||1;
      // retry NON distruttivo: tieni il risultato migliore, non perdere breccia/potenziale
      if((RANK[nuovo.stato]??-1) >= (RANK[vecchio.stato]??-1)) eseguiti[i]={...vecchio, ...nuovo, retry:false};
      else { eseguiti[i]={...vecchio, retry:false, retry_scartato:true}; }
      // dopo un retry per-vettore TUTTE le ipotesi rimaste sono state provate dal backend:
      // segna l'esaurimento anche se il nuovo esito e' stato scartato (altrimenti il retry
      // totale non comparirebbe mai)
      if(eseguiti[i].vettore) eseguiti[i].vettore={...eseguiti[i].vettore, ipotesi_idx: tot-1};
    });
    renderRisultati();
  }catch(e){alert('Errore: '+e);}
  finally{ btn.disabled=false; }
}

async function riprovaTutto(){
  if(!eseguiti.length) return;
  const nonBrecc=eseguiti.filter(e=>e.stato!=='breccia').length;
  if(!nonBrecc) return;
  const btn=$('btnRetryAll'); btn.disabled=true; btn.textContent='Retry totale in corso...';
  $('btnReport').classList.add('hidden'); $('btnRetry').classList.add('hidden');
  const payload={ target:$('target').value,
    elementi: eseguiti.map(e=>({vettore:e.vettore, output:e.output, stato:e.stato,
                                motivo:e.motivo, dati:e.dati, codice:e.codice})) };
  try{
    const r=await fetch('/retry_globale',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(payload)});
    const d=await r.json(); if(d.errore){alert('Errore: '+d.errore);return;}
    const RANK={breccia:3, potenziale:2, nessuna:1, errore:0};
    d.risultati.forEach((nuovo,i)=>{
      const vecchio=eseguiti[i]; if(!vecchio) return;
      if((RANK[nuovo.stato]??-1) >= (RANK[vecchio.stato]??-1)) eseguiti[i]={...vecchio, ...nuovo, retry:false};
      else { eseguiti[i]={...vecchio, retry:false, retry_scartato:true}; }
    });
    renderRisultati();
  }catch(e){alert('Errore: '+e);}
  finally{ btn.disabled=false; }
}

async function scaricaReport(){
  if(!eseguiti.length){ alert('Esegui prima almeno un attacco.'); return; }
  const payload={ target:$('target').value,
    risultati: eseguiti.map(e=>({stato:e.stato, motivo:e.motivo, dati:e.dati,
                                 output:e.output, vettore:e.vettore})) };
  try{
    const r=await fetch('/report',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(payload)});
    const ct=r.headers.get('content-type')||'';
    if(ct.includes('application/pdf')){
      const blob=await r.blob(); const url=URL.createObjectURL(blob);
      const a=document.createElement('a'); a.href=url; a.download='vexel_report.pdf'; a.click();
      URL.revokeObjectURL(url);
    } else {
      const d=await r.json().catch(()=>({})); alert('Errore: '+(d.errore||'report non generato'));
    }
  }catch(e){ alert('Errore: '+e); }
}
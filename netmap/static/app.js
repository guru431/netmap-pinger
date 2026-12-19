'use strict';

const $ = id => document.getElementById(id);
const own=(obj,key)=>obj&&Object.hasOwn(obj,key)?obj[key]:undefined;
const displayTarget=target=>own(state?.idna,target)||target;
let nodesById=new Map(),pollPending=false;
const NS = 'http://www.w3.org/2000/svg';
const newId = () => Array.from(crypto.getRandomValues(new Uint8Array(16)), b=>b.toString(16).padStart(2,'0')).join('');
const labels = {up:tr("Доступен"), partial:tr("Частично доступен"), down:tr("Недоступен"), unknown:tr("Ещё не проверен"), stale:tr("Данные устарели"), error:tr("Ошибка проверки"), paused:tr("Мониторинг приостановлен"), unmonitored:tr("Без мониторинга"), gap:tr("Нет измерений"), optional:tr("Недоступность допускается")};
const colors = {up:'var(--up)', partial:'var(--partial)', down:'var(--down)', unknown:'var(--quiet)', stale:'var(--stale)', error:'var(--probe-error)', paused:'var(--quiet)', unmonitored:'var(--quiet)', gap:'var(--quiet)', optional:'var(--stale)'};
const channels = {
  wan:{label:tr("Внешний (WAN)"),short:'WAN'}, lan:{label:tr("Локальная сеть (LAN)"),short:'LAN'},
  'sites-vpn':{label:tr("Площадки через VPN"),short:'VPN'}, openvpn:{label:'VPN OpenVPN',short:'OVPN'},
  'wg-my':{label:tr("VPN WireGuard · личные"),short:'WG'}, 'wg-work':{label:tr("VPN WireGuard · рабочие"),short:'WG'},
  internet:{label:tr("Публичный интернет"),short:'INET'}
};
const channelLabels = Object.fromEntries(Object.entries(channels).map(([key,{label}])=>[key,label]));
let state = null, graph = null, selected = null, renderedRevision = -1, editLayout = false, detailsOpen = false;
let view = {x:-50, y:-50, w:1400, h:1000}, drag = null, saving = false, loading = false, online = false;
let nodeElements = new Map(), edgeElements = new Map(), listElements = new Map(), toastTimer;
let addressElements = new Map();
const initialAddressComments = new WeakMap(), formLocks = new WeakMap();
let editorInstance = 0, refreshAfterWrite = false;
let autoFit = true, followSite=false, diagnosticController = null, undoEdit=null, requestedRound=null;
let serverGeneration = null, topologyEpoch = 0, localWrites = 0, selectedSite = null;
const topologyHeaders=()=>serverGeneration?{'X-Netmap-Generation':serverGeneration}:{};
const diagramOrientation = matchMedia('(orientation: portrait)');
let passwordChanged = false;
const nodeMoveDirections = {ArrowLeft:[-1,0],ArrowRight:[1,0],ArrowUp:[0,-1],ArrowDown:[0,1]};
const keyboardMoves = [];
const layoutSelection = new Set();
let groupSelect = false;
let movingWithKeyboard = false;
const touchPointers = new Map();
let pinch = null, blockMapClick = false;
const svg = $('map');
let diagramView = false, diagramOverview = false;
let diagramLayout = new Map(), diagramSites = [], diagramRoutes = new Map(), diagramLinkBounds = [];
const mapViewKey = 'netmap-map-view';
const editLayoutTitle = $('edit-layout').title;

function elem(tag, attrs = {}, text = null) {
  const el = document.createElementNS(NS, tag);
  for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, value);
  if (text !== null) el.textContent = text;
  return el;
}
function html(tag, className = '', text = '') {
  const el = document.createElement(tag); el.className = className; el.textContent = text; return el;
}
function toast(message) {
  $('toast').textContent = message; $('toast').hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => $('toast').hidden = true, 7000);
}
function createDialogLoader(dialog,{beforeOpen=false}={}){
  let current;
  function cancel(){current?.abort();current=null;}
  dialog.addEventListener('close',()=>{if(!dialog.open)cancel();});
  return ()=>{
    cancel();
    const controller=current=new AbortController();
    return {signal:controller.signal,isCurrent:()=>controller===current&&(beforeOpen||dialog.open)};
  };
}

async function api(path, options = {}) {
  const timeout=AbortSignal.timeout(path.startsWith('api/map')||path.startsWith('api/netwatch')?65000:12000);
  const signal=options.signal?AbortSignal.any([options.signal,timeout]):timeout;
  let response;
  try{
    response=await fetch(mapEndpoint(path),{...options,signal,headers:{'X-Netmap-Request':'1',...options.headers}});
    if(response.ok)return response.status===204?null:await response.json();
  }catch(error){
    if(signal.reason?.name==='TimeoutError')throw new Error(tr("Превышено время ожидания ответа сервера"));
    if(error instanceof TypeError)throw new Error(tr("Нет связи с сервером"));
    throw error;
  }
  if(signal.aborted)signal.throwIfAborted();
  if (!response.ok) {
    let message = tr("Ошибка сервера ({0})", response.status);
    let field;
    try {
      const {detail}=await response.json();
      if(Array.isArray(detail)&&detail[0]?.loc){
        field=detail[0].loc.slice(1);
        const path=field.map(key=>typeof key==='number'?key+1:key).join(' · ');
        message=path+' — '+serverMessage(detail[0].msg.replace(/^Value error, /,''));
      }else message=apiMessage(detail);
    }catch (_) { /* HTTP errors without JSON */ }
    const error=Object.assign(new Error(message),{field,status:response.status,code:response.headers.get("X-Netmap-Error")});
    if(!signal.aborted&&!path.startsWith('api/login')&&(error.status===401||error.code==='map-unavailable'))handleSessionError(error);
    throw error;
  }
}
function resetEditor(dialog, form) {
  dialog.dataset.instance=String(++editorInstance);
  formLocks.get(form)?.();
  delete dialog.dataset.original;
}

function formValues(form){
  return [...form.querySelectorAll('input,select,textarea')].map(field=>field.type==='checkbox'?field.checked:field.value);
}
function rememberForm(form){
  form.closest('dialog').dataset.original=JSON.stringify(formValues(form));
}
function mayDiscard(dialog){
  if(dialog.hasAttribute('aria-busy'))return false;
  const form=dialog.querySelector('form');
  const original=dialog.dataset.original;
  return !original||JSON.stringify(formValues(dialog.id==='settings-dialog'?$('settings-form'):form))===original||
    confirm(tr("Отбросить несохранённые изменения? Отмена вернёт к редактированию."));
}

function rebaseForm(dialog,current,fields,errorId){
  if(Number(dialog.dataset.revision)===graph.revision&&Number(dialog.dataset.generation)===topologyEpoch)return true;
  const changed=[];
  for(const [id,value] of Object.entries(current)){
    const input=$(id),base=fields[id],local=input.value,remote=String(value??'');
    if(remote===base)continue;
    if(local===base)input.value=remote;
    else if(local!==remote){
      const label=value=>input.tagName==='SELECT'&&nodesById.has(value)?nodeChoice(nodesById.get(value)):value;
      changed.push(tr("На карте «{0}», в форме «{1}»",label(remote),label(local)));
    }
    fields[id]=remote;
  }
  dialog.dataset.revision=graph.revision;dialog.dataset.generation=topologyEpoch;
  $(errorId).textContent=[tr("Карта изменилась. Проверьте изменения и подтвердите сохранение черновика."),...changed].join(' ');
  return false;
}

function refreshEdgeChoices(required=false){
  for(const select of [$('edge-from'),$('edge-to')]){
    const value=select.value;
    select.required||=required;
    select.replaceChildren(required?new Option(tr("Выберите узел"),''):select.options[0],
      ...graph.nodes.map(n=>new Option(nodeChoice(n),n.id)));
    select.value=value;
  }
}
function resetRemovedEdge(dialog){
  dialog.dataset.id='';
  dialog.dataset.revision=graph.revision;dialog.dataset.generation=topologyEpoch;
  edgeFields=edgeValues();$('delete-edge').hidden=true;refreshEdgeChoices(true);
  $('edge-edit-error').textContent=tr("Связь удалена. Можно сохранить её как новую.");
}
function reviewConflict(submission){
  submission.onConflict=async()=>{
    const refreshed=await refreshConflict();
    if(!submission.isCurrent())return;
    if(!refreshed||!graph){$(submission.errorId).textContent=tr("Не удалось обновить карту. Повторите попытку.");return;}
    const dialog=submission.form.closest('dialog');
    if(dialog.id==='edge-dialog'){
      const edge=graph.edges.find(e=>e.id===dialog.dataset.id);
      if(dialog.dataset.id&&!edge){resetRemovedEdge(dialog);return;}
      refreshEdgeChoices();
      rebaseForm(dialog,edgeValues(edge),edgeFields,submission.errorId);
    }else{
      rebaseForm(dialog,settingsValues(),settingsFields,submission.errorId);
      syncTestMail();
    }
  };
}

function lockEditorForm(form) {
  const dialog=form.closest('dialog'),submit=form.querySelector('button[type=submit]'),label=submit?.textContent;
  const controls=[...dialog.querySelectorAll('input,select,textarea,button')]
    .filter(control=>!control.disabled);
  if(submit)submit.textContent=tr("Сохранение…");
  dialog.setAttribute('aria-busy','true');
  for(const control of controls)control.disabled=true;
  const release=()=>{
    if(formLocks.get(form)!==release)return;
    for(const control of controls)control.disabled=false;
    if(submit)submit.textContent=label;
    dialog.removeAttribute('aria-busy');
    formLocks.delete(form);
  };
  formLocks.set(form,release);
  return release;
}

function formSubmission(dialog, form, errorId) {
  const instance=dialog.dataset.instance;
  return {form,errorId,generation:Number(dialog.dataset.generation),
    isCurrent:()=>dialog.open&&dialog.dataset.instance===instance};
}

function reconcileSavedStatus(previous, saved) {
  if(!state)return;
  const before=new Map(previous.nodes.map(node=>[node.id,node]));
  const updated=Object.create(null);
  for(const node of saved.nodes){
    const old=before.get(node.id), sample=own(state?.nodes,node.id);
    const paused=!node.enabled||!!state.monitoring_paused;
    if(sample&&old?.enabled===node.enabled&&JSON.stringify(old.addresses)===JSON.stringify(node.addresses)&&
        old.allow_offline===node.allow_offline&&old.netwatch===node.netwatch){
      updated[node.id]=sample;continue;
    }
    const checks=new Map((old?.enabled&&sample?.addresses||[]).map(row=>[row.target,row]));
    const addresses=node.addresses.map(target=>paused?{target,status:'paused'}:checks.get(target)||{target,status:'unknown'});
    const values=addresses.map(row=>row.status);
    const status=paused?'paused':!values.length?'unmonitored':values.every(value=>value==='up')?'up':
      values.includes('up')?'partial':values.every(value=>value==='down')?'down':
      values.includes('stale')?'stale':values.includes('error')?'error':'unknown';
    updated[node.id]={status,addresses};
  }
  state.nodes=updated;
}

async function change(mutator, revision = graph?.revision, importedBody = null, {errorId, onConflict, isCurrent = () => true, generation = topologyEpoch, form, undoable=false} = {}) {
  const report=message=>{
    if(!isCurrent())return;
    if(errorId)$(errorId).textContent=message;else toast(message);
  };
  if(errorId)report('');
  if(!canEditMap())return false;
  if (saving || !graph || !online) { report(tr("Дождитесь подключения и завершения сохранения")); return false; }
  if (revision !== graph.revision || generation !== topologyEpoch) {
    if(onConflict)await onConflict();
    else report(tr("Карта изменилась. Закройте редактор и откройте его заново."));
    return false;
  }
  saving = true;
  const release=form?lockEditorForm(form):null;
  try {
    let path='api/map', body=importedBody;
    if(importedBody===null){
      const next=structuredClone(graph);mutator(next);body=JSON.stringify(next);
    }else{
      path+=`?import_revision=${revision}`;
    }
    const saved = await api(path, {method:'PUT', headers:{'Content-Type':'application/json',...topologyHeaders()}, body});
    if(form&&state?.account){
      try{sessionStorage.removeItem(draftKey(form));}catch{}
    }
    undoEdit=undoable?{nodes:graph.nodes,edges:graph.edges,revision:saved.revision,generation}:null;
    $('undo-map').hidden=!undoEdit;
    if(undoable&&$('edit-tools').hidden)$('edit-tools-toggle').click();
    localWrites++;
    reconcileSavedStatus(graph,saved);
    graph = saved; if (state) state.graph = saved;
    refreshAfterWrite=true;
    drawGraph(); updateState(); toast(tr("Карта сохранена")); return true;
  } catch (error) {
    if(error.code==='revision-conflict'&&onConflict){saving=false;if(isCurrent())await onConflict();}
    else {
      report(error.message);
      if(form===$('node-form')&&error.field?.[2]==='addresses'){
        const input=form.querySelectorAll('.address-input')[error.field[3]];
        if(input){input.setAttribute('aria-invalid','true');queueMicrotask(()=>input.focus());}
      }
    }
    return false;
  }
  finally {
    release?.();
    saving=false;flushKeyboardMoves();
    if(refreshAfterWrite&&!loading)void refresh();
  }
}
$('undo-map').onclick=async()=>{
  if(!undoEdit)return;
  const {nodes,edges,revision,generation}=undoEdit;
  const conflict=()=>toast(tr("Карта изменилась. Отмена затронула бы чужие правки."));
  await change(g=>{g.nodes=nodes;g.edges=edges;},revision,null,{generation,onConflict:conflict});
};
function rawStatusFor(id) {
  const value = own(state?.nodes,id)?.status || 'unknown';
  return !online && ['up','partial','down'].includes(value) ? 'stale' : value;
}
function displayStatus(node,status) {
  return node?.allow_offline&&status!=='up'?'optional':status;
}
function statusFor(id) {
  return displayStatus(nodesById.get(id),rawStatusFor(id));
}
function nodeStatusLabel(node) {
  return labels[rawStatusFor(node.id)]+(node.allow_offline?tr(" · недоступность допускается"):'');
}
function nodeChoice(node){
  if(!graph.nodes.some(other=>other!==node&&other.name===node.name))return node.name;
  return [node.name,node.site,node.addresses[0],node.id].filter(Boolean).join(' · ');
}
function addressText(target){
  const decoded=own(state?.idna,target);
  return decoded&&typeof decoded==='string'?decoded+' · '+target:target;
}
let summaryFilter=false;
function filteredNodes() {
  const query = $('search').value.trim().toLowerCase(), filter = $('filter').value;
  return (graph?.nodes || []).filter(n => {
    const status = rawStatusFor(n.id);
    if(summaryFilter&&n.allow_offline)return false;
    return (!query || [n.name, n.kind, n.notes, n.site, ...n.addresses.map(addressText), ...Object.values(n.address_comments||{})].join(' ').toLowerCase().includes(query)) &&
      (filter === 'all' || (filter === 'optional' ? n.allow_offline : filter === 'problem' ? !n.allow_offline&&['down','partial','error','stale'].includes(status) : status === filter));
  });
}
function iconFor(kind) {
  const k = kind.toLowerCase();
  if (/print/.test(k)) return 'printer';
  if (/camera/.test(k)) return 'camera';
  if (/phone|pda/.test(k)) return 'phone';
  if (/router|switch|hub|modem|bridge|multiplex/.test(k)) return 'router';
  if (/internet|city|town|satellite|network$/.test(k)) return 'globe';
  if (/server|mainframe/.test(k)) return 'server';
  return 'computer';
}
function viewChanged() {
  $('diagram-export').hidden=!diagramView||!graph?.nodes.length;
  $('site-share').hidden=!diagramView||selectedSite===null;
  svg.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`); }
function fit() {
  if (!graph || diagramOverview) return;
  autoFit = true;
  selectedSite=null;
  if (diagramView && graph.nodes.length) {
    $('diagram-site').value='';
    view = diagramViewport(graph.nodes,[],{sites:[...diagramSites,...diagramLinkBounds]});
    viewChanged();
    return;
  }
  const layers=['node-layer','edge-layer'].filter(id=>$(id).childElementCount).map(id=>$(id).getBBox());
  if(!layers.length)return;
  const left=Math.min(...layers.map(box=>box.x)),right=Math.max(...layers.map(box=>box.x+box.width));
  const top=Math.min(...layers.map(box=>box.y)),bottom=Math.max(...layers.map(box=>box.y+box.height));
  const w=Math.max(200,right-left+48),h=Math.max(150,bottom-top+48);
  view={x:(left+right-w)/2,y:(top+bottom-h)/2,w,h};viewChanged();
}
function mapNodePosition(node) {
  return diagramLayout.get(node.id) ?? node;
}
function mapNodeTransform(node, dx=0, dy=0) {
  const {x,y}=mapNodePosition(node);
  return `translate(${x+dx} ${y+dy})`;
}
function diagramViewport(nodes, edges = [], {padding=24,minWidth=200,minHeight=150,sites=[]} = {}) {
  let left=Infinity,top=Infinity,right=-Infinity,bottom=-Infinity;
  const include=([x1,y1,x2=x1,y2=y1])=>{
    left=Math.min(left,x1);top=Math.min(top,y1);right=Math.max(right,x2);bottom=Math.max(bottom,y2);
  };
  for (const node of nodes) include(diagramLayout.get(node.id).bounds);
  for (const edge of edges) for (const point of edgeElements.get(edge.id).points) include(point);
  for (const site of sites) include(site.bounds);
  const w=Math.max(minWidth,right-left+padding*2),h=Math.max(minHeight,bottom-top+padding*2);
  return {x:(left+right-w)/2,y:(top+bottom-h)/2,w,h};
}
function focusDiagramSite(site) {
  followSite=true;
  showDiagramOverview(false);
  selectedSite=site.name;
  $('diagram-site').value=`site:${site.name}`;
  autoFit=false; view=diagramViewport([],[],{sites:[site]}); viewChanged();
}
function showDiagramOverview(show){
  const wasOpen=diagramOverview;
  if(show)cancelMapGesture();
  diagramOverview=show;
  $('diagram-overview').setAttribute('aria-pressed',String(show));
  $('site-overview').hidden=!show;
  svg.toggleAttribute('hidden',show);
  for(const id of ['fit','zoom-in','zoom-out'])$(id).disabled=show;
  if(show)updateSiteOverview();
  else if(wasOpen&&graph){
    const site=diagramView&&followSite&&diagramSites.find(s=>s.name===selectedSite);
    if(site)focusDiagramSite(site);else if(autoFit)fit();
  }
}
function updateSiteOverview(){
  if(!diagramOverview||!graph)return;
  const container=$('site-overview'),groups=new Map();
  for(const node of graph.nodes){
    const site=node.site||'';
    if(!groups.has(site))groups.set(site,{nodes:[],counts:{}});
    const summary=groups.get(site), status=displayStatus(node,rawStatusFor(node.id));
    summary.nodes.push(node);summary.counts[status]=(summary.counts[status]||0)+1;
  }
  const previous=new Map(Array.from(container.children,button=>[button.dataset.site,button]));
  const rows=[...groups].sort(([a],[b])=>a.localeCompare(b,uiLocale,{numeric:true}));
  for(const [site,{nodes,counts}] of rows){
    const existing=previous.get(site),button=existing||html('button','site-summary');
    previous.delete(site);
    button.dataset.site=site;
    const status=['down','error','partial','stale','unknown','up','optional','paused','unmonitored'].find(key=>counts[key]);
    const detail=Object.entries(counts).map(([key,count])=>`${labels[key]} · ${count}`).join(', ');
    button.replaceChildren(html('i',`dot ${status}`),html('strong','',site||tr("Без площадки")),html('small','',detail));
    button.onclick=()=>{
      const block=diagramSites.find(item=>item.name===site);
      if(block)focusDiagramSite(block);
      else{selectedSite=site;autoFit=false;followSite=true;showDiagramOverview(false);view=diagramViewport(nodes);viewChanged();}
      nodeElements.get(nodes[0].id)?.group.focus({preventScroll:true});
    };
    if(!existing)container.append(button);
  }
  for(const button of previous.values())button.remove();
}
function renderMapView(useDiagram) {
  diagramView = useDiagram;
  selectedSite=null;
  $('view-classic').setAttribute('aria-pressed',String(!useDiagram));
  $('view-diagram').setAttribute('aria-pressed',String(useDiagram));
  $('diagram-site').hidden=!useDiagram;
  $('diagram-overview').hidden=!useDiagram;
  showDiagramOverview(false);
  $('edit-layout').disabled=useDiagram;
  $('edit-layout').title=useDiagram?tr("На схеме узлы расставляются автоматически. Двигать узлы можно в режиме «Карта»."):editLayoutTitle;
  svg.parentElement.classList.toggle('diagram',useDiagram);
}
function switchMapView(useDiagram) {
  if (diagramView === useDiagram) return;
  cancelMapGesture();
  if (useDiagram && editLayout) setEditLayout(false);
  renderMapView(useDiagram);
  autoFit=true;
  try { localStorage.setItem(mapViewKey,useDiagram?'diagram':'classic'); } catch { /* Optional preference. */ }
  redrawMapView();
}
function redrawMapView() {
  drawGraph(); updateState();
  if(typeof applyWatchIncident==='function')applyWatchIncident();
}
try { renderMapView(localStorage.getItem(mapViewKey) === 'diagram'); } catch { /* Use the classic view. */ }
function refitDiagram(){
  if(!diagramView||!graph)return;
  cancelMapGesture();redrawMapView();
}
let fontTimer;
document.documentElement.addEventListener('netmap-font-size-change',()=>{
  clearTimeout(fontTimer);fontTimer=setTimeout(refitDiagram,180);
});
diagramOrientation.addEventListener('change',refitDiagram);

function edgePoints(edge, overrides = new Map(), from = graph.nodes.find(n=>n.id===edge.from_id), to = graph.nodes.find(n=>n.id===edge.to_id)) {
  if (edge.points.length >= 2) {
    const pts = edge.points.map(p => [...p]);
    const fromMove = overrides.get(edge.from_id), toMove = overrides.get(edge.to_id);
    if(fromMove&&toMove&&fromMove.dx===toMove.dx&&fromMove.dy===toMove.dy){
      for(const point of pts){point[0]+=fromMove.dx;point[1]+=fromMove.dy;}
    }
    for (const [node, index] of [[from,0],[to,pts.length-1]]) {
      if (node) {
        const d = overrides.get(node.id) || {dx:0,dy:0};
        pts[index] = [node.x+d.dx,node.y+d.dy];
      }
    }
    return pts;
  }
  return [from,to].map(n => {
    const d = overrides.get(n.id) || {dx:0,dy:0};
    return [n.x+d.dx,n.y+d.dy];
  });
}
function updateEdgeGeometry(edge, refs, overrides = new Map()) {
  const pts = diagramView ? diagramEdgePoints(edge,refs.from,refs.to,diagramLayout,diagramRoutes) : edgePoints(edge,overrides,refs.from,refs.to);
  const path = pts.map((p,i) => `${i?'L':'M'}${p[0]} ${p[1]}`).join(' ');
  refs.points = pts;
  refs.path.setAttribute('d',path); refs.hit.setAttribute('d',path);
  const middle = pts[Math.floor((pts.length-1)/2)], end = pts[Math.ceil((pts.length-1)/2)];
  refs.label.setAttribute('x',(middle[0]+end[0])/2); refs.label.setAttribute('y',(middle[1]+end[1])/2-4);
}
function drawClassicNode(group, node) {
  const box = elem('rect',{class:'node-box',x:-18,y:-18,width:36,height:36,rx:9});
  const icon = elem('use',{class:'node-icon',href:`#icon-${iconFor(node.kind)}`,x:-11,y:-11,width:22,height:22});
  const dot = elem('circle',{cx:15,cy:-15,r:4,stroke:'#fff','stroke-width':1.4});
  const name = elem('text',{class:'node-name',y:30,'text-anchor':'middle'},node.name.length>24?node.name.slice(0,23)+'…':node.name);
  const address = elem('text',{class:'node-address',y:41,'text-anchor':'middle'},displayTarget(node.addresses[0])||'');
  const title = elem('title'); group.append(box,icon,dot,name,address,title);
  return {content:group,icon,dot,title};
}
function drawClassicAddress(node, index) {
  const columns=Math.min(8,node.addresses.length),column=index%8,row=Math.floor(index/8);
  const point=elem('g',{class:'address-point',transform:`translate(${(column-(columns-1)/2)*8} ${49+row*8})`});
  const hit=elem('rect',{x:-4,y:-4,width:8,height:8,fill:'transparent'});
  const circle=elem('circle',{r:3,fill:colors.unknown,stroke:'#fff','stroke-width':.7});
  point.append(hit,circle);
  return {point,circle};
}
function drawGraph() {
  if (!graph) return;
  nodesById=new Map(graph.nodes.map(node=>[node.id,node]));
  $('diagram-export').hidden=!diagramView||!graph.nodes.length;
  const first = renderedRevision < 0;
  const focus=document.activeElement;
  const mapFocus=focus?.closest?.('.map-node')?.dataset.id;
  const listFocus=focus?.closest?.('.node-button')?.dataset.id;
  const addressFocus=focus?.dataset?.target;
  $('node-layer').replaceChildren(); $('edge-layer').replaceChildren(); $('site-layer').replaceChildren();
  nodeElements.clear(); edgeElements.clear();
  const layout=diagramView ? layoutDiagram(graph.nodes,graph.edges,svg) : {positions:new Map(),sites:[]};
  diagramLayout=layout.positions; diagramSites=layout.sites; diagramRoutes=layout.routes||new Map();
  // Links between sites may run outside the sites; "Fit map" keeps them on screen.
  const linkPoints=[...(layout.siteLinks||[]).flatMap(link=>link.points),...(layout.siteBars||[]).flatMap(bar=>[...bar.points,...bar.bar])];
  diagramLinkBounds=linkPoints.length?[{bounds:[Math.min(...linkPoints.map(p=>p[0])),Math.min(...linkPoints.map(p=>p[1])),
    Math.max(...linkPoints.map(p=>p[0])),Math.max(...linkPoints.map(p=>p[1]))]}]:[];
  const sitePicker=$('diagram-site');
  sitePicker.disabled=!diagramSites.length;
  const siteNames=diagramSites.map(({name})=>name).sort((a,b)=>a.localeCompare(b,uiLocale,{numeric:true}));
  sitePicker.replaceChildren(new Option(tr("Все площадки"),''),...siteNames.map(name=>new Option(name||tr("Без площадки"),`site:${name}`)));
  if(selectedSite!==null&&!graph.nodes.some(node=>(node.site||'')===selectedSite)){
    selectedSite=null;autoFit=true;
  }
  sitePicker.value=diagramSites.some(site=>site.name===selectedSite)?'site:'+selectedSite:'';
  for(const bar of layout.siteBars||[])$('site-layer').append(drawDiagramSiteBar(bar));
  for(const link of layout.siteLinks||[])$('site-layer').append(drawDiagramSiteLink(link));
  for(const site of diagramSites){
    $('site-layer').append(drawDiagramSite(site,()=>focusDiagramSite(site)));
  }
  const nodes = new Map(graph.nodes.map(node=>[node.id,node]));
  for (const edge of graph.edges) {
    const from = nodes.get(edge.from_id) ?? null, to = nodes.get(edge.to_id) ?? null;
    if (diagramView && (!from || !to)) continue;
    const group = elem('g'), path = elem('path',{class:'edge-path',stroke:edge.color});
    const hit = elem('path',{class:'edge-hit',tabindex:'0',role:'button','data-map-edit':'','aria-label':edge.label || tr("Изменить связь")});
    const label = elem('text',{class:'edge-label','text-anchor':'middle'},edge.label);
    const title = elem('title',{},edge.label || `${from?.name || tr("Свободный конец")} ↔ ${to?.name || tr("Свободный конец")}`);
    hit.append(title); hit.addEventListener('click',()=>openEdge(edge.id));
    hit.addEventListener('keydown',event=>{if(event.key==='Enter'){event.preventDefault();openEdge(edge.id);}});
    if (diagramView) group.classList.add(diagramRoutes.has(edge.id)?'diagram-wire':(from.site||'')===(to.site||'')?'diagram-link-extra':'diagram-link-remote');
    group.append(path);
    group.append(hit,label); $('edge-layer').append(group);
    const refs = {from,to,group,path,hit,label}; edgeElements.set(edge.id,refs); updateEdgeGeometry(edge,refs);
  }
  for (const node of graph.nodes) {
    const group = elem('g',{class:'map-node',transform:mapNodeTransform(node),tabindex:'0',role:'button','data-id':node.id});
    if(editLayout)group.setAttribute('aria-keyshortcuts',Object.keys(nodeMoveDirections).join(' '));
    const position = diagramLayout.get(node.id);
    const {content,icon,dot,title} = diagramView ? drawDiagramNode(group,node,position) : drawClassicNode(group,node);
    const endpoints = new Map();
    node.addresses.forEach((target,index)=>{
      const {point,circle} = diagramView ? drawDiagramAddress(position,target,index) : drawClassicAddress(node,index);
      point.setAttribute('tabindex','0'); point.setAttribute('role','button'); point.setAttribute('data-target',target);
      const pointTitle=elem('title',{},target);point.append(pointTitle);
      const activate=event=>{event.stopPropagation();selectNode(node.id);openHistory(node.id,target);};
      point.addEventListener('click',activate);
      point.addEventListener('keydown',event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();activate(event);}});
      content.append(point);endpoints.set(target,{point,circle,title:pointTitle});
    });
    group.addEventListener('click',event=>selectNode(node.id,editLayout&&(groupSelect||event.ctrlKey||event.metaKey||event.shiftKey)));
    group.addEventListener('keydown',event=>{if(event.target===group&&(event.key==='Enter'||event.key===' ')){event.preventDefault();selectNode(node.id,editLayout&&(groupSelect||event.ctrlKey||event.metaKey||event.shiftKey));}});
    $('node-layer').append(group); nodeElements.set(node.id,{group,icon,dot,title,endpoints});
  }
  $('map-name').textContent = graph.name;
  $('map-empty').hidden = graph.nodes.length > 0 || graph.edges.length > 0;
  renderedRevision = graph.revision;
  if (first || autoFit) fit();
  else if(diagramView&&followSite&&selectedSite!==null&&!diagramOverview){
    const group=diagramSites.find(site=>site.name===selectedSite);
    if(group)focusDiagramSite(group);
    else{view=diagramViewport(graph.nodes.filter(node=>(node.site||'')===selectedSite));viewChanged();}
  }
  if (selected && !graph.nodes.some(n=>n.id===selected)) selected = null;
  for(const id of layoutSelection)if(!nodeElements.has(id))layoutSelection.delete(id);
  drawList(true); drawDetails();
  const focusedNode=nodeElements.get(mapFocus);
  const replacement=mapFocus?(focusedNode?.endpoints.get(addressFocus)?.point??focusedNode?.group):
    listFocus?listElements.get(listFocus)?.button:null;
  if(replacement)replacement.focus({preventScroll:true});
  else if(mapFocus||listFocus)(listFocus?$('search'):$('view-classic')).focus({preventScroll:true});
}
function drawList(rebuild = false) {
  if (rebuild) { $('node-list').replaceChildren(); listElements.clear(); }
  const visible = filteredNodes(), visibleIds = new Set(visible.map(n=>n.id));
  for (const node of graph.nodes) {
    let refs = listElements.get(node.id);
    if (!refs) {
      const button = html('button','node-button'), dot = html('i','dot'), text = html('span','node-text');
      button.dataset.id=node.id;
      const name = html('span','name',node.name), address = html('small','',(displayTarget(node.addresses[0]) || tr("Без адресов"))+(node.addresses.length>1?tr(" · ещё {0}", node.addresses.length-1):''));
      text.append(name,address); button.append(dot,text); button.addEventListener('click',event=>selectNode(node.id,editLayout&&(groupSelect||event.ctrlKey||event.metaKey||event.shiftKey)));
      $('node-list').append(button); refs = {button,dot}; listElements.set(node.id,refs);
    }
    const status = statusFor(node.id);
    const visible=visibleIds.has(node.id),active=editLayout?layoutSelection.has(node.id):node.id===selected;
    const raw=rawStatusFor(node.id);
    if(refs.visible===visible&&refs.active===active&&refs.raw===raw)continue;
    refs.visible=visible;refs.active=active;refs.raw=raw;
    refs.button.hidden=!visible;
    refs.button.classList.toggle('active',active);refs.dot.className='dot '+status;
    refs.button.setAttribute('aria-pressed',String(active));
    refs.button.setAttribute('aria-label',`${node.name}: ${nodeStatusLabel(node)}`);
    refs.button.title = `${node.name}\n${node.addresses.join('\n')}\n${nodeStatusLabel(node)}`;
    const mapNode = nodeElements.get(node.id); mapNode?.group.classList.toggle('dimmed',!visibleIds.has(node.id));
  }
  const query=$('search').value.trim();
  $('list-count').textContent = [tr("{0} из {1} узлов", visible.length, graph.nodes.length),
    query?tr("Поиск «{0}»",query):'',summaryFilter?tr("Без непостоянных узлов"):''].filter(Boolean).join(' · ');
  $('clear-filters').hidden=!query&&$('filter').value==='all';
  updateSelectionHint(visibleIds);
}
function drawDetails() {
  const node = graph?.nodes.find(n=>n.id===selected); $('details').hidden = !node || !detailsOpen;
  drawLayoutSelection();
  if (!node) return;
  if(!$('watch-section').hidden)drawWatchLinks(node);
  $('detail-name').textContent = node.name; $('detail-kind').textContent = [node.kind,node.site].filter(Boolean).join(' · ');
  $('detail-notes').textContent = node.notes.split(/\r?\n/).filter(line=>!node.addresses.includes(line.trim())).join('\n');
  const status = statusFor(node.id); $('detail-status').textContent = labels[rawStatusFor(node.id)]; $('detail-status').dataset.state = status;
  $('detail-offline-policy').hidden=!node.allow_offline;
  const netwatchActive=node.netwatch!==false&&node.enabled&&!node.allow_offline&&node.addresses.length>0;
  const watch=own(state?.nodes,node.id)?.netwatch, event=watch?.delivery;
  const watchParts=[!netwatchActive?tr("Netwatch выключен"):
    state?.netwatch_ready?tr("Netwatch включён"):tr("Netwatch: почта не настроена")];
  if(netwatchActive&&watch){
    if(watch.started_at!==null)watchParts.push(tr("Первый отказ — {0} МСК",historyTime(watch.started_at)));
    if(state.netwatch_mail&&watch.remaining!==null)watchParts.push(tr("До подтверждения — {0}",historyDuration(Math.ceil(watch.remaining))));
    if(watch.suppressed_until!==null)watchParts.push(tr("Рассылка приостановлена до {0} МСК",historyTime(watch.suppressed_until)));
    if(event){
      const label=event.event==='outage'?tr('Обрыв'):tr('Восстановление');
      if(event.delivered_at!==null)watchParts.push(tr("{0}: принято SMTP в {1} МСК",label,historyTime(event.delivered_at)));
      else if(event.failure)watchParts.push(tr('Не доставлено · {0}',event.failure));
      else if(event.pending)watchParts.push(tr("{0}: в очереди · попыток {1}",label,event.attempts));
    }
  }
  $('detail-netwatch').textContent=watchParts.join(' · ');
  $('address-count').textContent = `(${node.addresses.length})`;
  const samples = new Map((own(state?.nodes,node.id)?.addresses || []).map(a=>[a.target,a]));
  const addressSignature=`${serverGeneration}:${graph.revision}:${selected}:${node.addresses.map(addressText).join(',')}`;
  if($('address-results').dataset.signature!==addressSignature){
    addressElements.clear();
    $('address-results').replaceChildren(...node.addresses.map(target=>{
      const row=html('div','address-row'),dot=html('i','dot'),body=html('div'),statusText=html('small');
      const metadata=[channelLabels[own(node.address_channels,target)],own(node.address_comments,target)].filter(Boolean);
      body.append(html('strong','',addressText(target)),html('span','address-comment',metadata.join(' · ')||tr("Без комментария")),statusText);
      const historyButton=html('button','address-history',tr("История"));
      historyButton.setAttribute('aria-label',tr("История {0}", target));historyButton.addEventListener('click',()=>openHistory(node.id,target));
      const statisticsButton=html('button','',tr("График"));
      statisticsButton.setAttribute('aria-label',tr("График {0}", target));
      statisticsButton.addEventListener('click',()=>openStatistics(node.id,target));
      const actions=html('div','address-actions');
      for(const [kind,label] of [['ping','Ping'],['trace',tr("Трассировка")]]){
        const button=html('button','',label);button.setAttribute('aria-label',`${label}: ${target}`);button.dataset.mapEdit='';
        button.addEventListener('click',()=>runDiagnostic(node,target,kind));actions.append(button);
      }
      actions.append(historyButton,statisticsButton);row.append(dot,body,actions);addressElements.set(target,{dot,statusText,diagnosticButtons:actions.querySelectorAll('[data-map-edit]')});return row;
    }));
    $('address-results').dataset.signature=addressSignature;
  }
  for(const target of node.addresses){
    const sample = samples.get(target) || {status:'unknown'};
    const s = !online && ['up','partial','down'].includes(sample.status)?'stale':sample.status;
    const refs=addressElements.get(target);refs.dot.className=`dot ${displayStatus(node,s)}`;
    const time = sample.checked_at ? new Date(sample.checked_at*1000).toLocaleTimeString(uiLocale,{timeZone:displayZone()})+tr(" МСК") : '';
    for(const button of refs.diagnosticButtons)button.disabled=!!state?.monitoring_paused;
    refs.statusText.textContent=[labels[s],sample.rtt_ms!=null?tr("{0} мс", Number(sample.rtt_ms.toFixed(2))):'',time,serverMessage(sample.detail)].filter(Boolean).join(' · ');
  }
  const edges = graph.edges.filter(e=>e.from_id===node.id||e.to_id===node.id);
  const edgeSignature=`${serverGeneration}:${graph.revision}:${selected}:${canEditMap()}`;
  if($('node-edges').dataset.signature!==edgeSignature){
  $('node-edges').replaceChildren(...edges.map(edge=>{
    const other = graph.nodes.find(n=>n.id===(edge.from_id===node.id?edge.to_id:edge.from_id));
    const row=html('div','edge-detail');
    row.append(html('strong','',other?.name||tr("Свободный конец")));
    if(edge.label||other?.site)row.append(html('p','muted',[edge.label,other?.site].filter(Boolean).join(' · ')));
    if(other){
      const samples=html('p','edge-observation');samples.dataset.node=other.id;row.append(samples);
      const open=html('button','edge-button',tr("Открыть соседа"));
      open.onclick=()=>selectNode(other.id);
      const show=html('button','text-button',tr("Показать оба на карте"));
      show.onclick=()=>focusMapNodes([node,other]);
      row.append(open,show);
    }else{
      row.append(html('p','muted',edgePoints(edge).map(point=>point.join(', ')).join(' → ')));
    }
    if(canEditMap()){
      const edit=html('button','text-button',tr("Изменить связь"));
      edit.onclick=()=>openEdge(edge.id);row.append(edit);
    }
    return row;
  }));
  $('node-edges').dataset.signature=edgeSignature;
  }
  for(const sample of $('node-edges').querySelectorAll('[data-node]')){
    const neighbor=graph.nodes.find(item=>item.id===sample.dataset.node);
    if(neighbor)sample.textContent=[node,neighbor].map(item=>{
      let last=0;
      for(const check of own(state?.nodes,item.id)?.addresses||[])last=Math.max(last,check.checked_at||0);
      return item.name+' · '+nodeStatusLabel(item)+(last?' · '+historyTime(last):'');
    }).join(' / ');
  }
}
function setStatusFilter(value){
  summaryFilter=['partial','down'].includes(value);
  $('filter').value=value;drawList();updateSummaryFilter();
  if(value!=='all'&&$('toggle-list').getAttribute('aria-expanded')==='false')$('toggle-list').click();
}
function updateSummaryFilter(){
  const filter=$('filter'),active=filter.value!=='all';
  const reset=$('summary-reset');
  if(!reset)return;
  reset.hidden=!active;
  reset.textContent=active?tr('Фильтр: {0} · Сбросить',filter.selectedOptions[0].textContent):'';
  for(const button of $('summary').querySelectorAll('[data-filter]')){
    button.setAttribute('aria-pressed',String(filter.value===button.dataset.filter));
  }
}
function drawSummary(counts){
  const summary=$('summary');
  const normal=[['up',tr("Доступны")],['partial',tr("Частично")],['down',tr("Недоступны")]];
  const secondary=[['error',tr("Ошибки опроса")],['stale',tr("Данные устарели")],
    ['unknown',tr("Ещё не проверены")],['unmonitored',tr("Без адресов")]];
  if(!summary.childElementCount){
    function counter([status,label]){
      const item=html(status?'button':'span','summary-item '+status);
      if(status){item.dataset.filter=status;item.onclick=()=>setStatusFilter(status);}
      item.append(html('strong'),document.createTextNode(label));return item;
    }
    const additional=html('details','summary-extra');additional.append(html('summary','',tr('Другие состояния')),...secondary.map(counter));
    const reset=html('button','summary-item');reset.id='summary-reset';reset.onclick=()=>{
      $('search').value='';setStatusFilter('all');$('toggle-list').focus();
    };
    const total=counter(['',tr("Узлов")]);total.id='summary-total';
    summary.append(total,...normal.map(counter),additional,reset);
  }
  $('summary-total').firstChild.textContent=graph.nodes.length;
  for(const button of summary.querySelectorAll('[data-filter]')){
    const status=button.dataset.filter;
    const count=secondary.some(([value])=>value===status)
      ?graph.nodes.filter(node=>rawStatusFor(node.id)===status).length:counts[status]||0;
    button.firstChild.textContent=count;
    button.disabled=!count;
  }
  const extra=summary.querySelector('.summary-extra');
  const error=Number(extra.querySelector('[data-filter=error] strong').textContent);
  const stale=Number(extra.querySelector('[data-filter=stale] strong').textContent);
  const labels=[error?tr('Ошибки: {0}',error):'',stale?tr('Устарели: {0}',stale):''].filter(Boolean);
  extra.querySelector('summary').textContent=labels.join(' · ')||tr('Другие состояния');
  updateSummaryFilter();
}
function updateState() {
  if (!graph || !state) return;
  updateSiteOverview();
  const counts = {}; for (const node of graph.nodes) {const s=statusFor(node.id);counts[s]=(counts[s]||0)+1;}
  drawSummary(counts);
  for (const node of graph.nodes) {
    const refs = nodeElements.get(node.id); if (!refs) continue;
    const status = statusFor(node.id);
    const raw=rawStatusFor(node.id);
    if(refs.status!==raw){
      refs.status=raw;
      refs.symbol??=refs.group.appendChild(elem('text',{class:'status-symbol',x:diagramView?26:18,y:diagramView?-15:-10,'aria-hidden':'true'}));
      refs.symbol.textContent=({partial:'!',error:'?',stale:'?'})[raw]||'';
      if (diagramView) refs.group.style.setProperty('--device',colors[status]);
      else { refs.dot.setAttribute('fill',colors[status]); refs.icon.style.color = colors[status]; }
      refs.group.classList.toggle('allows-offline',!!node.allow_offline);
      refs.group.setAttribute('aria-label',`${node.name}: ${nodeStatusLabel(node)}`);
      refs.title.textContent = `${node.name}\n${nodeStatusLabel(node)}\n${node.addresses.join('\n')}`;
    }
    const samples=new Map((own(state?.nodes,node.id)?.addresses||[]).map(a=>[a.target,a]));
    for(const [target,endpoint] of refs.endpoints){
      const sample=samples.get(target);let endpointStatus=node.enabled?(sample?.status||'unknown'):'paused';
      if(!online&&['up','partial','down'].includes(endpointStatus))endpointStatus='stale';
      if(endpoint.status===endpointStatus&&endpoint.rtt===sample?.rtt_ms)continue;
      endpoint.status=endpointStatus;endpoint.rtt=sample?.rtt_ms;
      endpoint.circle.setAttribute('fill',colors[displayStatus(node,endpointStatus)]);
      endpoint.point.setAttribute('aria-label',tr("{0}: {1}. Открыть историю", target, labels[endpointStatus]));
      const comment=own(node.address_comments,target);
      const metadata=diagramView?[channelLabels[own(node.address_channels,target)],comment].filter(Boolean).join(' · '):comment||'';
      endpoint.title.textContent=tr("{0}\n{1}\n{2}{3}\nНажмите для истории", target, metadata, labels[endpointStatus], sample?.rtt_ms!=null?' · '+Number(sample.rtt_ms.toFixed(2))+tr(" мс"):'');
    }
  }
  drawList(); drawDetails(); updateEditorAddressStates();
  if($('settings-dialog').open)syncTestMail();
}
function updateDiagramLinks() {
  if(!diagramView)return;
  for(const {from,to,group} of edgeElements.values()){
    group.classList.toggle('diagram-link-active',!!selected&&(from?.id===selected||to?.id===selected));
  }
}
function drawLayoutSelection() {
  for(const [id,refs] of nodeElements){
    const active=editLayout?layoutSelection.has(id):id===selected;
    if(refs.active===active)continue;
    refs.active=active;
    refs.group.classList.toggle('active',active);refs.group.setAttribute('aria-pressed',String(active));
  }
  updateDiagramLinks();
  updateSelectionHint(editLayout?new Set(filteredNodes().map(node=>node.id)):null);
}
let hintCollapsed=false;
function updateSelectionHint(visible){
  $('layout-help').hidden=!editLayout;
  if(!editLayout)return;
  const hidden=[...layoutSelection].filter(id=>!visible.has(id)).length;
  $('visible-selection').hidden=!hidden;
  const help=tr("Выбрано: {0}. ", layoutSelection.size)+(groupSelect?tr("Выбирайте узлы нажатием или рамкой; потяните выделенный узел для переноса группы."):tr("Ctrl/⌘ или Shift + клик — выбор узлов; Shift + рамка — выбор группы."))+tr(" Стрелки — сдвиг, Esc — снять выделение.");
  const text=(hintCollapsed?'':help)+(hidden?' '+tr("Вне фильтра — {0}",hidden):'');
  if($('layout-hint').textContent!==text)$('layout-hint').textContent=text;
}
$('toggle-hint').onclick=()=>{
  hintCollapsed=!hintCollapsed;$('toggle-hint').textContent=hintCollapsed?tr("Подсказка"):tr("Свернуть");drawLayoutSelection();
};
$('visible-selection').onclick=()=>{
  const visible=new Set(filteredNodes().map(node=>node.id));
  for(const id of layoutSelection)if(!visible.has(id))layoutSelection.delete(id);
  if(!layoutSelection.has(selected))selected=[...layoutSelection].at(-1)||null;
  drawList();drawDetails();
};
function selectNode(id, toggle=false, preserve=false) {
  if(toggle&&layoutSelection.has(id))layoutSelection.delete(id);
  else{if(!toggle&&!(preserve&&layoutSelection.has(id)))layoutSelection.clear();layoutSelection.add(id);}
  selected=layoutSelection.has(id)?id:Array.from(layoutSelection).at(-1)||null;
  detailsOpen=!editLayout; $('sidebar').classList.remove('open'); updateListToggle();drawList();drawDetails();
  if(editLayout)nodeElements.get(selected)?.group.focus({preventScroll:true});
  else if(state?.netwatch_ready)void refresh();
}
async function refresh() {
  if(loading||saving)return loading;
  loading=readState();
  try{return await loading;}
  finally{
    loading=false;
    if(refreshAfterWrite&&!saving&&graph)void refresh();
  }
}
async function refreshConflict(){
  if(loading)await loading;
  if(!graph)return false;
  refreshAfterWrite=true;
  return refresh();
}
async function readState(){
  const afterWrite=refreshAfterWrite;
  refreshAfterWrite=false;
  const writes=localWrites;
  try {
    const query=new URLSearchParams();
    if(graph&&serverGeneration&&!afterWrite){query.set('revision',graph.revision);query.set('generation',serverGeneration);}
    if(state?.state_version&&!afterWrite&&online)query.set('state_version',state.state_version);
    if(selected&&detailsOpen)query.set('selected_node',selected);
    const data=await api('api/state'+(query.size?'?'+query:''));
    if(saving||writes!==localWrites)return;
    const generationChanged=!!serverGeneration&&!!data.generation&&data.generation!==serverGeneration;
    const labelsChanged=data.idna&&JSON.stringify(data.idna)!==JSON.stringify(state?.idna);
    if(!Object.hasOwn(data,'graph')){
      if(data.revision!==graph?.revision||generationChanged)return;
      data.graph=graph;
      data.idna=state.idna;
    }
    if(data.graph&&(generationChanged||data.graph.revision!==renderedRevision)&&(drag||touchPointers.size))cancelMapGesture();
    if(generationChanged||graph&&data.graph?.revision<graph.revision){topologyEpoch++;draftReview=null;}
    serverGeneration=data.generation??serverGeneration;
    const unchanged=!data.nodes&&data.graph&&state?.nodes;
    if(unchanged)Object.assign(data,{nodes:state.nodes,counts:state.counts,history_since:state.history_since});
    state=data;online=true;updateZoneLabels();
    applyAccountState(data);
    if(!data.graph)return;
    $('map-export').hidden=$('import-export').hidden=false;
    if (!drag&&!touchPointers.size) {
      graph=data.graph;
      if(labelsChanged||generationChanged||graph.revision!==renderedRevision)drawGraph();
    }
    const info=data.monitor, age=info.last_completed?Math.max(0,Math.round(data.server_time-info.last_completed)):null;
    if(requestedRound!==null){
      const completed=info.manual_completions?.[requestedRound],done=completed!=null;
      const failed=generationChanged||data.monitoring_paused||!done&&
        (info.round_number>requestedRound||info.round_number===requestedRound&&!info.polling);
      $('poll-now').textContent=failed?tr("Опрос прерван"):done?
        tr("Раунд № {0} завершён в {1} МСК",requestedRound,historyTime(completed)):
        info.round_number===requestedRound?tr("Выполняется раунд № {0}",requestedRound):tr("Запрошен раунд № {0}",requestedRound);
      $('poll-now').disabled=true;
      if(done||failed){
        requestedRound=null;
        setTimeout(()=>{$('poll-now').textContent=tr("Опросить сейчас");$('poll-now').disabled=!!state?.monitoring_paused;},6000);
      }
    }
    const stale=age!==null&&age>data.stale_after;
    $('connection').classList.toggle('error',!!info.last_error||info.clock_error||info.ping_error||stale||!info.running);
    $('connection').textContent=data.probe_blocked?tr("Опрос заблокирован. Администратор может разрешить сети в настройках."):(data.monitoring_paused==='archived'?tr("Карта в архиве. Опрос приостановлен."):
      data.monitoring_paused==='quota'?tr("Опрос приостановлен. Уменьшите число активных карт или целей."):'') || (info.clock_error?tr("Часы сервера переведены назад"):info.ping_error?tr("Сервер не может выполнить ping"):'') ||
      serverMessage(info.last_error) || (!info.running?tr("Сборщик остановлен"):
      tr("{0} · {1}/{2} адресов · период {3} с{4}", info.last_completed?tr("Последний цикл: {0} с назад · {1} с", age, info.duration.toFixed(1)):tr("Первый опрос"), info.completed, info.targets, data.graph.settings.interval, stale?tr(" · данные устарели"):''));
    if(!unchanged)updateState();
    restoreDrafts();
    if(!$('watch-section').hidden){loadWatchNavigation();applyWatchIncident();}
    if(!$('history-dialog').open)openSharedLink();
    return true;
  } catch(error) {
    if(handleSessionError(error))return;
    online=false;$('connection').classList.add('error');$('connection').textContent=tr("Нет связи с сервером. Статусы не обновляются.");updateState();
  }
  return false;
}
async function refreshLoop() {
  if(passwordChanged)return;
  if(!document.hidden&&!$('login-dialog').open&&!$('unavailable-map').open)await refresh();
  if(!passwordChanged)setTimeout(refreshLoop,2000);
}

const editorTargets=new WeakMap();
function editorTarget(input,samples){
  const value=input.value.trim();
  const previous=editorTargets.get(input);
  if(previous){
    if(previous.value===value)return previous.target;
    clearTimeout(previous.timer);
    editorTargets.delete(input);
  }
  if(!value.includes(':')&&!/[^\x00-\x7f]/.test(value))return value.toLowerCase().replace(/\.+$/,'');
  if(!samples.size||samples.has(value))return value;
  // Use the same IPv6 and IDNA rules as saving. Never show a previous address's result while typing.
  const lookup={value};
  editorTargets.set(input,lookup);
  lookup.timer=setTimeout(async()=>{
    if(!input.isConnected||!$('node-dialog').open)return;
    try{
      const {rows}=await api('api/map/addresses',jsonOptions('POST',[value]));
      lookup.target=rows[0].target;
    }catch{
      if(editorTargets.get(input)===lookup)editorTargets.delete(input);
      return;
    }
    if(input.isConnected&&editorTargets.get(input)===lookup)updateEditorAddressStates();
  },250);
}
function updateEditorAddressStates() {
  const dialog=$('node-dialog');if(!dialog.open)return;
  const samples=new Map((own(state?.nodes,dialog.dataset.id)?.addresses||[]).map(sample=>[sample.target,sample]));
  const shortLabels={unknown:tr("Нет данных"),stale:tr("Устарело"),paused:tr("Пауза"),error:tr("Ошибка")};
  for(const row of $('node-addresses').children){
    const target=editorTarget(row.querySelector('.address-input'),samples);
    const sample=samples.get(target)||{status:'unknown'};
    const status=!online&&['up','partial','down'].includes(sample.status)?'stale':sample.status;
    const visual=displayStatus({allow_offline:$('node-allow-offline').checked},status);
    const badge=row.querySelector('.editor-address-state');badge.className=`editor-address-state ${visual}`;
    badge.querySelector('.dot').className=`dot ${visual}`;
    badge.querySelector('.editor-state-label').textContent=shortLabels[status]||labels[status];
    const checked=sample.checked_at?new Date(sample.checked_at*1000).toLocaleTimeString(uiLocale,{timeZone:displayZone()})+tr(" МСК"):'';
    badge.title=[labels[status],sample.rtt_ms!=null?tr("{0} мс", Number(sample.rtt_ms.toFixed(2))):'',checked,serverMessage(sample.detail)].filter(Boolean).join(' · ');
  }
}
function updateAddressOrder() {
  const rows=Array.from($('node-addresses').children);
  rows.forEach((row,index)=>{
    row.setAttribute('aria-label',tr("Адрес {0}{1}", index+1, index===0?tr(" — основной"):''));
    row.querySelector('.address-up').disabled=index===0;
    row.querySelector('.address-down').disabled=index===rows.length-1;
  });
}
function siteNames() {
  return [...new Set((graph?.nodes||[]).map(node=>node.site).filter(Boolean))].sort((a,b)=>a.localeCompare(b,uiLocale,{numeric:true}));
}
function channelOptions(placeholder) {
  return [new Option(placeholder,''),...Object.entries(channelLabels).map(([value,label])=>new Option(label,value))];
}
function addAddress(target='',comment='',channel='') {
  const row=html('div','address-editor'),fields=html('div','address-fields');
  row.setAttribute('role','group');row.tabIndex=-1;
  const addressLabel=html('label','',tr("IP-адрес или DNS-имя")),input=html('input','address-input');
  input.value=target;input.required=true;input.maxLength=253;input.placeholder=tr("192.0.2.10 или server.example");
  input.addEventListener('input',()=>input.removeAttribute('aria-invalid'));
  input.addEventListener('paste',event=>{
    const lines=event.clipboardData?.getData('text/plain').split(/\r\n?|\n/).map(line=>line.trim()).filter(Boolean);
    if(!lines||lines.length<2)return;
    event.preventDefault();previewAddresses(input,lines);
  });
  const inputLine=html('span','address-input-line'),badge=html('span','editor-address-state');
  badge.append(html('i','dot unknown'),html('span','editor-state-label',tr("Нет данных")));
  inputLine.append(input,badge);addressLabel.append(inputLine);input.addEventListener('input',updateEditorAddressStates);
  const hint=html('small','muted');
  const showIDNA=()=>{hint.textContent=own(state?.idna,input.value.trim())||'';hint.hidden=!hint.textContent;};
  addressLabel.append(hint);showIDNA();input.addEventListener('input',showIDNA);
  if(state?.probe_restricted){
    const policyButton=html('button','text-button',tr("Проверить направление")),result=html('span','muted');
    policyButton.type='button';result.setAttribute('role','status');
    input.addEventListener('input',()=>result.textContent='');
    policyButton.addEventListener('click',async()=>{
      const target=input.value.trim();
      if(!input.reportValidity()||!target)return;
      policyButton.disabled=true;result.textContent='';
      try{
        const {status}=await api('api/map/target-check',jsonOptions('POST',{target}));
        if(input.value.trim()===target)result.textContent={
          allowed:tr("Направление разрешено"),denied:tr("Направление запрещено политикой опроса"),
          unresolved:tr("Не удалось разрешить DNS-имя"),unrestricted:tr("Нет ограничений опроса")
        }[status]||'';
      }catch(error){if(input.value.trim()===target)result.textContent=error.message;}
      finally{policyButton.disabled=false;}
    });
    addressLabel.append(policyButton,result);
  }
  const commentLabel=html('label','',tr("Комментарий")),note=html('textarea','comment-input');
  note.value=comment;note.rows=2;initialAddressComments.set(note,{original:comment,display:note.value});note.maxLength=1000;note.placeholder=tr("Например: WireGuard · wg0");commentLabel.append(note);
  const channelLabel=html('label','',tr("Канал")),channelSelect=html('select','address-channel');
  channelSelect.replaceChildren(...channelOptions(tr("Без метки")));channelSelect.value=channel;channelLabel.append(channelSelect);
  const actions=html('div','address-edit-actions');
  for(const [className,label,direction] of [['address-up',tr("Поднять адрес"),-1],['address-down',tr("Опустить адрес"),1]]){
    const button=html('button',className,direction<0?'↑':'↓');button.type='button';button.title=label;button.setAttribute('aria-label',label);
    button.addEventListener('click',()=>{
      const neighbor=direction<0?row.previousElementSibling:row.nextElementSibling;
      if(!neighbor)return;
      if(direction<0)row.parentElement.insertBefore(row,neighbor);
      else row.parentElement.insertBefore(neighbor,row);
      updateAddressOrder();
      (button.disabled?row:button).focus({preventScroll:true});row.scrollIntoView({block:'nearest'});
    });
    actions.append(button);
  }
  const remove=html('button','remove-address','×');remove.type='button';remove.setAttribute('aria-label',tr("Удалить адрес"));remove.addEventListener('click',()=>{row.remove();updateAddressOrder();});
  actions.append(remove);fields.append(addressLabel,commentLabel,channelLabel);row.append(fields,actions);$('node-addresses').append(row);
  return input;
}
async function previewAddresses(input,lines){
  const box=$('paste-preview'),form=$('node-form'),version=++pasteVersion;
  const existing=[...form.querySelectorAll('.address-input')].map(field=>field.value.trim()).filter(Boolean);
  box.hidden=false;box.textContent=tr("Проверка адресов…");
  const snapshot=JSON.stringify(formValues(form));
  try{
    const {rows}=await api('api/map/addresses',jsonOptions('POST',[...existing,...lines]));
    if(version!==pasteVersion||!input.isConnected)return;
    const known=new Set(rows.slice(0,existing.length).map(row=>row.target));
    const list=html('ol'),accepted=[];
    rows.slice(existing.length).forEach(({target,error},index)=>{
      const problem=error?serverMessage(error):known.has(target)?tr("Повтор адреса"):'';
      list.append(html('li','',lines[index]+(problem?' — '+problem:'')));
      if(!problem){accepted.push(lines[index]);known.add(target);}
    });
    const apply=html('button','',tr("Добавить проверенные адреса ({0})",accepted.length)),cancel=html('button','text-button',tr("Отмена"));
    apply.type=cancel.type='button';apply.disabled=!accepted.length;
    cancel.onclick=()=>{box.hidden=true;input.focus();};
    apply.onclick=()=>{
      if(snapshot!==JSON.stringify(formValues(form))){previewAddresses(input,lines);return;}
      let row=input.closest('.address-editor');
      if(!input.value.trim())input.value=accepted.shift();
      for(const value of accepted){
        const next=addAddress(value).closest('.address-editor');row.after(next);row=next;
      }
      updateAddressOrder();updateEditorAddressStates();box.hidden=true;input.focus();
    };
    box.replaceChildren(list,apply,cancel);box.scrollIntoView({block:'nearest'});
  }catch(error){if(version===pasteVersion)box.textContent=error.message;}
}
let pasteVersion=0;
let draftBase=null,draftReview=null,nodeEditor=0;
const nodeFields={name:tr("Название"),kind:tr("Тип устройства"),site:tr("Площадка"),notes:tr("Заметки"),
  enabled:tr("Мониторить этот узел"),allow_offline:tr("Допускается недоступность"),netwatch:'Netwatch',
  addresses:tr("Адреса, комментарии и каналы")};
const draftValue=(node,key)=>key==='addresses'?node?.addresses.map(target=>
  [target,own(node.address_comments,target)||'',own(node.address_channels,target)||'']):node?.[key];
const different=(a,b)=>JSON.stringify(a)!==JSON.stringify(b);

function clearDraftReview(){
  draftReview=null;
  $('node-conflict').hidden=true;
  $('node-form').querySelector('[type=submit]').textContent=tr("Сохранить");
}

function reviewNodeDraft(node, current, merged){
  const review=$('node-conflict'),submit=$('node-form').querySelector('[type=submit]');
  const fields=value=>Object.fromEntries(Object.keys(nodeFields).map(key=>[key,draftValue(value,key)]));
  const remote=draftBase&&current?importFields(fields(draftBase),fields(current),nodeFields):null;
  const local=importFields(fields(current),fields(merged),nodeFields);
  review.replaceChildren();
  if(remote){
    remote.querySelector('summary').textContent=tr("Что изменилось на сервере");
    remote.open=true;review.append(remote);
  }
  if(local){
    local.querySelector('summary').textContent=tr("Что будет сохранено из черновика");
    local.open=true;review.append(local);
  }
  $('node-edit-error').textContent=draftBase&&!current?tr("Узел удалён в другом окне. Можно сохранить черновик как новый узел."):
    tr("Карта изменилась. Проверьте изменения и подтвердите сохранение черновика.");
  submit.textContent=draftBase&&!current?tr("Сохранить как новый узел"):tr("Подтвердить сохранение");
  review.hidden=false;
  draftReview={revision:graph.revision,generation:topologyEpoch,node};
}

function openNode(id=null, duplicate=false) {
  if(!graph||!canEditMap())return;
  const node=graph.nodes.find(n=>n.id===id);if(duplicate&&!node)return;
  nodeEditor++;
  pasteVersion++;$('paste-preview').hidden=true;$('paste-preview').replaceChildren();
  draftBase=(!duplicate&&node)?structuredClone(node):null;
  clearDraftReview();$('node-edit-error').textContent='';
  const dialog=$('node-dialog');resetEditor(dialog,$('node-form'));dialog.dataset.id=duplicate?'':id||'';dialog.dataset.revision=graph.revision;dialog.dataset.generation=topologyEpoch;
  dialog.dataset.templateId=duplicate?node.id:'';
  $('node-dialog-title').textContent=duplicate?tr("Копия узла"):node?tr("Изменить узел"):tr("Новый узел");$('node-name').value=duplicate?tr("{0} (копия)", node.name.slice(0,492)):node?.name||'';$('node-kind').value=node?.kind??'Server';
  const focusedSite=diagramView&&graph.nodes.some(node=>(node.site||'')===selectedSite)?selectedSite:'';
  $('site-options').replaceChildren(...siteNames().map(site=>new Option(site,site)));$('node-site').value=node?.site??focusedSite;
  $('node-addresses').replaceChildren();
  for(const target of node?.addresses||[])addAddress(target,own(node.address_comments,target)||'',own(node.address_channels,target)||'');
  if(!node)addAddress();
  updateAddressOrder();
  $('node-notes').value=node?.notes||'';$('node-enabled').checked=node?.enabled??true;
  $('node-allow-offline').checked=node?.allow_offline??false;
  $('node-netwatch').checked=node?.netwatch??true;
  updateNetwatchControl();
  rememberForm($('node-form'));
  $('delete-node').hidden=!node||duplicate;dialog.showModal();updateEditorAddressStates();$('node-name').focus();
}
function updateNetwatchControl() {
  $('node-netwatch').disabled=!$('node-enabled').checked||$('node-allow-offline').checked;
}
let edgeFields={},settingsFields={};
function edgeValues(edge){
  return {'edge-from':edge?.from_id||'','edge-to':edge?.to_id||'','edge-label':edge?.label||'','edge-color':edge?.color||'#7894a5'};
}
function settingsValues(){
  return {'settings-name':graph.name,'settings-interval':String(graph.settings.interval),'settings-timeout':String(graph.settings.timeout),
    'settings-netwatch-recipient':graph.settings.netwatch_recipient,'settings-netwatch-minutes':String(graph.settings.netwatch_minutes)};
}
function openEdge(id=null) {
  if(!graph||!canEditMap())return;
  const dialog=$('edge-dialog'),edge=graph.edges.find(e=>e.id===id);resetEditor(dialog,$('edge-form'));dialog.dataset.id=id||'';dialog.dataset.revision=graph.revision;dialog.dataset.generation=topologyEpoch;
  const nodes=[...graph.nodes].sort((a,b)=>a.name.localeCompare(b.name,uiLocale,{sensitivity:'base',numeric:true}));
  for(const select of [$('edge-from'),$('edge-to')]) {
    const hasGeometry=(edge?.points.length||0)>=2;
    select.required=!hasGeometry;
    select.replaceChildren(new Option(hasGeometry?tr("Свободный конец"):tr("Выберите узел"),''),...nodes.map(n=>new Option(nodeChoice(n),n.id)));
  }
  $('edge-from').value=(edge?edge.from_id:selected)||'';$('edge-to').value=edge?.to_id||'';$('edge-label').value=edge?.label||'';$('edge-color').value=edge?.color||'#7894a5';
  $('edge-edit-error').textContent='';
  edgeFields=edgeValues(edge);rememberForm($('edge-form'));
  $('delete-edge').hidden=!edge;dialog.showModal();
}
const settingsTabs=document.querySelectorAll('[data-settings-section]');
function showSettingsSection(section) {
  for(const button of settingsTabs){
    const selected=button.dataset.settingsSection===section;
    button.setAttribute('aria-pressed',String(selected));
    $(button.getAttribute('aria-controls')).hidden=!selected;
  }
  $('directory-notices').hidden=section!=='users'&&section!=='groups';
}
function openSettings() {
  const dialog=$('settings-dialog');resetEditor(dialog,$('settings-form'));
  $('map-settings-error').textContent='';
  const edit=!!graph&&canEditMap();
  $('settings-map-tab').disabled=!edit;
  showSettingsSection(edit ? 'map' : 'appearance');
  if(!edit){dialog.showModal();return;}
  dialog.dataset.revision=graph.revision;dialog.dataset.generation=topologyEpoch;
  $('topology-versions').open=false;
  $('settings-name').value=graph.name;$('settings-interval').value=graph.settings.interval;$('settings-timeout').value=graph.settings.timeout;
  $('settings-netwatch-recipient').value=graph.settings.netwatch_recipient;
  resetTestMail();
  $('settings-netwatch-minutes').value=graph.settings.netwatch_minutes;
  settingsFields=settingsValues();rememberForm($('settings-form'));loadMailWarning();
  $('password-button').hidden=!!state?.account||!state?.password_change;
  $('settings-source').textContent=graph.source?tr("Источник: {0}", graph.source):'';$('import-notes').textContent=graph.import_notes.join('\n');dialog.showModal();
}
function stopDiagnostic() {
  if(diagnosticController){diagnosticController.abort();$('diagnostic-status').textContent=tr("Остановлено");}
}
async function runDiagnostic(node,target,kind) {
  if(!canEditMap())return;
  stopDiagnostic();
  const controller=new AbortController();diagnosticController=controller;
  const dialog=$('diagnostic-dialog'),output=$('diagnostic-output');
  $('diagnostic-title').textContent=kind==='ping'?'Ping':tr("Трассировка");
  $('diagnostic-target').textContent=`${node.name} · ${target}${own(node.address_comments,target)?' · '+node.address_comments[target]:''}`;
  output.textContent='';$('diagnostic-status').textContent=tr("Запуск…");$('diagnostic-stop').disabled=false;
  if(!dialog.open)dialog.showModal();
  const timer=setTimeout(()=>{controller.abort();if(diagnosticController===controller)$('diagnostic-status').textContent=tr("Превышено время ожидания ответа сервера");},65000);
  let reader,finished=false;
  try{
    const response=await fetch(mapEndpoint('api/diagnostics'),{method:'POST',headers:{'X-Netmap-Request':'1','Content-Type':'application/json'},
      body:JSON.stringify({node_id:node.id,target,command:kind}),signal:controller.signal});
    if(!response.ok){if(response.status===401)handleSessionError(response);let data;try{data=await response.json();}catch{}throw new Error(typeof data?.detail==='string'?serverMessage(data.detail):tr("Не удалось запустить команду (HTTP {0})", response.status));}
    reader=response.body.getReader();const decoder=new TextDecoder();let pending='';
    function consume(line){
      if(finished||controller.signal.aborted||diagnosticController!==controller)return;
      if(!line.trim())return;const message=JSON.parse(line);
      if(message.type==='line'){
        const follow=output.scrollHeight-output.scrollTop-output.clientHeight<40;
        output.textContent=(output.textContent+message.text+'\n').slice(-100000);
        if(follow)output.scrollTop=output.scrollHeight;
      }else if(message.type==='done'){finished=true;$('diagnostic-status').textContent=message.returncode===0?tr("Команда завершена"):tr("Команда завершена с кодом {0}", message.returncode);}
      else if(message.type==='error'){finished=true;$('diagnostic-status').textContent=apiMessage(message.text);}
      else if(message.type==='start'){
        $('diagnostic-status').textContent=tr("Выполняется…");
        const sample=own(state?.nodes,node.id)?.addresses.find(item=>item.target===target);
        const old=/^DNS → ([^;]+)/.exec(sample?.detail)?.[1];
        if(message.target&&target!==message.target)$('diagnostic-target').textContent+=' · '+
          (old&&old!==message.target?tr("Сейчас {0}, в последнем опросе {1} в {2} МСК",message.target,old,historyTime(sample.checked_at)):message.target);
      }
    }
    while(!finished){
      const {value,done}=await reader.read();pending+=decoder.decode(value||new Uint8Array(),{stream:!done});
      const lines=pending.split('\n');pending=lines.pop();for(const line of lines)consume(line);
      if(done){if(pending)consume(pending);break;}
    }
  }catch(error){
    if(!reader&&!controller.signal.aborted)$('diagnostic-status').textContent=error.message;
  }finally{
    if(reader&&!finished&&!controller.signal.aborted)$('diagnostic-status').textContent=tr("Связь прервалась до завершения команды");
    clearTimeout(timer);if(reader)await reader.cancel().catch(()=>{});
    if(diagnosticController===controller){diagnosticController=null;$('diagnostic-stop').disabled=true;}
  }
}
$('diagnostic-stop').addEventListener('click',stopDiagnostic);
$('diagnostic-dialog').addEventListener('close',stopDiagnostic);
for(const dialog of document.querySelectorAll('dialog'))dialog.addEventListener('cancel',event=>{
  if(!mayDiscard(dialog))event.preventDefault();
});
for(const close of document.querySelectorAll('[data-close]'))close.addEventListener('click',()=>{
  const dialog=close.closest('dialog');
  if(dialog.hasAttribute('aria-busy')||(close.closest('.dialog-title')||dialog.id==='probe-policy-dialog')&&!mayDiscard(dialog))return;
  dialog.close();
});

function placeNode(node){
  const extent=item=>({
    width:Math.max(46,Math.min(item.name.length,24)*8,(item.addresses[0]?.length||0)*6)+16,
    height:74+Math.ceil(item.addresses.length/8)*8
  });
  const occupied=graph.nodes.map(item=>({...extent(item),x:item.x,y:item.y}));
  const {width,height}=extent(node);
  const fits=(x,y)=>Math.abs(x)<=1e7&&Math.abs(y)<=1e7&&occupied.every(other=>
    Math.abs(other.x-x)>=(width+other.width)/2||y>=other.y+other.height||other.y>=y+height);
  for(const key of ['x','y'])node[key]=Number.isFinite(node[key])?Math.max(-1e7,Math.min(1e7,node[key])):0;
  if(fits(node.x,node.y))return;
  for(let radius=1;radius<=Math.min(64,Math.ceil(Math.sqrt(occupied.length))+4);radius++){
    for(let i=0;i<=radius;i++){
      for(const [dx,dy] of [[i,radius],[i,-radius],[radius,i],[-radius,i],[-i,radius],[-i,-radius],[radius,-i],[-radius,-i]]){
        const x=node.x+dx*width,y=node.y+dy*height;
        if(fits(x,y)){node.x=x;node.y=y;return;}
      }
    }
  }
}
$('node-form').addEventListener('submit',async event=>{
  event.preventDefault();
  if(saving||!graph)return;
  const dialog=$('node-dialog'),id=dialog.dataset.id||draftReview?.node.id||newId();
  $('node-edit-error').textContent='';
  const addresses=[],comments=Object.create(null),channels=Object.create(null);
  for(const row of $('node-addresses').children){
    const target=row.querySelector('.address-input').value.trim(), field=row.querySelector('.comment-input');
    const original=initialAddressComments.get(field);
    const comment=field.value===original?.display?original.original:field.value.trim();
    if(!target){
      $('node-edit-error').textContent=tr("Введите адрес или удалите строку");
      row.querySelector('.address-input').focus();
      return;
    }
    const key=target.toLowerCase().replace(/\.$/,'');
    const duplicate=addresses.find(a=>a.toLowerCase().replace(/\.$/,'')===key);
    if(duplicate){
      $('node-edit-error').textContent=tr("Эти строки адресов обозначают одну цель: {0}",[duplicate,target].join(', '));
      return;
    }
    addresses.push(target);comments[target]=comment;
    const channel=row.querySelector('.address-channel').value;
    if(channel)channels[target]=channel;
  }
  const old=graph.nodes.find(n=>n.id===id),template=graph.nodes.find(n=>n.id===dialog.dataset.templateId);
  const site=$('node-site').value.trim();
  const anchor=old||template||(diagramView&&(graph.nodes.find(n=>(n.site||'')===site)||graph.nodes[0]));
  const offset=value=>value+(value>1e7-60?-60:60);
  const node={id,name:$('node-name').value.trim(),kind:$('node-kind').value.trim(),addresses,address_comments:comments,site,address_channels:channels,notes:$('node-notes').value,enabled:$('node-enabled').checked,allow_offline:$('node-allow-offline').checked,
    x:old?.x??(anchor?offset(anchor.x):view.x+view.w/2),y:old?.y??(anchor?offset(anchor.y):view.y+view.h/2)};
  node.netwatch=$('node-netwatch').checked;
  if(!old){
    if(draftBase){node.x=draftBase.x;node.y=draftBase.y;}
    placeNode(node);
  }
  const revision=Number(dialog.dataset.revision);
  const merge=current=>{
    if(!current||!draftBase)return node;
    const merged={...current};
    for(const key of Object.keys(nodeFields)){
      if(!different(draftValue(node,key),draftValue(draftBase,key)))continue;
      merged[key]=node[key];
      if(key==='addresses'){
        merged.address_comments=node.address_comments;
        merged.address_channels=node.address_channels;
      }
    }
    return merged;
  };
  const generation=Number(dialog.dataset.generation);
  if((revision!==graph.revision||generation!==topologyEpoch||draftReview)&&
      (draftReview?.revision!==graph.revision||draftReview?.generation!==topologyEpoch||different(draftReview.node,node))){
    reviewNodeDraft(node,old,merge(old));
    return;
  }
  const next=merge(old);
  if(draftBase&&!old)next.id=newId();
  let conflict=false;
  const editor=nodeEditor,isCurrent=()=>dialog.open&&editor===nodeEditor;
  const saved=await change(g=>{
    const index=g.nodes.findIndex(n=>n.id===next.id);
    if(index<0)g.nodes.push(next);else g.nodes[index]=next;
  },draftReview?.revision??revision,null,{errorId:'node-edit-error',onConflict:()=>conflict=true,
    form:event.currentTarget,isCurrent,generation:draftReview?.generation??generation});
  if(!isCurrent())return;
  if(saved){dialog.close();selectNode(next.id);}
  else if(conflict){
    const refreshed=await refreshConflict();
    if(isCurrent()&&(!refreshed||!graph||(graph.revision===revision&&generation===topologyEpoch))){
      $('node-edit-error').textContent=tr("Не удалось обновить карту. Повторите попытку.");return;
    }
    if(isCurrent()&&graph){
      const current=graph.nodes.find(n=>n.id===id);
      reviewNodeDraft(node,current,merge(current));
    }
  }
});
$('add-address').addEventListener('click',()=>{const input=addAddress();updateAddressOrder();updateEditorAddressStates();input.focus();});
$('node-allow-offline').addEventListener('change',updateEditorAddressStates);
$('node-allow-offline').addEventListener('change',updateNetwatchControl);
$('node-enabled').addEventListener('change',updateNetwatchControl);
$('delete-node').addEventListener('click',async()=>{
  const dialog=$('node-dialog'),id=dialog.dataset.id;
  const editor=nodeEditor,isCurrent=()=>dialog.open&&editor===nodeEditor;
  if(confirm(tr("Удалить узел и все привязанные к нему связи?"))&&await change(g=>{
    g.nodes=g.nodes.filter(n=>n.id!==id);g.edges=g.edges.filter(e=>e.from_id!==id&&e.to_id!==id);
  },Number(dialog.dataset.revision),null,{form:$('node-form'),errorId:'node-edit-error',isCurrent,generation:Number(dialog.dataset.generation),undoable:true})&&isCurrent()){
    dialog.close();selected=null;drawDetails();
  }
});
$('edge-form').addEventListener('submit',async event=>{
  event.preventDefault();const dialog=$('edge-dialog'),id=dialog.dataset.id||newId(),old=graph.edges.find(e=>e.id===id);
  if(dialog.dataset.id&&!old){resetRemovedEdge(dialog);return;}
  const updated=edgeValues(old);
  if(Number(dialog.dataset.revision)!==graph.revision||Number(dialog.dataset.generation)!==topologyEpoch){
    for(const select of [$('edge-from'),$('edge-to')]){
      const current=graph.nodes.find(node=>node.id===updated[select.id]);
      if(current&&!Array.from(select.options).some(option=>option.value===current.id))
        select.add(new Option(nodeChoice(current),current.id));
    }
  }
  if(!rebaseForm(dialog,updated,edgeFields,'edge-edit-error')){
    for(const select of [$('edge-from'),$('edge-to')]){
      const value=select.value;
      select.replaceChildren(select.options[0],...graph.nodes.map(n=>new Option(nodeChoice(n),n.id)));
      select.value=value;
      if(value&&!select.value){
        select.required=true;$('edge-edit-error').textContent=tr("Узел удалён. Выберите другой конец связи.");
      }
    }
    return;
  }
  const from=$('edge-from').value||null,to=$('edge-to').value||null;
  if(from&&from===to&&(old?.from_id!==from||old?.to_id!==to)){$('edge-edit-error').textContent=tr("Выберите два разных узла");return;}
  const points=structuredClone(old?.points||[]);
  if(points.length>=2){
    for(const [before,after,index] of [[old.from_id,from,0],[old.to_id,to,points.length-1]]){
      if(before===after)continue;
      const node=graph.nodes.find(n=>n.id===(after||before));
      if(node)points[index]=[node.x,node.y];
    }
  }
  const edge={id,from_id:from,to_id:to,label:$('edge-label').value,color:$('edge-color').value,points};
  const submission=formSubmission(dialog,event.currentTarget,'edge-edit-error');
  reviewConflict(submission);
  if(await change(g=>{const i=g.edges.findIndex(e=>e.id===id);if(i<0)g.edges.push(edge);else g.edges[i]=edge;},Number(dialog.dataset.revision),null,submission)&&submission.isCurrent())dialog.close();
});
$('delete-edge').addEventListener('click',async()=>{
  const dialog=$('edge-dialog'),id=dialog.dataset.id;
  const submission=formSubmission(dialog,$('edge-form'),'edge-edit-error');
  if(confirm(tr("Удалить эту связь?"))&&await change(g=>g.edges=g.edges.filter(e=>e.id!==id),
      Number(dialog.dataset.revision),null,{...submission,undoable:true})&&submission.isCurrent())dialog.close();
});
$('settings-form').addEventListener('submit',async event=>{
  event.preventDefault();const dialog=$('settings-dialog');
  if(!rebaseForm(dialog,settingsValues(),settingsFields,'map-settings-error')){syncTestMail();return;}
  const submission=formSubmission(dialog,event.currentTarget,'map-settings-error');
  reviewConflict(submission);
  if(mailRecipient.value.trim()&&mailRecipient.value.trim()!==graph.settings.netwatch_recipient){
    const release=lockEditorForm(submission.form);
    try{await loadMailWarning();}finally{release();}
    if(!submission.isCurrent()||!$('mail-warning').hidden&&!confirm($('mail-warning').textContent))return;
  }
  if(await change(g=>{
    g.name=$('settings-name').value.trim();
    g.settings.interval=Number($('settings-interval').value);
    g.settings.timeout=Number($('settings-timeout').value);
    g.settings.netwatch_recipient=$('settings-netwatch-recipient').value.trim();
    g.settings.netwatch_minutes=$('settings-netwatch-minutes').valueAsNumber;
  },Number(dialog.dataset.revision),null,submission)&&submission.isCurrent())dialog.close();
});
for(const button of settingsTabs){
  button.addEventListener('click',()=>showSettingsSection(button.dataset.settingsSection));
}
const passwordDialog=$('password-dialog'),passwordForm=$('password-form');
const passwordSubmit=$('password-submit'),passwordCancel=$('password-cancel'),passwordError=$('password-error');
function openPasswordDialog(){
  $('password-username').value=state?.account?.username||'admin';
  passwordDialog.showModal();
}
$('password-button').addEventListener('click',openPasswordDialog);
passwordDialog.addEventListener('cancel',event=>{
  if(passwordSubmit.disabled||passwordChanged)event.preventDefault();
});
passwordDialog.addEventListener('close',()=>{
  passwordForm.reset();
  passwordError.hidden=true;
});
passwordForm.addEventListener('submit',async event=>{
  event.preventDefault();
  if(passwordSubmit.disabled||passwordChanged)return;
  const current=$('password-current').value,replacement=$('password-new').value;
  if(replacement!==$('password-confirm').value){
    passwordError.textContent=tr("Новые пароли не совпадают");
    passwordError.hidden=false;
    return;
  }
  passwordError.hidden=true;
  passwordSubmit.disabled=passwordCancel.disabled=true;
  try{
    await api(state?.account?'api/account/password':'api/password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({current,replacement})});
    passwordChanged=true;
    passwordForm.reset();
    passwordForm.hidden=true;
    $('password-result').hidden=false;
    $('password-relogin').hidden=false;
    $('password-relogin').focus();
  }catch(error){
    passwordError.textContent=error.message;
    passwordError.hidden=false;
  }finally{
    passwordSubmit.disabled=passwordCancel.disabled=false;
  }
});
$('password-relogin').addEventListener('click',()=>location.reload());
$('add-node').addEventListener('click',()=>openNode());$('edit-node').addEventListener('click',()=>openNode(selected));$('add-edge').addEventListener('click',()=>openEdge());$('settings-button').addEventListener('click',openSettings);
$('duplicate-node').addEventListener('click',()=>openNode(selected,true));
$('close-details').addEventListener('click',()=>{selected=null;detailsOpen=false;drawList();drawDetails();});
function focusMapNodes(nodes){
  if(!nodes.length)return;
  followSite=false;
  if(diagramOverview)showDiagramOverview(false);
  autoFit=false;
  if(diagramView){
    const site=nodes[0].site||'';
    selectedSite=nodes.every(node=>(node.site||'')===site)?site:null;
    $('diagram-site').value=diagramSites.some(item=>item.name===selectedSite)?'site:'+site:'';
    view=diagramViewport(nodes,[],{minWidth:260,minHeight:180});
  }
  else{
    const xs=nodes.map(node=>node.x),ys=nodes.map(node=>node.y);
    view={x:Math.min(...xs)-250,y:Math.min(...ys)-200,w:Math.max(...xs)-Math.min(...xs)+500,h:Math.max(...ys)-Math.min(...ys)+400};
  }
  viewChanged();
  if(mobileLayout.matches){detailsOpen=false;drawDetails();}
  nodeElements.get(nodes[0].id)?.group.focus({preventScroll:true});
}
$('focus-node').addEventListener('click',()=>focusMapNodes(graph.nodes.filter(node=>node.id===selected)));
$('empty-add').addEventListener('click',()=>openNode());
$('empty-import').addEventListener('click',()=>$('import-button').click());
$('edit-tools-toggle').addEventListener('click',()=>{
  const tools=$('edit-tools'),open=tools.hidden;
  if(!open&&editLayout)setEditLayout(false);
  tools.hidden=!open;$('edit-tools-toggle').setAttribute('aria-expanded',String(open));
});
$('toggle-list').addEventListener('click',()=>{
  const mobile=mobileLayout.matches;
  $('sidebar').classList.remove('collapsed');
  if(mobile){$('sidebar').classList.add('open');detailsOpen=false;drawDetails();}
  updateListToggle();$('search').focus();
});
$('collapse-list').onclick=()=>{
  $('sidebar').classList.remove('open');$('sidebar').classList.toggle('collapsed',!mobileLayout.matches);
  updateListToggle();$('toggle-list').focus();
};
$('clear-filters').onclick=()=>{$('search').value='';setStatusFilter('all');$('search').focus();};
$('search').addEventListener('input',()=>drawList());$('filter').addEventListener('change',()=>{summaryFilter=false;drawList();updateSummaryFilter();});
$('fit').addEventListener('click',fit);
$('site-share').onclick=()=>{
  if(diagramView&&selectedSite!==null)copyLink(shareURL([['view','diagram'],['site',selectedSite]]));
};
$('diagram-export').onclick=()=>{
  if(!diagramView||!graph?.nodes.length)return;
  const snapshot=exportDiagram(svg,diagramViewport(graph.nodes,[],{sites:[...diagramSites,...diagramLinkBounds]}));
  const url=URL.createObjectURL(new Blob([snapshot],{type:'image/svg+xml;charset=utf-8'}));
  const link=html('a');link.download='netmap-diagram.svg';link.href=url;link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
};
$('view-classic').addEventListener('click',()=>switchMapView(false));
$('view-diagram').addEventListener('click',()=>switchMapView(true));
$('diagram-overview').addEventListener('click',()=>showDiagramOverview(!diagramOverview));
$('diagram-site').addEventListener('change',()=>{
  const value=$('diagram-site').value;
  const site=diagramSites.find(item=>`site:${item.name}`===value);
  if(site)focusDiagramSite(site);else{showDiagramOverview(false);fit();}
});
function zoomFactor(base,factor){
  const rect=svg.getBoundingClientRect(),span=Math.max(base.w,base.h*rect.width/Math.max(1,rect.height));
  return factor<1?Math.max(factor,Math.min(1,80/span)):Math.min(factor,Math.max(1,1e7/span));
}
function zoom(factor,at={x:view.x+view.w/2,y:view.y+view.h/2}) {
  factor=zoomFactor(view,factor);
  if(factor===1)return;
  followSite=false;
  autoFit=false;
  view={x:at.x-(at.x-view.x)*factor,y:at.y-(at.y-view.y)*factor,w:view.w*factor,h:view.h*factor};viewChanged();
}
$('zoom-in').addEventListener('click',()=>zoom(.8));$('zoom-out').addEventListener('click',()=>zoom(1.25));
function world(event) {const point=svg.createSVGPoint();point.x=event.clientX;point.y=event.clientY;return point.matrixTransform(svg.getScreenCTM().inverse());}
svg.addEventListener('wheel',event=>{event.preventDefault();zoom(event.deltaY>0?1.12:1/1.12,world(event));},{passive:false});
$('edit-layout').addEventListener('click',()=>{
  if(!editLayout&&(!canEditMap()||diagramView))return;
  setEditLayout(!editLayout);
});
function setEditLayout(on) {
  cancelMapGesture();
  editLayout=on;$('edit-layout').setAttribute('aria-pressed',String(editLayout));svg.classList.toggle('editing',editLayout);
  groupSelect=false;$('group-select').hidden=!editLayout;$('group-select').setAttribute('aria-pressed','false');
  layoutSelection.clear();if(selected)layoutSelection.add(selected);
  if(editLayout)detailsOpen=false;
  for(const refs of nodeElements.values()){
    if(editLayout)refs.group.setAttribute('aria-keyshortcuts',Object.keys(nodeMoveDirections).join(' '));
    else refs.group.removeAttribute('aria-keyshortcuts');
  }
  if(editLayout)nodeElements.get(selected)?.group.focus({preventScroll:true});
  drawList();drawDetails();
}
$('group-select').addEventListener('click',()=>{
  groupSelect=!groupSelect;$('group-select').setAttribute('aria-pressed',String(groupSelect));
  drawLayoutSelection();
});
function moveGraphNodes(g,ids,dx,dy) {
  const moving=new Set(ids),overrides=new Map(ids.map(id=>[id,{dx,dy}]));
  for(const node of g.nodes)if(moving.has(node.id)){node.x+=dx;node.y+=dy;}
  for(const edge of g.edges){
    if(edge.points.length<2)continue;
    if(moving.has(edge.from_id)||moving.has(edge.to_id))edge.points=edgePoints(edge,overrides);
  }
}
async function flushKeyboardMoves() {
  if(movingWithKeyboard||saving||!keyboardMoves.length)return;
  movingWithKeyboard=true;
  try{
    while(keyboardMoves.length){
      const move=keyboardMoves.shift();if(!move.dx&&!move.dy)continue;
      if(!move.ids.every(id=>graph?.nodes.some(n=>n.id===id))){keyboardMoves.length=0;toast(tr("Узел больше не существует"));break;}
      const ok=await change(g=>moveGraphNodes(g,move.ids,move.dx,move.dy),graph.revision,null,{undoable:true});
      if(!ok){keyboardMoves.length=0;await refresh();break;}
      const active=document.activeElement;
      if(editLayout&&!document.querySelector('dialog[open]')&&(active===document.body||svg.contains(active)))nodeElements.get(selected)?.group.focus({preventScroll:true});
    }
  }catch(error){keyboardMoves.length=0;toast(error.message);await refresh();}
  finally{movingWithKeyboard=false;}
}
document.addEventListener('keydown',event=>{
  if(event.key==='Escape'&&editLayout&&!document.querySelector('dialog[open]')&&!event.target.closest?.('input,textarea,select,[contenteditable]')){
    event.preventDefault();cancelMapGesture();layoutSelection.clear();selected=null;drawList();drawDetails();return;
  }
  const direction=nodeMoveDirections[event.key],group=event.target.closest?.('.map-node');
  if(!direction||!editLayout||drag||touchPointers.size||event.defaultPrevented||event.altKey||event.ctrlKey||event.metaKey||!group||event.target.closest('.address-point')||document.querySelector('dialog[open]'))return;
  event.preventDefault();autoFit=false;
  const id=group.dataset.id,step=event.shiftKey?10:1;
  if(!layoutSelection.has(id))selectNode(id);
  selected=id;const ids=Array.from(layoutSelection).sort();
  let move=keyboardMoves.at(-1);
  if(!move||move.ids.length!==ids.length||!move.ids.every((value,index)=>value===ids[index])){move={ids,dx:0,dy:0};keyboardMoves.push(move);}
  move.dx+=direction[0]*step;move.dy+=direction[1]*step;flushKeyboardMoves();
});
function cancelMapDrag() {
  const done=drag;drag=null;svg.classList.remove('dragging');
  if(done?.id&&graph){
    for(const node of graph.nodes)if(done.ids.includes(node.id))nodeElements.get(node.id)?.group.setAttribute('transform',mapNodeTransform(node));
    for(const edge of graph.edges)if(done.ids.includes(edge.from_id)||done.ids.includes(edge.to_id))updateEdgeGeometry(edge,edgeElements.get(edge.id));
  }
  if(done?.box){done.box.remove();layoutSelection.clear();for(const id of done.previousSelection)layoutSelection.add(id);drawList();drawDetails();}
  if(done&&!touchPointers.has(done.pointerId)&&svg.hasPointerCapture(done.pointerId))svg.releasePointerCapture(done.pointerId);
}
function touchGeometry() {
  const [a,b]=Array.from(touchPointers.values());
  return {distance:Math.max(1,Math.hypot(a.clientX-b.clientX,a.clientY-b.clientY)),
    center:{clientX:(a.clientX+b.clientX)/2,clientY:(a.clientY+b.clientY)/2}};
}
function startPinch() {
  cancelMapDrag();blockMapClick=true;autoFit=false;followSite=false;
  const pair=touchGeometry();pinch={distance:pair.distance,anchor:world(pair.center),view:{...view}};
  for(const id of touchPointers.keys())if(!svg.hasPointerCapture(id))svg.setPointerCapture(id);
}
function updatePinch() {
  const pair=touchGeometry(),base=pinch.view;
  const factor=zoomFactor(base,pinch.distance/pair.distance),width=base.w*factor;
  view={x:pinch.anchor.x-(pinch.anchor.x-base.x)*factor,y:pinch.anchor.y-(pinch.anchor.y-base.y)*factor,w:width,h:base.h*factor};
  viewChanged();
  const underCenter=world(pair.center);
  view.x+=pinch.anchor.x-underCenter.x;view.y+=pinch.anchor.y-underCenter.y;viewChanged();
}
svg.addEventListener('click',event=>{
  if(blockMapClick&&event.detail){event.preventDefault();event.stopImmediatePropagation();}
},true);
svg.addEventListener('pointerdown',event=>{
  if(!graph)return;
  if(event.pointerType==='touch'){
    if(!touchPointers.size)blockMapClick=false;
    touchPointers.set(event.pointerId,{clientX:event.clientX,clientY:event.clientY});
    if(touchPointers.size>=2){
      if(!pinch)startPinch();else svg.setPointerCapture(event.pointerId);
      event.preventDefault();return;
    }
  }else{
    if(touchPointers.size)return;
    blockMapClick=false;
  }
  if(drag||event.button!==0)return;
  if(!editLayout&&event.target.closest('.map-node,.edge-hit,.address-point,.diagram-site-title,.diagram-site-link')){
    drag={deferred:true,pointerId:event.pointerId,clientX:event.clientX,clientY:event.clientY,view:{...view}};
    return;
  }
  if(event.target.closest('.edge-hit,.address-point,.diagram-site-title,.diagram-site-link'))return;
  const node=event.target.closest('.map-node');if(node&&!editLayout)return;
  if(node&&(saving||movingWithKeyboard)){toast(tr("Дождитесь завершения сохранения"));return;}
  const additive=event.ctrlKey||event.metaKey||event.shiftKey;
  if(node&&!additive&&!groupSelect)selectNode(node.dataset.id,false,true);
  drag={pointerId:event.pointerId,start:world(event),clientX:event.clientX,clientY:event.clientY,view:{...view},id:node?.dataset.id||null,dx:0,dy:0,moved:false,revision:graph.revision,additive:additive||groupSelect};
  if(node)drag.ids=Array.from(new Set([...layoutSelection,node.dataset.id]));
  else if(editLayout&&(groupSelect||additive)){
    drag.previousSelection=Array.from(layoutSelection);drag.baseIds=additive?drag.previousSelection:[];
    drag.box=elem('rect',{class:'selection-box',x:drag.start.x,y:drag.start.y,width:0,height:0});svg.append(drag.box);
  }
  svg.setPointerCapture(event.pointerId);svg.classList.add('dragging');
});
svg.addEventListener('pointermove',event=>{
  if(touchPointers.has(event.pointerId))touchPointers.set(event.pointerId,{clientX:event.clientX,clientY:event.clientY});
  if(pinch){event.preventDefault();updatePinch();return;}
  if(!drag||drag.pointerId!==event.pointerId)return;
  if(drag.deferred){
    if(Math.hypot(event.clientX-drag.clientX,event.clientY-drag.clientY)<=5)return;
    drag.deferred=false;blockMapClick=true;svg.setPointerCapture(event.pointerId);svg.classList.add('dragging');
  }
  const p=world(event);drag.moved ||= Math.hypot(event.clientX-drag.clientX,event.clientY-drag.clientY)>3;
  if(drag.moved&&touchPointers.has(event.pointerId))blockMapClick=true;
  if(drag.box){
    if(!drag.moved)return;
    const x=Math.min(p.x,drag.start.x),y=Math.min(p.y,drag.start.y),w=Math.abs(p.x-drag.start.x),h=Math.abs(p.y-drag.start.y);
    for(const [key,value] of Object.entries({x,y,width:w,height:h}))drag.box.setAttribute(key,value);
    layoutSelection.clear();for(const id of drag.baseIds)layoutSelection.add(id);
    for(const node of filteredNodes()){
      const position=mapNodePosition(node);
      if(position.x>=x&&position.x<=x+w&&position.y>=y&&position.y<=y+h)layoutSelection.add(node.id);
    }
    drawLayoutSelection();
  }else if(drag.id){
    if(!drag.moved)return;
    drag.dx=p.x-drag.start.x;drag.dy=p.y-drag.start.y;
    layoutSelection.clear();for(const id of drag.ids)layoutSelection.add(id);drawLayoutSelection();
    for(const node of graph.nodes)if(layoutSelection.has(node.id))nodeElements.get(node.id).group.setAttribute('transform',mapNodeTransform(node,drag.dx,drag.dy));
    const overrides=new Map(drag.ids.map(id=>[id,{dx:drag.dx,dy:drag.dy}]));
    for(const edge of graph.edges)if(layoutSelection.has(edge.from_id)||layoutSelection.has(edge.to_id))updateEdgeGeometry(edge,edgeElements.get(edge.id),overrides);
  }else{
    if(drag.moved){autoFit=false;followSite=false;}
    const matrix=svg.getScreenCTM();view.x=drag.view.x-(event.clientX-drag.clientX)/matrix.a;view.y=drag.view.y-(event.clientY-drag.clientY)/matrix.d;viewChanged();
  }
});
async function endMapPointer(event,cancelled=false) {
  const touch=touchPointers.delete(event.pointerId);
  if(pinch&&touch){
    if(cancelled){cancelMapGesture();return;}
    if(svg.hasPointerCapture(event.pointerId))svg.releasePointerCapture(event.pointerId);
    if(touchPointers.size>=2)startPinch();
    else{
      pinch=null;drag=null;svg.classList.remove('dragging');
      if(touchPointers.size){
        const [id,point]=touchPointers.entries().next().value;
        if(!svg.hasPointerCapture(id)){cancelMapGesture();return;}
        drag={pointerId:id,start:world(point),clientX:point.clientX,clientY:point.clientY,view:{...view},id:null,dx:0,dy:0,moved:false,revision:graph.revision};
        svg.classList.add('dragging');
      }
    }
    return;
  }
  if(!drag||drag.pointerId!==event.pointerId)return;
  if(cancelled){blockMapClick=true;cancelMapDrag();return;}
  const done=drag;drag=null;svg.classList.remove('dragging');
  if(done.deferred)return;
  blockMapClick=true;
  if(svg.hasPointerCapture(event.pointerId))svg.releasePointerCapture(event.pointerId);
  if(done.box){
    done.box.remove();
    if(!done.moved&&!done.baseIds.length)layoutSelection.clear();
    selected=Array.from(layoutSelection).at(-1)||null;detailsOpen=false;drawList();drawDetails();
    nodeElements.get(selected)?.group.focus({preventScroll:true});
  }else if(done.id&&done.moved){
    autoFit=false;
    selected=done.id;
    const ok=await change(g=>moveGraphNodes(g,done.ids,done.dx,done.dy),done.revision,null,{undoable:true});
    if(!ok){drawGraph();updateState();}
    if(editLayout)nodeElements.get(selected)?.group.focus({preventScroll:true});
  }else if(done.id)selectNode(done.id,done.additive,true);
  else if(editLayout&&!done.moved){layoutSelection.clear();selected=null;drawList();drawDetails();}
}
svg.addEventListener('pointerup',event=>endMapPointer(event));
svg.addEventListener('pointercancel',event=>endMapPointer(event,true));
document.addEventListener('lostpointercapture',event=>{
  if(!svg.hasPointerCapture(event.pointerId)&&(touchPointers.has(event.pointerId)||drag?.pointerId===event.pointerId))endMapPointer(event,true);
});
for(const type of ['pointerup','pointercancel'])document.addEventListener(type,event=>{
  if(!svg.contains(event.target))endMapPointer(event,type==='pointercancel');
},true);
function cancelMapGesture() {
  const ids=Array.from(touchPointers.keys());touchPointers.clear();pinch=null;blockMapClick=true;cancelMapDrag();
  for(const id of ids)if(svg.hasPointerCapture(id))svg.releasePointerCapture(id);
}
window.addEventListener('blur',cancelMapGesture);
document.addEventListener('visibilitychange',()=>{if(document.hidden)cancelMapGesture();else if(!$('login-dialog').open&&!$('unavailable-map').open)void refresh();});
$('poll-now').addEventListener('click',async()=>{
  if(pollPending)return;
  pollPending=$('poll-now').disabled=true;
  try{
    const data=await api('api/poll',{method:'POST'});
    requestedRound=data.round_number;$('poll-now').textContent=tr("Запрошен раунд № {0}",requestedRound);
  }catch(e){$('poll-now').disabled=false;toast(e.message);}
  finally{pollPending=false;}
});
let pendingImport=null,previewing=false;
const versionLoader=createDialogLoader($('settings-dialog'));
function importBusy(value){
  previewing=value;
  for(const field of document.querySelectorAll('#topology-version-list button,#import-button,#import-file'))field.disabled=value;
}
function importFields(before,after,names,geometry=false){
  const rows=html('ul'), detail=html('details');
  for(const [key,label] of Object.entries(names)){
    if(JSON.stringify(before[key])===JSON.stringify(after[key]))continue;
    const item=html('li');
    const format=value=>value===undefined||value===''||value===null?tr("нет"):
      typeof value==='string'?value:JSON.stringify(value);
    item.append(html('strong','',label),html('div','',`${tr("Было")} — ${format(before[key])}`),
      html('div','',`${tr("Стало")} — ${format(after[key])}`));
    rows.append(item);
  }
  if(!rows.children.length&&!geometry)return null;
  detail.append(html('summary','',tr("Сравнить поля")),rows);
  if(geometry){
    const old=before.geometry||[], next=after.geometry||[];
    let left=Infinity,top=Infinity,right=-Infinity,bottom=-Infinity;
    for(const [x,y] of [...old,...next]){
      left=Math.min(left,x);right=Math.max(right,x);top=Math.min(top,y);bottom=Math.max(bottom,y);
    }
    const width=Math.max(1,right-left), height=Math.max(1,bottom-top);
    const scale=Math.min(270/width,98/height);
    const fragment=elem('svg',{viewBox:'0 0 300 128',class:'import-geometry',role:'img',
      'aria-label':tr("Геометрия связи до и после импорта")});
    for(const [points,color,dash] of [[old,'#5478aa','5 3'],[next,'#c24b2b','none']]){
      fragment.append(elem('polyline',{points:points.map(([x,y])=>`${15+(x-left)*scale},${15+(y-top)*scale}`).join(' '),
        fill:'none',stroke:color,'stroke-width':2,'stroke-dasharray':dash}));
    }
    detail.append(fragment,html('p','muted',tr("Пунктир — было, сплошная линия — стало")));
  }
  return detail;
}

function drawImportPreview(preview){
  const body=$('import-changes');
  body.replaceChildren();
  $('import-revision').textContent=mapLabel({name:graph.name,id:activeMapId||1,personal:state.personal})+' · '+tr("Текущая ревизия {0}", preview.revision);
  const q=preview.quota;
  notice('import-quota',q?quotaText(q)+' · '+tr("Цели после замены — {0} → {1}",q.targets,q.after)+
    (q.archived?' · '+tr("Карта в архиве. При возврате добавится целей — {0}",q.map_targets):'')+
    (q.blocked?' · '+tr("Превышена квота опроса"):''):'');
  function list(title,items){
    if(!items.length)return;
    const rows=html('ul');
    for(const item of items){
      const row=html('li');
      row.append(...(Array.isArray(item)?item.filter(Boolean):[item]));
      rows.append(row);
    }
    body.append(html('h3','',title),rows);
  }
  const nodeLabel=node=>`${node.name} [${node.id}]`;
  const nodeDescription=node=>`${nodeLabel(node)} · ${node.addresses.join(', ')||tr("без адресов")}${node.enabled?'':tr(" · опрос приостановлен")}`;
  if(preview.nodes.reordered)body.append(html('p','muted',tr("Изменится порядок существующих узлов.")));
  if(preview.edges.reordered)body.append(html('p','muted',tr("Изменится порядок существующих связей.")));
  list(tr("Связи с одной исходной точкой будут показаны прямыми"),preview.single_point_edges||[]);
  list(tr("Новые узлы"),preview.nodes.added.map(node=>nodeDescription(node)+' · '+
    (node.netwatch?tr("Netwatch включён"):tr("Netwatch выключен"))));
  list(tr("Удаляемые узлы"),preview.nodes.removed.map(nodeDescription));
  list(tr("Изменения узлов"),preview.nodes.changed.map(({before,after})=>{
    const changes=[];
    if(before.name!==after.name)changes.push(tr("название: {0} → {1}", before.name, after.name));
    if(JSON.stringify(before.addresses)!==JSON.stringify(after.addresses))changes.push(
      tr("адреса: {0} → {1}", before.addresses.join(', ')||tr("нет"), after.addresses.join(', ')||tr("нет")));
    if(before.enabled!==after.enabled)changes.push(after.enabled?tr("опрос возобновится"):tr("опрос приостановится"));
    if(before.allow_offline!==after.allow_offline)changes.push(after.allow_offline?tr("недоступность допускается"):tr("недоступность учитывается"));
    if(before.netwatch!==after.netwatch)changes.push(after.netwatch?tr("Netwatch включён"):tr("Netwatch выключен"));
    if(before.site!==after.site)changes.push(tr("площадка: {0} → {1}", before.site||tr("без метки"), after.site||tr("без метки")));
    for(const target of new Set([...Object.keys(before.address_channels||{}),...Object.keys(after.address_channels||{})])){
      const from=own(before.address_channels,target),to=own(after.address_channels,target);
      if(from!==to)changes.push(`${target}: ${channelLabels[from]||tr("без метки")} → ${channelLabels[to]||tr("без метки")}`);
    }
    return [`${nodeLabel(after)} · ${changes.join(' · ')||tr("изменены свойства")}`,importFields(before,after,{
      name:tr("Название узла"),kind:tr("Тип"),x:'X',y:'Y',notes:tr("Заметки"),addresses:tr("Адреса"),
      address_comments:tr("Комментарии к адресам"),address_channels:tr("Канал"),site:tr("Площадка"),
      enabled:tr("Опрос"),allow_offline:tr("Недоступность допускается"),netwatch:'Netwatch'
    })];
  }));
  const endpoint=(name,id)=>id?`${name} [${id}]`:tr("свободный конец");
  const edgeDescription=edge=>`${endpoint(edge.from,edge.from_id)} → ${endpoint(edge.to,edge.to_id)}${edge.label?' · '+edge.label:''}`;
  list(tr("Новые связи"),preview.edges.added.map(edgeDescription));
  list(tr("Удаляемые связи"),preview.edges.removed.map(edgeDescription));
  list(tr("Изменения связей"),preview.edges.changed.map(({before,after})=>{
    const old=edgeDescription(before),next=edgeDescription(after);
    const text=old!==next?`${old} → ${next}`:next;
    const change=before.color!==after.color?tr(" · цвет: {0} → {1}", before.color, after.color):
      old===next?tr(" · изменена геометрия"):'';
    return [text+change,importFields(before,after,{label:tr("Подпись"),from_id:tr("Начало"),
      to_id:tr("Конец"),color:tr("Цвет"),points:tr("Координаты линии")},
      JSON.stringify(before.geometry)!==JSON.stringify(after.geometry))];
  }));
  const settings={interval:tr("Период опроса, с"),timeout:tr("Тайм-аут ping, с"),concurrency:tr("Одновременные проверки"),
    netwatch_recipient:tr("Почта Netwatch"),netwatch_minutes:tr("Задержка Netwatch, мин.")};
  list(tr("Настройки карты"),Object.entries(preview.settings).map(([key,{before,after}])=>`${settings[key]}: ${before} → ${after}`));
  const metadata={name:tr("Название карты"),source:tr("Источник"),import_notes:tr("Заметки об импорте")};
  list(tr("Сведения о карте"),Object.entries(preview.metadata||{}).map(([key,{before,after}])=>
    `${metadata[key]}: ${Array.isArray(before)?before.join(' · '):before||tr("нет")} → ${Array.isArray(after)?after.join(' · '):after||tr("нет")}`));
  list(tr("Адреса, которые перестанут проверяться"),preview.stopped_targets);
  const effects=preview.effects;
  if(effects){
    list(tr("Привязки адресов"),effects.bindings.filter(row=>row.rebind||row.former_nodes.length).map(row=>
      [row.target,row.former_nodes.length?row.former_nodes.join(', ')+' → '+row.node:row.node,
        row.rebind?tr("Статистика начнётся с новой привязки"):''].filter(Boolean).join(' · ')));
    list(tr("Открытые интервалы истории"),effects.history.map(row=>
      [row.node,row.target,labels[row.before]+' → '+labels[row.after]].filter(Boolean).join(' · ')));
    list(tr("Активные события Netwatch"),effects.netwatch.map(row=>
      row.node+' · '+(row.continues?tr("Объявленный обрыв продолжится"):
        row.announced?tr("Отслеживание восстановления завершится"):tr("Подтверждение обрыва начнётся заново"))));
  }
  if(!body.children.length)body.append(html('p','muted',tr("Узлы, связи и настройки карты совпадают.")));
}
$('import-button').addEventListener('click',()=>$('import-file').click());
$('import-file').addEventListener('change',async event=>{
  const file=event.target.files[0],current=graph,generation=topologyEpoch;if(!file||!current||previewing)return;
  importBusy(true);
  try{
    if(file.size>16*1024*1024)throw new Error(tr("Размер файла превышает 16 МБ"));
    const source=await file.text();
    let data;
    try{data=JSON.parse(source);}catch{throw new Error(tr("Не удалось прочитать JSON-копию карты"));}
    if(typeof data?.map==='string'&&Object.hasOwn(data,'config'))
      throw new Error(tr("Преобразуйте экспорт Friendly Pinger с помощью python -m netmap.import_friendly и --output-json."));
    if(!Array.isArray(data?.nodes)||!Array.isArray(data.edges))throw new Error(tr("Выберите JSON-копию карты"));
    const complete=['name','source','import_notes','settings'].every(key=>Object.hasOwn(data,key));
    const body=complete?source.replace(/^\uFEFF/,''):JSON.stringify({...current,...data,revision:current.revision});
    await previewImport(body,current.revision,generation);
  }catch(e){toast(e.message);}finally{event.target.value='';importBusy(false);}
});
$('import-form').addEventListener('submit',async event=>{
  event.preventDefault();
  const proposed=pendingImport,button=$('apply-import');
  if(!proposed||button.disabled||$('settings-dialog').open&&!mayDiscard($('settings-dialog')))return;
  button.disabled=true;
  if(await change(null,proposed.revision,proposed.body,{errorId:'import-error',generation:proposed.generation,form:event.currentTarget})){
    $('import-dialog').close();$('settings-dialog').close();fit();
  }else{
    button.disabled=!graph||graph.revision!==proposed.revision||topologyEpoch!==proposed.generation;
  }
});
$('import-dialog').addEventListener('close',()=>{if(!$('import-dialog').open)pendingImport=null;});
new ResizeObserver(()=>{if(autoFit&&!drag&&!touchPointers.size)fit();}).observe(svg);
const mobileLayout=matchMedia('(max-width:850px)');
function updateListToggle(){ $('toggle-list').setAttribute('aria-expanded',String(mobileLayout.matches?$('sidebar').classList.contains('open'):!$('sidebar').classList.contains('collapsed'))); }
mobileLayout.addEventListener('change',updateListToggle);updateListToggle();
viewChanged();

const previewLoader=createDialogLoader($('import-dialog'),{beforeOpen:true});
async function previewImport(body,revision,generation,loader){
  if(!graph||loader&&!loader.isCurrent())return;
  const request=previewLoader();
  const signal=loader?AbortSignal.any([loader.signal,request.signal]):request.signal;
  const preview=await api('api/map/preview?import_revision='+revision,
    {method:'POST',headers:{'Content-Type':'application/json',...topologyHeaders()},body,signal})
    .catch(error=>{if(!signal.aborted)throw error;});
  if(!graph||!request.isCurrent()||loader&&!loader.isCurrent())return;
  if(preview.revision!==graph.revision||generation!==topologyEpoch)
    throw new Error(tr("Карта изменилась. Выберите JSON-копию заново."));
  pendingImport={revision,generation,body};drawImportPreview(preview);
  $('import-error').textContent='';$('apply-import').disabled=!!(preview.unchanged||preview.quota?.blocked);
  if(!$('import-dialog').open)$('import-dialog').showModal();
}
$('topology-versions').addEventListener('toggle',async()=>{
  const panel=$('topology-versions'),status=$('topology-version-status');
  const loader=versionLoader();
  if(!panel.open)return;
  notice(status.id,'');$('topology-version-list').replaceChildren();
  try{
    const {versions}=await api('api/map/versions',{signal:loader.signal});
    if(!loader.isCurrent()||!panel.open)return;
    $('topology-version-list').replaceChildren(...versions.map(version=>{
      const button=html('button','text-button',tr("{0} · ревизия {1} · {2} МСК",version.name||tr("Карта сети"),version.revision,historyTime(version.created_at)));
      button.type='button';
      button.onclick=async()=>{
        if(previewing||!loader.isCurrent())return;
        const generation=topologyEpoch;
        importBusy(true);
        try{
          const saved=await api('api/map/versions/'+version.id,{signal:loader.signal});
          await previewImport(JSON.stringify(saved),saved.revision,generation,loader);
        }catch(error){if(loader.isCurrent())notice(status.id,error.message);}
        finally{importBusy(false);}
      };
      return button;
    }));
    if(!versions.length)notice(status.id,tr("Предыдущих версий пока нет."));
  }catch(error){if(loader.isCurrent())notice(status.id,error.message);}
});

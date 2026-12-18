'use strict';

let watchNavigation=null,watchNavigationError=false,watchIncidentApplied=false,watchIncidentRevision=null;
let watchIncidentWindow=null,watchLastLoaded=null;
const watchIncidentNodes=new Set();
const watchQuery=new URLSearchParams(window.location.search);

function readWatchNavigation(data){
  if(![1,2].includes(data?.version)||!data.identities||!data.objects)throw new Error('index version or structure');
  for(const values of Object.values(data.identities))if(!Array.isArray(values)||!values.every(value=>typeof value==='string'))throw new Error('identity structure');
  for(const rows of Object.values(data.objects)){
    if(!Array.isArray(rows)||!rows.every(row=>{
      if(typeof row?.url!=='string'||typeof row.day!=='string'||!Number.isFinite(row.start))return false;
      if(data.version===1)return Number.isFinite(row.end)&&Array.isArray(row.sources)&&row.sources.every(source=>typeof source==='string');
      return typeof row.source==='string'&&(row.end===null||(Number.isFinite(row.end)&&row.end>=row.start))
        &&Number.isFinite(row.observed_from)&&Number.isFinite(row.observed_until)&&row.observed_until>row.observed_from;
    }))throw new Error('episode structure');
  }
  return {version:data.version,identities:Object.assign(Object.create(null),data.identities),objects:Object.assign(Object.create(null),data.objects)};
}

function watchIdentity(node){
  const owners=new Set(),ambiguous=[];
  for(const target of node.addresses){
    const matches=watchNavigation?.identities?.[target.toLowerCase()]||[];
    matches.forEach(value=>owners.add(value));
    if(matches.length>1)ambiguous.push(target);
  }
  return {canonical:owners.size===1&&!ambiguous.length?[...owners][0]:null,owners:[...owners],ambiguous};
}
function watchLinks(navigation,canonical,window){
  const issues=new Map();
  for(const row of navigation.objects[canonical]||[]){
    if(!/^\/watch\/\d{4}-\d{2}-\d{2}\.html#object-[a-f0-9]{16}$/.test(row.url))continue;
    if(window){
      if(navigation.version===1)continue;
      const start=Math.max(row.observed_from,row.start),end=Math.min(row.observed_until,row.end??row.observed_until);
      const overlaps=start<end&&start<window.until&&end>window.since;
      const instant=row.start===row.end&&row.start>=row.observed_from&&row.start<row.observed_until
        &&row.start>=window.since&&row.start<window.until;
      if(!overlaps&&!instant)continue;
    }
    if(!issues.has(row.url))issues.set(row.url,{day:row.day,url:row.url,sources:new Set()});
    const {sources}=issues.get(row.url);
    for(const source of row.sources||[row.source])sources.add(source);
  }
  return [...issues.values()].map(row=>({...row,sources:[...row.sources].sort()}));
}
function drawWatchLinks(node){
  const box=$('watch-links');if(!box)return;
  function show(key,message){
    const signature=JSON.stringify([node.id,key,message]);
    if(box.dataset.signature===signature)return;
    box.dataset.signature=signature;box.replaceChildren(html('p','muted',message));
  }
  if(!watchNavigation){
    show('loading',watchNavigationError?tr("Связи watch недоступны: не удалось получить индекс сводок."):tr("Связи watch загружаются…"));
    return;
  }
  const identity=watchIdentity(node);
  if(!identity.canonical){
    show('identity',identity.owners.length?tr("Неоднозначное соответствие: ")+identity.owners.join(', '):tr("Нет подтверждённого соответствия aliases/сетевому реестру."));
    return;
  }
  if(watchIncidentWindow&&watchNavigation.version===1){
    show('old',tr("В старом индексе указаны только даты сводок. Время связанных эпизодов неизвестно."));
    return;
  }
  const rows=watchLinks(watchNavigation,identity.canonical,watchIncidentWindow);
  if(!rows.length){
    show('empty',tr("Связанных эпизодов в опубликованных сводках за выбранное окно нет. Это не подтверждение доступности."));
    return;
  }
  const signature=JSON.stringify([node.id,watchIncidentWindow,rows]);
  if(box.dataset.signature===signature)return;
  const focusedUrl=box.contains(document.activeElement)?document.activeElement.getAttribute('href'):null;
  box.dataset.signature=signature;
  const list=html('ul'),more=html('button','text-button');
  let visible=0;
  function addLinks(focus=false){
    let first=null;
    for(const row of rows.slice(visible,visible+10)){
      const item=html('li'),link=html('a','',`${row.day} · ${row.sources.join(', ')}`);
      link.href=row.url;item.append(link);list.append(item);first??=link;visible++;
    }
    more.hidden=visible>=rows.length;
    more.textContent=tr("Показать ещё ({0})",rows.length-visible);
    if(focus)first?.focus();
  }
  more.type='button';more.addEventListener('click',()=>addLinks(true));
  box.replaceChildren(list,more);addLinks();
  if(focusedUrl){
    const index=rows.findIndex(row=>row.url===focusedUrl);
    while(index>=visible)addLinks();
    if(index>=0)list.children[index].firstElementChild.focus({preventScroll:true});
  }
}
function applyWatchIncident(){
  if(!graph||!watchNavigation)return;
  const revision=JSON.stringify([serverGeneration,graph.revision]);
  if(watchIncidentRevision===revision){
    for(const id of watchIncidentNodes)nodeElements.get(id)?.group.classList.add('incident');
    return;
  }
  watchIncidentRevision=revision;
  for(const id of watchIncidentNodes)nodeElements.get(id)?.group.classList.remove('incident');
  watchIncidentNodes.clear();
  const first=!watchIncidentApplied;
  watchIncidentApplied=true;
  const wanted=[...new Set(watchQuery.getAll('canonical'))];if(!wanted.length)return;
  const since=Number(watchQuery.get('since')),until=Number(watchQuery.get('until'));
  const banner=$('incident-context');banner.hidden=false;
  if(!watchQuery.get('since')?.trim()||!watchQuery.get('until')?.trim()||!Number.isFinite(since)||!Number.isFinite(until)||since>=until||Math.max(Math.abs(since),Math.abs(until))>8.63e12||wanted.length>200){banner.textContent=tr("Ссылка инцидента содержит некорректный период или список объектов.");return;}
  const requested=new Set(wanted),nodes=[],ambiguous=[],matched=new Set();
  for(const node of graph.nodes){
    const identity=watchIdentity(node);
    if(identity.canonical&&requested.has(identity.canonical)){nodes.push(node.id);matched.add(identity.canonical);}
    else if(identity.owners.some(owner=>requested.has(owner)))ambiguous.push(node.name);
  }
  const missing=wanted.filter(name=>!matched.has(name));
  const owners=new Map(),shared=new Map(),choices=[];
  for(const node of graph.nodes)for(const ip of node.addresses){
    if(!owners.has(ip))owners.set(ip,[]);
    owners.get(ip).push(node);
  }
  for(const [ip,candidates] of owners){
    if(candidates.length>1&&watchNavigation.identities[ip]?.some(name=>requested.has(name)))
      shared.set(ip,candidates);
  }
  watchIncidentWindow={since,until};
  banner.textContent=tr("Инцидент watch · {0} → {1} МСК · узлов: {2}", historyTime(since), historyTime(until), nodes.length)
    +(missing.length?tr(" · нет однозначного узла: ")+missing.join(', '):'')+(ambiguous.length?tr(" · неоднозначные узлы: ")+ambiguous.join(', '):'');
  const open=html('button','text-button',tr("История инцидента"));
  for(const [ip,candidates] of shared){
    banner.append(html('p','',tr("Общий адрес {0}, один замер — {1}",ip,candidates.map(nodeChoice).join(', '))));
  }
  for(const id of nodes){
    const node=graph.nodes.find(item=>item.id===id);
    if(!node.addresses.some(ip=>shared.has(ip))){
      watchIncidentNodes.add(id);
      continue;
    }
    const proof=node.addresses.filter(ip=>owners.get(ip).length===1&&watchNavigation.identities[ip]?.some(name=>requested.has(name)));
    const label=html('label','check'),check=html('input');
    check.type='checkbox';check.checked=!!proof.length;
    if(check.checked)watchIncidentNodes.add(id);
    check.onchange=()=>{
      if(check.checked)watchIncidentNodes.add(id);else watchIncidentNodes.delete(id);
      nodeElements.get(id)?.group.classList.toggle('incident',check.checked);
      open.disabled=!watchIncidentNodes.size||watchIncidentNodes.size>200;
    };
    label.append(check,document.createTextNode(nodeChoice(node)+' · '+(proof.length?
      tr("Подтверждают также {0}",proof.join(', ')):tr("Только общий адрес"))));
    choices.push(label);
  }
  for(const id of watchIncidentNodes)nodeElements.get(id)?.group.classList.add('incident');
  if(choices.length)banner.append(html('p','',tr("Уточните участников перед открытием истории")),...choices);
  const unavailable=!nodes.length?tr("Нет однозначно сопоставленных узлов."):
    nodes.length>200?tr("Для истории выберите не больше 200 узлов."):'';
  open.type='button';open.disabled=!watchIncidentNodes.size||watchIncidentNodes.size>200;
  open.onclick=()=>openHistory('',null,{nodes:[...watchIncidentNodes],since,until});
  banner.append(document.createTextNode(' '),open);
  if(unavailable)banner.append(document.createTextNode(' '+unavailable));
  if(choices.length){
    if(!first&&$('history-dialog').open&&$('history-node').value===allIncidentNodes)$('history-dialog').close();
    return;
  }
  if(!first){
    historyIncidentNodes=nodes.length<=200?nodes:[];
    if($('history-dialog').open&&$('history-node').value===allIncidentNodes){
      if(historyIncidentNodes.length)loadHistory();
      else $('history-dialog').close();
    }
    return;
  }
  if(unavailable)return;
  const selectedNodes=graph.nodes.filter(node=>nodes.includes(node.id));
  autoFit=false;
  if(diagramView)view=diagramViewport(selectedNodes,[],{minWidth:400,minHeight:300});
  else{
    const xs=selectedNodes.map(node=>node.x),ys=selectedNodes.map(node=>node.y);
    view={x:Math.min(...xs)-110,y:Math.min(...ys)-100,w:Math.max(400,Math.max(...xs)-Math.min(...xs)+220),h:Math.max(300,Math.max(...ys)-Math.min(...ys)+200)};
  }
  viewChanged();
  openHistory('',null,{nodes,since,until});
}
let watchRequestPending=false,watchRetryAt=0;
async function loadWatchNavigation(){
  if(watchNavigationError&&watchLastLoaded){
    const age=historyDuration(Math.max(0,Date.now()/1000-watchLastLoaded));
    notice('watch-index-status',tr("Не удалось обновить индекс Watch. Последняя загрузка — {0} МСК ({1} назад).",
      historyTime(watchLastLoaded),age));
  }
  if(watchRequestPending||performance.now()<watchRetryAt)return;
  watchRequestPending=true;
  try{
    const response=await fetch(state?.account?mapEndpoint('api/watch'):'../watch/navigation.json',
      {signal:AbortSignal.timeout(8000),cache:'no-store'});
    if(response.status===404&&!state?.account&&!watchLastLoaded&&!watchQuery.has('canonical')){
      $('watch-section').hidden=true;watchRetryAt=Infinity;return;
    }
    if(!response.ok)throw new Error('index unavailable');
    const next=readWatchNavigation(await response.json());
    if(JSON.stringify(next)!==JSON.stringify(watchNavigation)){
      watchNavigation=next;
      watchIncidentRevision=null;
    }
    watchRetryAt=performance.now()+60000;
    watchNavigationError=false;watchLastLoaded=Date.now()/1000;
    notice('watch-index-status');
  }catch{
    watchNavigationError=true;watchRetryAt=performance.now()+5000;
    if(watchLastLoaded)notice('watch-index-status',tr("Не удалось обновить индекс Watch. Последняя загрузка — {0} МСК ({1} назад).",
      historyTime(watchLastLoaded),historyDuration(Math.max(0,Date.now()/1000-watchLastLoaded))));
    if(!watchNavigation&&watchQuery.has('canonical')){
      $('incident-context').hidden=false;
      $('incident-context').textContent=tr("Не удалось сопоставить объекты инцидента: индекс watch недоступен.");
    }
  }finally{watchRequestPending=false;}
  if(watchNavigation)applyWatchIncident();
  const node=graph?.nodes.find(node=>node.id===selected);
  if(node)drawWatchLinks(node);
}

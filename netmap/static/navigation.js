'use strict';

let watchNavigation=null,watchNavigationError=false,watchIncidentApplied=false,watchIncidentRevision=null;
let watchIncidentWindow=null,watchLastLoaded=null;
const watchIncidentNodes=new Set();
const watchQuery=new URLSearchParams(window.location.search);

function resetWatchNavigation(){
  watchRequest?.abort();watchRequest=null;watchRetryAt=0;
  if(watchNavigation)webCore('watch-clear');
  watchNavigation=null;watchNavigationError=false;watchLastLoaded=null;
  watchIncidentRevision=null;watchIncidentApplied=false;watchIncidentWindow=null;
  for(const id of watchIncidentNodes)nodeElements.get(id)?.group.classList.remove('incident');
  watchIncidentNodes.clear();
  const box=$('watch-links');
  box.replaceChildren();delete box.dataset.signature;
  notice('watch-index-status');notice('incident-context');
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
  const {canonical,owners,rows}=webCore('watch-links',{addresses:node.addresses,window:watchIncidentWindow});
  if(!canonical){
    show('identity',owners.length?tr("Неоднозначное соответствие: ")+owners.join(', '):tr("Нет подтверждённого соответствия aliases/сетевому реестру."));
    return;
  }
  if(watchIncidentWindow&&watchNavigation.version===1){
    show('old',tr("В старом индексе указаны только даты сводок. Время связанных эпизодов неизвестно."));
    return;
  }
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
  if(!watchQuery.has('canonical'))return;
  const banner=$('incident-context');banner.hidden=false;
  const time=key=>Number(watchQuery.get(key)?.trim()||NaN);
  const incident=webCore('watch-incident',{nodes:graph.nodes.map(node=>node.addresses),
    wanted:watchQuery.getAll('canonical'),since:time('since'),until:time('until')});
  if(!incident){banner.textContent=tr("Ссылка инцидента содержит некорректный период или список объектов.");return;}
  const {since,until,participants,missing,shared}=incident;
  const ambiguous=incident.ambiguous.map(index=>graph.nodes[index].name),choices=[];
  const selectedNodes=participants.map(({index})=>graph.nodes[index]),nodes=selectedNodes.map(node=>node.id);
  watchIncidentWindow={since,until};
  banner.textContent=tr("Инцидент watch · {0} → {1} МСК · узлов: {2}", historyTime(since), historyTime(until), nodes.length)
    +(missing.length?tr(" · нет однозначного узла: ")+missing.join(', '):'')+(ambiguous.length?tr(" · неоднозначные узлы: ")+ambiguous.join(', '):'');
  const open=html('button','text-button',tr("История инцидента"));
  for(const [ip,candidates] of shared){
    banner.append(html('p','',tr("Общий адрес {0}, один замер — {1}",ip,candidates.map(index=>nodeChoice(graph.nodes[index])).join(', '))));
  }
  for(const {index,proof} of participants){
    const node=graph.nodes[index],id=node.id;
    if(proof===null){
      watchIncidentNodes.add(id);
      continue;
    }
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
  autoFit=false;
  if(diagramView)view=diagramViewport(selectedNodes,[],{minWidth:400,minHeight:300});
  else view=classicFocus(selectedNodes,true);
  viewChanged();
  openHistory('',null,{nodes,since,until});
}
let watchRequest=null,watchRetryAt=0;
async function loadWatchNavigation(){
  if(watchNavigationError&&watchLastLoaded){
    const age=historyDuration(Math.max(0,Date.now()/1000-watchLastLoaded));
    notice('watch-index-status',tr("Не удалось обновить индекс Watch. Последняя загрузка — {0} МСК ({1} назад).",
      historyTime(watchLastLoaded),age));
  }
  if(watchRequest||performance.now()<watchRetryAt)return;
  const request=watchRequest=new AbortController();
  try{
    const response=await fetch(state?.account?mapEndpoint('api/watch'):'../watch/navigation.json',
      {signal:AbortSignal.any([request.signal,AbortSignal.timeout(8000)]),cache:'no-store'});
    if(request.signal.aborted)return;
    if(response.status===404&&!state?.account&&!watchLastLoaded&&!watchQuery.has('canonical')){
      $('watch-section').hidden=true;watchRetryAt=Infinity;return;
    }
    if(!response.ok)throw new Error('index unavailable');
    const data=await response.arrayBuffer();
    if(request.signal.aborted)return;
    const next=webCore('watch-load',data);
    if(next.changed){
      watchNavigation=next;
      watchIncidentRevision=null;
    }
    watchRetryAt=performance.now()+60000;
    watchNavigationError=false;watchLastLoaded=Date.now()/1000;
    notice('watch-index-status');
  }catch{
    if(request.signal.aborted)return;
    watchNavigationError=true;watchRetryAt=performance.now()+5000;
    if(watchLastLoaded)notice('watch-index-status',tr("Не удалось обновить индекс Watch. Последняя загрузка — {0} МСК ({1} назад).",
      historyTime(watchLastLoaded),historyDuration(Math.max(0,Date.now()/1000-watchLastLoaded))));
    if(!watchNavigation&&watchQuery.has('canonical')){
      $('incident-context').hidden=false;
      $('incident-context').textContent=tr("Не удалось сопоставить объекты инцидента: индекс watch недоступен.");
    }
  }finally{if(watchRequest===request)watchRequest=null;}
  if(watchNavigation)applyWatchIncident();
  const node=graph?.nodes.find(node=>node.id===selected);
  if(node)drawWatchLinks(node);
}

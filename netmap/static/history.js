'use strict';

let historyItems=[],historyCursor=null,historyWindow=null,historyRequest=0,historyBusy=false,historyPage=null;
let historyIncidentNodes=[];
let historySearch=0,searchPage=null,historyStatus=null,historyDisplay=null;
let historyContext=0,maintenanceRequest=0,historyExactWindow=null;
const allIncidentNodes=':incident';
const historyDate=new Intl.DateTimeFormat(uiLocale,{timeZone:'Europe/Moscow',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'});
function historyTime(ts){return historyDate.format(new Date(ts*1000));}
function historyDuration(seconds){
  let s=Math.max(0,Math.floor(seconds));const days=Math.floor(s/86400);s%=86400;const hours=Math.floor(s/3600);s%=3600;const minutes=Math.floor(s/60);s%=60;
  return [days?tr("{0} д", days):'',hours?tr("{0} ч", hours):'',minutes?tr("{0} мин", minutes):'',s||(!days&&!hours&&!minutes)?tr("{0} с", s):''].filter(Boolean).join(' ');
}
function moscowInput(ts,seconds=false){return new Date((ts+10800)*1000).toISOString().slice(0,seconds?19:16);}
function historyPeriod(){
  if($('history-period').value==='custom')return;
  const end=state?.server_time??Date.now()/1000;
  historyExactWindow={since:end-Number($('history-period').value),until:end};
  $('history-from').value=moscowInput(historyExactWindow.since,true);
  $('history-until').value=moscowInput(end,true);
}
function historyTargets(selectedTarget=''){
  const node=graph?.nodes.find(n=>n.id===$('history-node').value);
  $('history-target').replaceChildren(new Option(tr("Все адреса и имена"),''),...(node?.addresses||[]).map(a=>new Option(a,a)));
  if(selectedTarget&&!node?.addresses.includes(selectedTarget))$('history-target').add(new Option(selectedTarget,selectedTarget));
  $('history-target').value=selectedTarget;
  $('history-target-field').hidden=$('history-level').value==='node';
}
function openHistory(nodeId='',target=null,context=null){
  if(!graph)return;
  historySearch++;
  historyIncidentNodes=context?.nodes||[];
  historyStatus=context?.status??null;
  historyDisplay=null;
  $('maintenance-panel').open=false;
  $('history-site-results').hidden=true;
  $('history-share-row').hidden=true;
  $('history-node').replaceChildren(new Option(tr("Все узлы"),''),...graph.nodes.map(n=>new Option(nodeChoice(n),n.id)));
  $('history-node').value=nodeId||'';$('history-level').value=nodeId&&!target?'node':'address';$('history-problems').checked=target===null;
  $('history-period').value=target?'3600':'86400';historyTargets(target||'');historyPeriod();
  if(context){
    historyExactWindow={since:context.since,until:context.until};
    $('history-period').value='custom';$('history-from').value=moscowInput(context.since,true);$('history-until').value=moscowInput(context.until,true);
    if(historyIncidentNodes.length){
      const members=historyIncidentNodes.map(id=>{
        const node=graph.nodes.find(item=>item.id===id);
        return node?nodeChoice(node):id+tr(" (в истории)");
      });
      $('history-node').add(new Option(tr("Все узлы инцидента")+' · '+members.join(', '),allIncidentNodes));$('history-node').value=allIncidentNodes;
    }else if(nodeId){
      if(!$('history-node').value)$('history-node').add(new Option(nodeId+tr(" (в истории)"),nodeId));
      $('history-node').value=nodeId;
    }
    $('history-level').value=context.level??'address';historyTargets(target||'');
    $('history-problems').checked=!!context.problems;
  }
  $('history-search-form').reset();$('history-search-results').replaceChildren();$('history-search-more').hidden=true;
  notice('history-search-status');
  if(!$('history-dialog').open)$('history-dialog').showModal();loadHistory();
}
function drawHistory(){
  const headers=[tr("Узел"),tr("IP / имя"),tr("Состояние"),tr("Начало, МСК"),tr("Конец, МСК"),tr("Полная длительность")];
  const rows=historyItems.map(item=>{
    const row=html('tr');row.id=`history-event-${item.id}`;row.tabIndex=-1;
    const cells=[item.node_name,item.target||tr("Узел целиком"),'',historyTime(item.started_at),item.ongoing?tr("Продолжается"):historyTime(item.ended_at),historyDuration(item.duration)];
    cells.forEach((value,i)=>{
      const td=html('td','',value);td.dataset.label=headers[i];
      if(i===2){const badge=html('span','history-state');badge.append(html('i',`dot ${item.status}`),document.createTextNode(labels[item.status]||item.status));td.append(badge);}
      if(i===3&&item.initial)td.append(html('small','',['down','partial'].includes(item.status)?tr("с первого замера; начало фактического обрыва неизвестно"):tr("с первого замера")));
      if(i===4&&(item.stale||item.next_status==='gap'))td.append(html('small','',tr("последний замер перед пропуском измерений")));
      if(i===2&&item.detail)td.append(html('small','',serverMessage(item.detail)));
      if(i===2)for(const change of item.detail_changes||[])td.append(html('small','',`${historyTime(change.observed_at)} · ${serverMessage(change.detail)||tr("Без дополнительных сведений")}`));
      row.append(td);
    });return row;
  });
  $('history-rows').replaceChildren(...rows);$('history-more').hidden=!historyCursor;
  $('history-empty').hidden=rows.length>0;
  $('history-empty').textContent=$('history-problems').checked?tr("Обрывов, ошибок и пропусков за выбранный период не найдено."):tr("Записей за выбранный период нет.");
  drawHistoryTimeline();
}
function drawHistoryTimeline(){
  const timeline=$('history-timeline');
  const oneEntity=!!$('history-node').value&&$('history-node').value!==allIncidentNodes&&($('history-level').value==='node'||!!$('history-target').value);
  timeline.toggleAttribute('hidden',!oneEntity||!historyWindow);timeline.replaceChildren();if(timeline.hasAttribute('hidden'))return;
  const [start,until]=historyWindow,end=Math.min(until,historyDisplay?.server_time??until);
  if(end<=start){timeline.setAttribute('hidden','');return;}
  const items=historyDisplay?.timeline?.map(([display_start,display_end,status,id])=>
    ({display_start,display_end,status,id,display_duration:display_end-display_start}))??historyItems;
  for(const item of [...items].reverse()){
    const left=item.display_start,right=item.display_end;if(right<left)continue;
    const rect=elem('rect',{x:1000*(left-start)/(end-start),y:0,width:Math.max(.7,1000*(right-left)/(end-start)),height:42,fill:colors[item.status]||colors.unknown,tabindex:0,role:'button','aria-label':`${labels[item.status]}, ${historyTime(left)}`});
    rect.append(elem('title',{},tr("{0}\n{1} — {2}\nВ выбранном окне: {3}", labels[item.status], historyTime(left), historyTime(right), historyDuration(item.display_duration))));
    const focus=()=>{const row=$(`history-event-${item.id}`);row?.scrollIntoView({block:'nearest'});row?.focus({preventScroll:true});};
    rect.addEventListener('click',focus);rect.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();focus();}});timeline.append(rect);
  }
  for(const [left,right] of historyDisplay?.work_spans||[]){
    if(left>=right)continue;
    const rect=elem('rect',{x:1000*(left-start)/(end-start),y:34,
      width:Math.max(.7,1000*(right-left)/(end-start)),height:8,fill:'var(--focus)',tabindex:0,
      'aria-label':tr("Плановые работы")});
    rect.append(elem('title',{},historyTime(left)+' → '+historyTime(right)));timeline.append(rect);
  }
}
async function loadHistory(more=false){
  if(more&&(historyBusy||!historyCursor||!historyPage))return;
  const version=++historyRequest;historyBusy=true;$('history-more').disabled=true;
  try{
    if(!more){
      historyContext++;
      historyItems=[];historyCursor=null;historyWindow=null;historyPage=null;historyDisplay=null;
      $('history-clear-status').hidden=!historyStatus;
      if(historyStatus)$('history-clear-status').textContent=tr('Фильтр: {0} · Сбросить',labels[historyStatus]);
      for(const id of ['history-site-results','history-coverage','maintenance-items','maintenance-upcoming'])$(id).replaceChildren();
      $('history-site-results').hidden=true;$('maintenance-form').hidden=true;
      notice('maintenance-status');
      for(const id of ['history-download','history-share','history-share-row','history-sites'])$(id).hidden=true;
      drawHistory();$('history-empty').hidden=true;
    }
    let query;
    if(more){
      query=new URLSearchParams(historyPage);
      query.set('cursor',historyCursor);
    }else{
      const since=historyExactWindow?.since??Date.parse($('history-from').value+'+03:00')/1000;
      const until=historyExactWindow?.until??Date.parse($('history-until').value+'+03:00')/1000;
      if(!Number.isFinite(since)||!Number.isFinite(until)||since>=until)throw new Error(tr("Укажите корректный период истории"));
      query=new URLSearchParams({since:String(since),until:String(until),level:$('history-level').value,problems:String($('history-problems').checked)});
      if($('history-node').value===allIncidentNodes)for(const id of historyIncidentNodes)query.append('node_ids',id);
      else if($('history-node').value)query.set('node_id',$('history-node').value);
      if($('history-level').value==='address'&&$('history-target').value)query.set('target',$('history-target').value);
      if(historyStatus)query.set('status',historyStatus);
    }
    $('history-summary').textContent=tr("Загрузка истории…");
    const data=await api('api/history?'+query);
    if(version!==historyRequest||!$('history-dialog').open)return;
    if(!more){
      historyPage=query.toString();
      const download=new URLSearchParams(query);download.set('download','true');
      $('history-download').href=mapEndpoint('api/history?'+download);$('history-download').hidden=false;
      $('history-share').hidden=false;
      $('history-sites').hidden=false;
    }
    if(!more){historyDisplay=data;drawHistoryCoverage(data.summary);}
    historyItems=more?[...historyItems,...data.items]:data.items;historyCursor=data.next_cursor;
    historyWindow=[Number(query.get('since')),Number(query.get('until'))];
    $('history-summary').textContent=data.recorded_since===null?tr("История начнётся после первой проверки новым сборщиком."):tr("История ведётся с {0} МСК · показано событий: {1}{2}", historyTime(data.recorded_since), historyItems.length, historyCursor?tr(" · есть ещё"):'');
    for(const item of data.items){
      if(!Array.from($('history-node').options).some(o=>o.value===item.node_id))$('history-node').add(new Option(item.node_name+tr(" (в истории)"),item.node_id));
      if(item.target&&item.node_id===$('history-node').value&&!Array.from($('history-target').options).some(o=>o.value===item.target))$('history-target').add(new Option(item.target+tr(" (в истории)"),item.target));
    }
    drawHistory();
    if(!more)loadMaintenance();
  }catch(error){if(version===historyRequest){$('history-summary').textContent=tr("Не удалось получить историю: ")+error.message;}}
  finally{if(version===historyRequest){historyBusy=false;$('history-more').disabled=false;}}
}

function drawHistoryCoverage(summary){
  const box=$('history-coverage');
  if(!summary)return;
  if(!summary.duration){box.textContent=tr("Этот период ещё не наступил");return;}
  const percent=new Intl.NumberFormat(uiLocale,{style:'percent',maximumFractionDigits:1}).format(summary.observed/summary.duration);
  const title=html('strong','',tr("Наблюдалось {0} из {1} ({2})",historyDuration(summary.observed),historyDuration(summary.duration),percent));
  const parts=['up','down','partial','error','paused','gap','unknown','unmonitored','stale'].filter(state=>summary.states[state])
    .map(state=>labels[state]+' · '+historyDuration(summary.states[state]));
  const covered=Object.values(summary.states).reduce((sum,time)=>sum+time,0);
  if(covered<summary.duration)parts.push(tr("Вне интервалов наблюдения — {0}",historyDuration(summary.duration-covered)));
  if(summary.maintenance){
    const during=Object.entries(summary.states_during_maintenance).filter(([,time])=>time>0)
      .map(([state,time])=>labels[state]+' '+historyDuration(time));
    parts.push(tr("Плановые работы — {0}",historyDuration(summary.maintenance))+(during.length?' ('+during.join(', ')+')':''));
  }
  box.replaceChildren(title,html('p','muted',parts.join(' · ')));
  if(historyDisplay.legacy_site)box.append(html('p','muted',tr("Для старых работ использован текущий состав площадки")));
}

async function searchHistory(more=false){
  if(more&&!searchPage?.cursor)return;
  const version=++historySearch,results=$('history-search-results'),next=$('history-search-more');
  const query=new URLSearchParams({q:more?searchPage.query:$('history-search').value.trim()});
  if(more)query.set('cursor',searchPage.cursor);
  else{results.replaceChildren();searchPage=null;next.hidden=true;}
  next.disabled=true;notice('history-search-status',tr("Загрузка истории…"));
  try{
    const {items,server_time,next_cursor}=await api('api/history/objects?'+query);
    if(version!==historySearch||!$('history-dialog').open)return;
    notice('history-search-status',items.length?'':tr("Записей не найдено"));
    searchPage={query:query.get('q'),cursor:next_cursor};next.hidden=!next_cursor;
    results.append(...items.map(item=>{
      const button=html('button','text-button',[item.node_name,item.target,historyTime(item.started_at)].filter(Boolean).join(' · '));
      button.type='button';
      button.addEventListener('click',()=>{
        historyStatus=null;historyExactWindow=null;
        const node=$('history-node');
        if(!Array.from(node.options).some(option=>option.value===item.node_id))node.add(new Option(item.node_name,item.node_id));
        node.value=item.node_id;
        $('history-level').value=item.target?'address':'node';
        historyTargets(item.target);
        $('history-problems').checked=false;
        $('history-period').value='custom';
        $('history-from').value=moscowInput(Math.floor(item.started_at)-1,true);
        $('history-until').value=moscowInput(Math.ceil(item.ended_at??server_time)+1,true);
        loadHistory();$('history-summary').focus();
      });
      return button;
    }));
  }catch(error){if(version===historySearch)notice('history-search-status',error.message);}
  finally{if(version===historySearch)next.disabled=false;}
}
$('history-search-form').addEventListener('submit',event=>{event.preventDefault();searchHistory();});
$('history-search-more').addEventListener('click',()=>searchHistory(true));
$('history-button').addEventListener('click',()=>openHistory());
$('node-history').addEventListener('click',()=>openHistory(selected));
$('history-filters').addEventListener('submit',event=>{event.preventDefault();historyPeriod();loadHistory();});
$('history-node').addEventListener('change',()=>{historyStatus=null;historyTargets();loadHistory();});
$('history-level').addEventListener('change',()=>{historyStatus=null;historyTargets();loadHistory();});
$('history-target').addEventListener('change',()=>{historyStatus=null;$('history-problems').checked=false;loadHistory();});
$('history-period').addEventListener('change',()=>{historyStatus=null;historyExactWindow=null;historyPeriod();loadHistory();});
$('history-problems').addEventListener('change',()=>{historyStatus=null;loadHistory();});
$('history-clear-status').onclick=()=>{historyStatus=null;loadHistory();};
for(const id of ['history-from','history-until'])$(id).addEventListener('input',()=>{
  historyStatus=null;historyExactWindow=null;$('history-period').value='custom';
  historyRequest++;historyContext++;historyWindow=historyPage=historyCursor=null;historyBusy=false;
  for(const action of ['history-more','history-download','history-share','history-share-row','history-sites',
      'history-site-results','history-clear-status','maintenance-form'])$(action).hidden=true;
  $('history-summary').textContent=tr("Период изменён. Нажмите «Показать», чтобы обновить результаты.");
  for(const area of ['history-coverage','history-rows','maintenance-items','maintenance-upcoming'])$(area).replaceChildren();
  $('history-empty').hidden=true;drawHistoryTimeline();
});
$('history-more').addEventListener('click',()=>loadHistory(true));
$('history-dialog').addEventListener('close',event=>{
  // The queued close event can arrive after a new history view has already opened.
  if(event.currentTarget.open)return;
  historyRequest++;historyContext++;historySearch++;historyBusy=false;
});

function shareURL(query){
  const url=new URL(location.pathname,location.href);
  if(activeMapId)url.searchParams.set('map',activeMapId);
  for(const [key,value] of query)url.searchParams.append(key,value);
  return url.href;
}
async function copyLink(link){
  try{await navigator.clipboard.writeText(link);toast(tr("Ссылка скопирована"));}
  catch{window.prompt(tr("Скопируйте ссылку"),link);}
}
$('history-share').addEventListener('click',()=>{
  const data=new URLSearchParams(historyPage);
  data.set('history','1');
  $('history-share-url').value=shareURL(data);
  $('history-share-row').hidden=false;$('history-share-url').focus();$('history-share-url').select();
});
$('copy-history-link').addEventListener('click',()=>copyLink($('history-share-url').value));
$('node-share').addEventListener('click',()=>copyLink(shareURL([['node_id',selected]])));

let sharedLinkOpened=false;
function openSharedLink(){
  if(sharedLinkOpened||!graph)return;
  sharedLinkOpened=true;
  const query=new URLSearchParams(location.search),node=query.get('node_id')||'';
  if(node&&!/^[a-zA-Z0-9_-]{1,100}$/.test(node))return;
  if(query.get('history')==='1'){
    const since=Number(query.get('since')),until=Number(query.get('until'));
    if(!Number.isFinite(since)||!Number.isFinite(until)||since>=until||Math.max(Math.abs(since),Math.abs(until))>8.63e12)return;
    const level=query.get('level')==='node'?'node':'address';
    const status=['down','error','gap'].includes(query.get('status'))?query.get('status'):null;
    const nodes=[...new Set(query.getAll('node_ids'))];
    if(nodes.length>200||nodes.some(id=>!/^[-a-zA-Z0-9_]{1,100}$/.test(id)))return;
    openHistory(node,level==='address'?query.get('target'):null,{since,until,level,status,nodes,problems:query.get('problems')==='true'});
  }else if(node){
    const found=graph.nodes.find(item=>item.id===node);
    if(found){selectNode(node);focusMapNodes([found]);if(mobileLayout.matches){detailsOpen=true;drawDetails();}}
    else{
      const until=Math.ceil(state.server_time)+1,since=Math.min(until-86400,state.history_since??Infinity);
      openHistory(node,null,{since,until,level:'node'});
    }
  }
}

$('history-sites').addEventListener('click',async()=>{
  if(!historyWindow)return;
  const context=historyContext, [since,until]=historyWindow, result=$('history-site-results');
  result.hidden=false;result.textContent=tr("Загрузка истории…");
  try{
    const {items}=await api('api/history/sites?'+new URLSearchParams({since,until}));
    if(context!==historyContext||!$('history-dialog').open)return;
    result.replaceChildren(...items.map(group=>{
      const details=html('details');
      const nodes=new Set(group.members.map(item=>item.node_id));
      details.append(html('summary','',[group.site,labels[group.status],tr("{0} узлов",nodes.size),
        tr("Границы группы {0} — {1}",historyTime(group.since),historyTime(group.until)),
        tr("Одновременно два и более — {0}, максимум узлов — {1}",historyDuration(group.overlap_seconds),group.peak_nodes)].join(' · ')));
      for(const member of group.members){
        const button=html('button','text-button',member.node_name+' · '+historyTime(member.display_start)+' → '+historyTime(member.display_end));
        button.onclick=()=>openHistory(member.node_id,null,{since:Math.floor(member.display_start)-1,
          until:Math.ceil(member.display_end)+1,level:'node',status:group.status});
        details.append(button);
      }
      return details;
    }));
    if(!items.length)result.textContent=tr("Совпадений за выбранный период не найдено");
  }catch(error){if(context===historyContext)result.textContent=error.message;}
});

let workContext=null;
function workButton(){
  const form=$('maintenance-form'), option=$('maintenance-target').selectedOptions[0];
  form.querySelector('button').textContent=$('maintenance-mail').checked&&option
    ?tr("Добавить работы и приостановить письма для {0}",option.textContent):tr("Добавить окно работ");
}
$('maintenance-form').addEventListener('change',workButton);

async function loadMaintenance(refreshCoverage=false,savedId=null){
  if(!historyWindow)return;
  const context=historyContext,request=++maintenanceRequest,[since,until]=historyWindow;
  const isCurrent=()=>$('history-dialog').open&&context===historyContext&&request===maintenanceRequest;
  const form=$('maintenance-form'),target=$('maintenance-target');
  const current=graph.nodes.find(node=>node.id===$('history-node').value);
  const suggested=current?'node:'+current.id:'';
  let selection=target.value;
  if(workContext!==suggested){
    const dirty=['maintenance-from','maintenance-until','maintenance-reason'].some(id=>$(id).value)||$('maintenance-mail').checked;
    if(!dirty||!selection||selection===suggested||!confirm(tr("Продолжить черновик для {0}? При отмене начнётся новый для {1}.",
      target.selectedOptions[0].textContent,current?nodeChoice(current):tr("другого объекта")))){
      if(selection!==suggested)form.reset();
      selection=suggested;
    }
    workContext=suggested;
  }
  form.hidden=true;$('maintenance-mail-row').hidden=!!state?.account&&!state.netwatch_settings;
  target.replaceChildren(new Option(tr("Выберите узел или площадку"),''),
    ...siteNames().map(site=>new Option(tr("Площадка")+' · '+site,'site:'+site)),
    ...graph.nodes.map(node=>new Option(tr("Узел")+' · '+nodeChoice(node),'node:'+node.id)));
  if(selection&&Array.from(target.options).some(option=>option.value===selection))target.value=selection;
  workButton();
  try{
    const [{items},coverage]=await Promise.all([
      api('api/maintenance?'+new URLSearchParams({since,until,upcoming:true})),
      refreshCoverage&&historyDisplay?.summary?api('api/history?'+historyPage):null
    ]);
    if(!isCurrent())return;
    form.hidden=!canEditMap();
    if(coverage){historyDisplay=coverage;drawHistoryCoverage(coverage.summary);drawHistoryTimeline();}
    const future=$('maintenance-upcoming'),list=$('maintenance-items');
    future.replaceChildren();list.replaceChildren();
    for(const window of items){
      const row=html('div','access-row');
      const node=graph.nodes.find(item=>item.id===window.node_id);
      row.append(html('strong','',node?nodeChoice(node):window.node_name||window.node_id||window.site),
        html('p','muted',historyTime(window.since)+' → '+historyTime(window.until)+' · '+window.reason));
      if(window.since>=until||window.until<=since)row.append(html('span','muted',tr("Вне выбранного периода")));
      if(window.suppress_mail)row.append(html('p','muted',tr("Новые уведомления Netwatch приостановлены")));
      if(canEditMap()&&!$('maintenance-mail-row').hidden){
        const toggle=html('button','text-button',window.suppress_mail?tr("Возобновить уведомления"):tr("Приостановить уведомления"));
        toggle.onclick=async()=>{
          if(!isCurrent())return;
          try{await api('api/maintenance/'+window.id+'/mail',jsonOptions('PUT',{suppress_mail:!window.suppress_mail,version:window.version}));if(isCurrent())await loadMaintenance();}
          catch(error){if(isCurrent()){notice('maintenance-status',error.message);if(error.status===409)await loadMaintenance();}}
        };
        row.append(toggle);
      }
      if(canEditMap()&&(!window.suppress_mail||!$('maintenance-mail-row').hidden)){
        const remove=html('button','text-button',tr("Удалить окно работ"));
        remove.onclick=async()=>{
          if(!isCurrent()||!confirm(tr("Удалить это окно плановых работ?")))return;
          try{await api('api/maintenance/'+window.id+'?'+new URLSearchParams({version:window.version}),{method:'DELETE'});if(isCurrent())await loadMaintenance(true);}
          catch(error){if(isCurrent()){notice('maintenance-status',error.message);if(error.status===409)await loadMaintenance();}}
        };
        row.append(remove);
      }
      if(window.since>=historyDisplay.server_time){
        if(!future.children.length)future.append(html('h4','',tr("Предстоящие работы")));
        future.append(row);
      }else list.append(row);
      if(window.id===savedId){row.tabIndex=-1;row.focus();row.scrollIntoView({block:'nearest'});}
    }
  }catch(error){if(isCurrent())notice('maintenance-status',error.message);}
}
bindMaintenanceForm();
function bindMaintenanceForm(){
  $('maintenance-form').addEventListener('submit',async event=>{
    event.preventDefault();
    const [kind,...value]=$('maintenance-target').value.split(':');
    const body={since:Date.parse($('maintenance-from').value+'+03:00')/1000,
      until:Date.parse($('maintenance-until').value+'+03:00')/1000,
      reason:$('maintenance-reason').value,suppress_mail:!$('maintenance-mail-row').hidden&&$('maintenance-mail').checked};
    body[kind==='node'?'node_id':'site']=value.join(':');
    const context=historyContext,button=event.currentTarget.querySelector('button');button.disabled=true;
    try{
      const {id}=await api('api/maintenance',jsonOptions('POST',body));
      if(context!==historyContext)return;
      event.target.reset();workContext=null;notice('maintenance-status',tr("Окно работ сохранено"));await loadMaintenance(true,id);
    }catch(error){if(context===historyContext)notice('maintenance-status',error.message);}
    finally{button.disabled=false;}
  });
}

'use strict';

const requestedMap = new URLSearchParams(location.search).get('map');
let activeMapId = /^[1-9]\d*$/.test(requestedMap)&&Number.isSafeInteger(Number(requestedMap)) && Number(requestedMap)>0 ? Number(requestedMap) : null;
const mapAPIs = /^api\/(state|history(?:\/(?:objects|sites))?|statistics(?:\/compare)?|map(?:\/(?:addresses|preview|target-check|versions(?:\/\d+)?))?|maintenance(?:\/\d+(?:\/mail)?)?|poll|diagnostics|export(?:\/diagram)?|watch)(?:\?|$)/;

function mapEndpoint(path){
  if(!activeMapId||!mapAPIs.test(path))return path;
  return `${path}${path.includes('?')?'&':'?'}map_id=${activeMapId}`;
}

function canEditMap(){return !state?.account||state.access==='edit';}
function mapLabel(map){
  return [map.name,map.personal?tr("личная"):tr("общая"),'№ '+map.id].join(' · ');
}
function mapLink(map){
  const button=html('button','text-button',mapLabel(map));
  button.onclick=()=>{
    if($('settings-dialog').open){
      if(!mayDiscard($('settings-dialog')))return;
      $('settings-dialog').close();
    }
    openMap(map.id);
  };
  return button;
}
function quotaText(q,free=webCore('quota',q)){
  return tr("Личные карты — {0} из {1}, свободно {2}. Цели — {3} из {4}, свободно {5}.",
    q.maps,q.map_limit,free.maps,q.targets,q.target_limit,free.targets);
}

function openMap(id,replace=false){
  const url=new URL(location.pathname,location.href);
  if(id!==null)url.searchParams.set('map',id);
  if(replace)location.replace(url);
  else location.assign(url);
}

function applyAccountState(data){
  document.querySelector(".brand").href=data.map_id?`?map=${data.map_id}`:"./";
  const account=data.account;
  if(!account)return;
  if(data.map_id!==activeMapId||(!data.watch_navigation&&!$('watch-section').hidden))resetWatchNavigation();
  if(state?.account&&!data.graph)clearDrafts(account.username);
  activeMapId=data.map_id;
  $('maps-button').hidden=false;
  const mapName=data.graph?mapLabel({name:data.graph.name,personal:data.personal,id:data.map_id}):tr('Карты');
  $('maps-button').textContent=$('maps-button').title=mapName;
  $('maps-button').setAttribute('aria-label',tr('Карты · {0}',mapName));
  $('account-username').textContent=account.username;
  $('settings-account-tab').hidden=false;
  $('settings-users-tab').hidden=$('settings-groups-tab').hidden=!account.admin;
  $('access-button').hidden=!(account.admin&&data.graph&&!data.personal);
  $('no-maps').hidden=!!data.graph;
  $('settings-map-tab').disabled=!data.graph||!canEditMap();
  $('watch-section').hidden=!data.watch_navigation;
  if(!data.watch_navigation&&watchQuery.has('canonical'))
    notice('incident-context',tr("Не удалось сопоставить объекты инцидента: индекс watch недоступен."));
  $('detail-netwatch').hidden=data.map_id!==1;
  if(data.monitoring_paused||requestedRound!==null||pollPending)$('poll-now').disabled=true;
  else if($('poll-now').textContent===tr("Опросить сейчас"))$('poll-now').disabled=false;
  document.body.classList.toggle('map-unavailable',!data.graph);
  document.body.classList.toggle('map-readonly',!canEditMap());
  $('map-export').href=$('import-export').href=mapEndpoint('api/export');
  for(const field of document.querySelectorAll('[data-netwatch-settings]'))field.hidden=!data.netwatch_settings;
  if(!canEditMap()){
    if(editLayout)setEditLayout(false);
    $('edit-tools').hidden=true;$('edit-tools-toggle').setAttribute('aria-expanded','false');
    for(const id of ['node-dialog','edge-dialog','import-dialog','diagnostic-dialog']){
      if($(id).open)$(id).close();
    }
    if($('settings-dialog').open&&!$('settings-form').hidden)showSettingsSection('appearance');
  }
}

$('unavailable-map').oncancel=event=>event.preventDefault();
$('choose-map').onclick=async event=>{
  const button=event.currentTarget;
  if(button.disabled)return;
  button.disabled=true;
  try{
    const {maps}=await api('api/maps');
    const options=maps.map(mapLink);
    if(!options.length){
      const home=html('button','',tr("Карты"));home.onclick=()=>openMap(null);options.push(home);
    }
    button.replaceWith(...options);
  }catch(error){
    if(!state?.account||[401,404].includes(error.status))openMap(null);
    else{button.textContent=error.message;button.disabled=false;}
  }
};
function handleSessionError(error){
  if(error.status===404&&error.code==='map-unavailable'&&activeMapId){
    if($('unavailable-map').open)return true;
    resetWatchNavigation();
    cancelMapGesture();
    state=graph=null;online=false;
    for(const dialog of document.querySelectorAll('dialog[open]'))dialog.close();
    $('unavailable-map').showModal();return true;
  }
  if(error.status!==401)return false;
  if($('login-dialog').open)return true;
  resetWatchNavigation();
  storeDrafts();cancelMapGesture();
  state=graph=null;
  online=false;
  document.body.classList.add('signed-out');
  for(const dialog of document.querySelectorAll('dialog[open]'))dialog.close();
  $('login-dialog').showModal();
  return true;
}

function jsonOptions(method,body){
  return {method,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)};
}

function notice(id,message=''){
  $(id).textContent=message;
  $(id).hidden=!message;
}

function bindAccessForm(id,errorId,action){
  $(id).addEventListener('submit',async event=>{
    event.preventDefault();
    const button=event.currentTarget.querySelector('[type=submit]');
    if(button.disabled)return;
    button.disabled=true;
    notice(errorId);
    try{await action();}
    catch(error){notice(errorId,error.message);}
    finally{button.disabled=id==='probe-policy-form'&&policyOn.disabled;}
  });
}

for(const field of document.querySelectorAll('input[type=password]')){
  field.addEventListener('input',()=>field.setCustomValidity(new TextEncoder().encode(field.value).length>72?
    tr("Пароль должен занимать до 72 байт и не содержать переносов строк"):''));
}
$('login-dialog').addEventListener('cancel',event=>event.preventDefault());
bindAccessForm('login-form','login-error',async()=>{
  const password=$('login-password').value;
  $('login-password').value='';
  try{
    await api('api/login',jsonOptions('POST',{username:$('login-username').value.trim(),password}));
    location.reload();
  }catch(error){$('login-password').focus();throw error;}
});

const accessLabel=level=>level==='edit'?tr('Редактирование'):tr('Просмотр');

const mapsLoader=createDialogLoader($('maps-dialog'));
async function loadMaps(focusMap=null){
  const {signal,isCurrent}=mapsLoader();
  const data=await api('api/maps',{signal}).catch(error=>{if(isCurrent())throw error;});
  if(!isCurrent())return;
  const {maps,quota}=data;
  const free=quota&&webCore('quota',quota);
  $('quota-usage').textContent=quota?quotaText(quota,free):'';
  $('available-maps').replaceChildren(...maps.map(map=>{
    const row=html('div','access-row');
    const status=map.archived?tr('В архиве'):map.personal?tr('Личная карта'):accessLabel(map.access);
    const button=html('button','',mapLabel(map)+' · '+status);
    if(map.id===activeMapId)button.setAttribute('aria-current','page');
    button.addEventListener('click',()=>{
      if(map.id===activeMapId)$('maps-dialog').close();
      else openMap(map.id);
    });
    row.append(button);
    if(map.personal){
      const label=map.archived?tr('Вернуть из архива'):tr('Архивировать');
      const archive=html('button','',label);
      archive.setAttribute('aria-label',`${label} · ${map.name}`);
      archive.addEventListener('click',async()=>{
        archive.disabled=true;notice('maps-error');
        try{
          await api(`api/maps/${map.id}/archive`,jsonOptions('PUT',{archived:!map.archived}));
          await loadMaps(map.id);
          if(map.id===activeMapId)await refresh();
        }catch(error){notice('maps-error',error.message);}
        finally{archive.disabled=false;}
      });
      archive.dataset.mapArchive=map.id;
      if(map.archived&&quota){
        const add=quota.archived_targets[map.id];
        const exceeded=free.blocked[map.id];
        row.append(html('p','muted',tr("При возврате — ещё одна карта и {0} целей",add)+
          (exceeded?' · '+tr("Превышена квота опроса"):'')));
        archive.disabled=exceeded;
      }
      row.append(archive);
    }
    return row;
  }));
  if(focusMap!==null){
    const list=$('available-maps'),archive=list.querySelector(`[data-map-archive="${focusMap}"]`);
    const target=archive?.disabled?archive.parentElement.querySelector('button'):archive;
    (target||list.querySelector('button:enabled')||$('new-map-name')).focus();
  }
}

async function openMaps(){
  if(!state?.account)return;
  $('new-map-type-field').hidden=!state.account.admin;
  $('available-maps').replaceChildren();
  notice('maps-error');
  $('maps-dialog').showModal();
  try{await loadMaps();}
  catch(error){notice('maps-error',error.message);}
}

$('maps-button').addEventListener('click',openMaps);
$('first-map').addEventListener('click',()=>{openMaps();$('new-map-name').focus();});
$('account-password').addEventListener('click',()=>{if(mayDiscard($('settings-dialog'))){$('settings-dialog').close();openPasswordDialog();}});
$('logout-button').addEventListener('click',async()=>{
  if(!mayDiscard($('settings-dialog')))return;
  $('logout-button').disabled=true;
  try{await api('api/logout',{method:'POST'});$('settings-dialog').close();clearDrafts();openMap(null,true);}
  catch(error){notice('account-error',error.message);$('logout-button').disabled=false;}
});
$('revoke-others').onclick=async()=>{
  try{
    await api('api/account/revoke',{method:'POST'});
    notice('account-error',tr("Остальные сеансы завершены"));
  }catch(error){notice('account-error',error.message);}
};
bindAccessForm('create-map-form','maps-error',async()=>{
  const personal=!state.account.admin||$('new-map-type').value==='personal';
  const map=await api('api/maps',jsonOptions('POST',{name:$('new-map-name').value,personal}));
  openMap(map.id);
});

const directoryLoader=createDialogLoader($('settings-dialog'));
let directoryData=null,directoryLoad=0;

function setOptions(id,options,value=$(id).value){
  const select=$(id);
  select.replaceChildren(...options);
  if(options.some(option=>option.value===String(value)))select.value=value;
  select.disabled=!options.length;
}

function accessRow(label,action){
  const row=html('div','access-row');
  row.append(html('span','',label));
  if(action)row.append(action);
  return row;
}

async function loadDirectory(groupId){
  const generation=++directoryLoad,{signal,isCurrent}=directoryLoader();
  const directory=await api('api/admin/directory',{signal}).catch(error=>{
    if(isCurrent())throw error;
  });
  if(!isCurrent())return;
  directoryData=directory;
  $('account-list').replaceChildren(...directory.users.map(user=>{
    if(user.admin)return accessRow(`${user.username} · ${tr('Администратор')}`);
    const action=html('button','text-button',user.disabled?tr('Включить'):tr('Отключить'));
    action.type='button';
    action.addEventListener('click',async()=>{
      if(!user.disabled){
        $('disable-account-dialog').dataset.user=user.id;
        $('disable-account-title').textContent=tr('Отключить аккаунт {0}',user.username);
        const recipients=directory.users.filter(candidate=>candidate.id!==user.id&&!candidate.disabled);
        $('disable-account-transfer').replaceChildren(new Option(tr('Сохранить у владельца без опроса'),''),
          ...recipients.map(candidate=>new Option(tr('Передать аккаунту {0}',candidate.username),candidate.id)));
        notice('disable-account-error');$('disable-account-dialog').showModal();return;
      }
      action.disabled=true;
      try{
        await api(`api/admin/users/${user.id}/state`,jsonOptions('PUT',{disabled:false}));
        await loadDirectory();
      }catch(error){notice('directory-error',error.message);}
      finally{action.disabled=false;}
    });
    const row=accessRow(user.username+(user.disabled?` · ${tr('Отключён')}`:''),action);
    const revoke=html('button','text-button',tr('Завершить сеансы'));revoke.type='button';
    revoke.onclick=async()=>{
      if(!confirm(tr('Завершить все сеансы пользователя {0}?',user.username)))return;
      try{
        await api(`api/admin/users/${user.id}/revoke`,{method:'POST'});
        if(generation===directoryLoad)notice('directory-status',tr("Сеансы завершены"));
      }catch(error){if(generation===directoryLoad)notice('directory-error',error.message);}
    };
    if(!user.disabled)row.append(revoke);
    return row;
  }));
  setOptions('group-picker',directory.groups.map(group=>new Option(group.name,group.id)),groupId);
  drawMembers();
}

for(const id of ['settings-users-tab','settings-groups-tab'])$(id).addEventListener('click',()=>{
  if(!directoryData)loadDirectory().catch(error=>notice('directory-error',error.message));
});
$('settings-dialog').addEventListener('close',()=>{
  if($('settings-dialog').open)return;
  $('new-user-password').value='';
  directoryData=null;
  directoryLoad++;
  for(const id of ['account-list','group-picker','group-members'])$(id).replaceChildren();
  for(const id of ['directory-error','directory-status','account-error'])notice(id);
});

bindAccessForm('create-user-form','directory-error',async()=>{
  const password=$('new-user-password').value;
  $('new-user-password').value='';
  await api('api/admin/users',jsonOptions('POST',{username:$('new-user-name').value.trim(),password}));
  $('create-user-form').reset();
  notice('directory-status',tr('Аккаунт создан'));
  await loadDirectory();
});

bindAccessForm('disable-account-form','disable-account-error',async()=>{
  const dialog=$('disable-account-dialog'), owner=$('disable-account-transfer').value;
  await api(`api/admin/users/${dialog.dataset.user}/state`,jsonOptions('PUT',{
    disabled:true, transfer_to:owner?Number(owner):null
  }));
  dialog.close();
  await loadDirectory();
});

const operationStatus={
  stopped:tr('Остановлен'),starting:tr('Запускается'),ready:tr('Работает'),stalled:tr('Нет прогресса'),
  stale:tr('Данные устарели'),error:tr('Ошибка проверки'),clock_error:tr('Часы сервера переведены назад'),
  ping_error:tr('Сервер не может выполнить ping'),disabled:tr('Выключена'),idle:tr('Готова'),
  sending:tr('Отправка'),database_error:tr('Ошибка базы данных'),smtp_error:tr('Ошибка SMTP'),
  waiting_for_recipient:tr('Ожидает адрес получателя')
};

const operationsLoader=createDialogLoader($('operations-dialog'));
async function loadOperations(){
  const {signal,isCurrent}=operationsLoader();
  const refresh=$('operations-refresh'),body=$('operations-results');
  refresh.disabled=true;notice('operations-status');
  try{
    const {maps,mail,storage}=await api('api/operations',{signal});
    if(!isCurrent()||!state)return;
    const rows=maps.map(map=>{
      const {collector}=map;
      const {status,completed,targets,last_completed}=collector;
      const paused={archived:tr('Карта в архиве. Опрос приостановлен.'),
        quota:tr('Опрос приостановлен. Уменьшите число активных карт или целей.')};
      const parts=[paused[collector.paused_reason]||operationStatus[status]||status,tr("{0}/{1} адресов",completed??0,targets??0)];
      if(collector.interval!==undefined)parts.push(tr('Период опроса — {0} с',collector.interval));
      if(collector.round_durations?.length)parts.push(tr('Последние раунды, с: {0}',collector.round_durations.map(sec=>sec.toFixed(1)).join(' / ')));
      let timing;
      if(collector.round_timings?.length){
        timing=html('details');
        timing.append(html('summary','',tr("Время этапов опроса")));
        const phases={worker_wait:tr("Очередь раунда"),dns_wait:tr("Ожидание DNS"),dns:tr("Разрешение DNS"),
          probe_wait:tr("Ожидание ICMP"),probe:tr("Проверка ICMP"),write:tr("Запись замеров")};
        for(const round of collector.round_timings.toReversed()){
          const metrics=Object.entries(round.phases).map(([name,{count,median,p95}])=>
            tr("{0} ({1}): медиана {2} с, P95 {3} с",phases[name],count,median.toFixed(3),p95.toFixed(3)));
          const item=html('div','access-row');
          item.append(html('strong','',tr("Раунд {0} с · сводная запись {1} с",round.duration.toFixed(3),round.final_write.toFixed(3))),
            html('p','muted',metrics.join(' · ')));
          timing.append(item);
        }
      }
      if(collector.exceeds_interval)parts.push(tr('Три последних раунда превысили период опроса'));
      if(last_completed!=null)parts.push(tr("Последний цикл — {0} МСК",historyTime(last_completed)));
      const row=html('div','access-row');row.append(state.account?mapLink(map):html('strong','',mapLabel(map)),html('p','',parts.join(' · ')));
      if(timing)row.append(timing);
      return row;
    });
    if(storage)rows.unshift(html('p','muted',tr("База — {0} МиБ · WAL — {1} МиБ",
      (storage.database/1048576).toFixed(1),(storage.wal/1048576).toFixed(1))));
    if(mail){
      if(mail.head&&mail.status!=='sending'){
        const button=html('button','text-button',tr('Пропустить первое письмо'));
        button.onclick=async()=>{
          if(!confirm(tr('Пропустить письмо без повторной отправки?')))return;
          button.disabled=true;
          try{
            await api('api/netwatch/skip',jsonOptions('POST',{message_id:mail.head}));
            if(isCurrent())await loadOperations();
          }catch(error){if(isCurrent())notice('operations-status',error.message);}
          finally{button.disabled=false;}
        };
        rows.push(button);
      }
      const parts=[operationStatus[mail.status]||mail.status];
      if(mail.queued!==null)parts.push(tr("Писем в очереди — {0}",mail.queued));
      if(mail.oldest_age!==null)parts.push(tr("Возраст старейшего — {0}",historyDuration(mail.oldest_age)));
      if(mail.last_delivered!==null)parts.push(tr("Последняя доставка — {0} МСК",historyTime(mail.last_delivered)));
      rows.push(html('h3','','Netwatch'),html('p','',parts.join(' · ')));
      if(mail.events?.length){
        const events=html('ul','access-list');
        for(const row of mail.events){
          const details=[row.node_name,
            row.event==='recovery'?tr('Восстановление'):tr('Обрыв'),
            tr('В очереди с {0} МСК',historyTime(row.queued_at)),tr('Попыток: {0}',row.attempts)];
          if(row.failure)details.push(tr("Не доставлено · {0}",row.failure));
          if(row.delivered_at!==null)details.push(tr('Принято SMTP — {0} МСК',historyTime(row.delivered_at)));
          events.append(html('li','',details.join(' · ')));
        }
        rows.push(html('h4','',tr('Журнал доставки за 30 дней')),events);
        if(mail.events_total>mail.events.length)rows.push(html('p','muted',tr('Последние {0} из {1} событий. Скрыто {2}.',
          mail.events.length,mail.events_total,mail.events_total-mail.events.length)));
      }
    }
    body.replaceChildren(...rows);
    if(!rows.length)notice('operations-status',tr('Нет доступных карт'));
  }catch(error){if(isCurrent())notice('operations-status',error.message);}
  finally{if(isCurrent())refresh.disabled=false;}
}
for(const id of ['operations-button','account-operations','mail-log'])$(id).addEventListener('click',()=>{
  $('operations-results').replaceChildren();$('operations-dialog').showModal();loadOperations();
});
$('operations-refresh').addEventListener('click',loadOperations);
let testMailVersion=0,testMailPending=false;
const mailRecipient=$('settings-netwatch-recipient');
let mailQueue=null;
async function loadMailWarning(){
  if(state?.account&&!state.netwatch_settings)return;
  const instance=$('settings-dialog').dataset.instance;
  let mail;
  try{({mail}=await api('api/operations'));}catch{mail=null;}
  if(instance!==$('settings-dialog').dataset.instance)return;
  mailQueue=mail;syncTestMail();
}
function syncTestMail(){
  const dialog=$('settings-dialog');
  const changed=mailRecipient.value.trim()&&mailRecipient.value.trim()!==graph?.settings.netwatch_recipient;
  notice('mail-setup',[!state?.netwatch_mail?tr("SMTP не настроен. Пробная отправка недоступна."):'',
    !mailRecipient.value.trim()||changed?tr("Сохраните адрес получателя"):''].filter(Boolean).join(' '));
  const warning=!mailQueue||mailQueue.queued===null?tr("Не удалось проверить очередь писем. Накопленные письма получит новый адресат."):
    mailQueue.queued?tr("Новый получатель получит накопленные письма. В очереди — {0}, старейшее ждёт {1}.",
      mailQueue.queued,historyDuration(mailQueue.oldest_age)):'';
  notice('mail-warning',changed?warning:'');
  $('netwatch-test').disabled=dialog.hasAttribute('aria-busy')||!state?.netwatch_mail||testMailPending||!graph?.settings.netwatch_recipient||
    mailRecipient.value.trim()!==graph.settings.netwatch_recipient||
    Number(dialog.dataset.revision)!==graph.revision||Number(dialog.dataset.generation)!==topologyEpoch;
}
function resetTestMail(){
  testMailVersion++;notice('netwatch-test-status');syncTestMail();
}
mailRecipient.addEventListener('input',resetTestMail);
$('netwatch-test').addEventListener('click',async()=>{
  syncTestMail();
  if($('netwatch-test').disabled)return;
  const dialog=$('settings-dialog'), version=++testMailVersion, instance=dialog.dataset.instance;
  const current=()=>dialog.open&&dialog.dataset.instance===instance&&testMailVersion===version;
  testMailPending=true;syncTestMail();notice('netwatch-test-status',tr('Отправка'));
  try{
    const {recipient}=await api('api/netwatch/test?revision='+graph.revision,
      {method:'POST',headers:topologyHeaders(),signal:AbortSignal.timeout(60000)});
    if(current())notice('netwatch-test-status',recipient?tr('Пробное письмо отправлено на {0}',recipient):tr('Пробное письмо отправлено'));
  }catch(error){if(current())notice('netwatch-test-status',error.message);}
  finally{testMailPending=false;syncTestMail();}
});

let auditBefore=null;
const auditLoader=createDialogLoader($('audit-dialog'));
const auditActions={
  login:tr("Вход"),logout:tr("Выход"),password:tr("Смена пароля"),rate_limit:tr("Ограничение попыток"),
  revoke_sessions:tr("Отзыв сеансов"),restore_map_backup:tr("Восстановлена копия карты"),
  create_user:tr('Создан аккаунт'),disable_user:tr('Аккаунт отключён'),enable_user:tr('Аккаунт включён'),
  transfer_private_map:tr('Передана личная карта'),create_map:tr('Создана карта'),edit_map:tr('Изменена карта'),
  import:tr('Импорт карты'),create_group:tr('Создана группа'),group_member_added:tr('Добавлен участник группы'),
  group_member_removed:tr('Исключён участник группы'),probe_policy:tr('Изменены направления опроса'),
  default_probe_policy:tr('Изменены направления для новых личных карт'),
  archive_private_map:tr('Личная карта архивирована'),restore_private_map:tr('Личная карта возвращена из архива'),
  grant_user_view:tr('Пользователю выдан просмотр'),grant_group_view:tr('Группе выдан просмотр'),
  grant_user_edit:tr('Пользователю выдано редактирование'),grant_group_edit:tr('Группе выдано редактирование'),
  grant_user_revoke:tr('Доступ пользователя отозван'),grant_group_revoke:tr('Доступ группы отозван')
};
for(const [action,label] of Object.entries(auditActions))$('audit-action').add(new Option(label,action));
$('audit-filters').onsubmit=event=>{
  event.preventDefault();auditBefore=null;$('audit-items').replaceChildren();loadAudit();
};
async function loadAudit(){
  const {signal,isCurrent}=auditLoader();
  const params=new URLSearchParams();
  if(auditBefore!==null)params.set('before',auditBefore);
  if($('audit-security').checked)params.set('security','true');
  for(const [key,id] of [['action','audit-action'],['actor','audit-actor'],['map_id','audit-map']]){
    if($(id).value.trim())params.set(key,$(id).value.trim());
  }
  const more=$('audit-more');more.disabled=true;
  try{
    const [{entries},{maps}]=await Promise.all([
      api('api/admin/audit?'+params,{signal}),api('api/maps',{signal})]);
    if(!isCurrent())return;
    $('audit-items').append(...entries.map(row=>{
      const parts=[historyTime(row.occurred_at),row.actor,auditActions[row.action]||row.action,
        row.outcome==='denied'?tr('Отклонено'):tr('Применено')];
      if(row.source)parts.push(row.source);
      const map=maps.find(item=>item.id===row.map_id);
      if(!map&&row.map_id!==null)parts.push(tr('Карта {0}',row.map_id));
      if(row.subject_id!==null){
        const role=row.action==='transfer_private_map'?tr('Новый владелец'):
          row.subject_kind==='group'?tr('Группа'):tr('Пользователь');
        parts.push([role,row.subject_name,'#'+row.subject_id].filter(Boolean).join(' '));
      }
      if(row.related_id!==null){
        const role=row.action==='transfer_private_map'?tr('Прежний владелец'):
          row.related_kind==='group'?tr('Группа'):tr('Пользователь');
        parts.push([role,row.related_name,'#'+row.related_id].filter(Boolean).join(' '));
      }
      if(row.from_revision!==null)parts.push(`${row.from_revision} → ${row.to_revision}`);
      const line=html('li','',parts.join(' · '));
      if(map)line.append(mapLink(map));
      return line;
    }));
    auditBefore=entries.at(-1)?.id??auditBefore;more.hidden=entries.length<100;
    notice('audit-status',auditBefore===null?tr('Записей не найдено'):'');
  }catch(error){if(isCurrent())notice('audit-status',error.message);}
  finally{if(isCurrent())more.disabled=false;}
}
$('audit-button').addEventListener('click',()=>{
  auditBefore=null;$('audit-items').replaceChildren();$('audit-more').hidden=true;notice('audit-status');
  $('audit-dialog').showModal();loadAudit();
});
$('audit-more').addEventListener('click',loadAudit);

let policyLoad=0, policyRevision=0, policyMaps=[],policyGeneration,loadedPolicy='';
const policyDialog=$('probe-policy-dialog'),policyLoader=createDialogLoader(policyDialog);
policyDialog.addEventListener('close',()=>{
  if(policyDialog.open)return;
  policyLoad++;loadedPolicy='';delete policyDialog.dataset.original;
});
function policyOptions(method,body){
  const options=jsonOptions(method,body);
  if(policyGeneration)options.headers['X-Netmap-Generation']=policyGeneration;
  return options;
}
const policyPreview=$('probe-policy-preview');
const policyMap=$('probe-policy-map'), policyOn=$('probe-policy-on'), policyNetworks=$('probe-policy-networks');
const probePolicyPath=value=>value==='default'?'api/admin/personal-probe-policy':`api/admin/maps/${value}/probe-policy`;
const sharedPolicyMap=()=>policyMaps.find(map=>String(map.id)===policyMap.value&&!map.owner);
async function loadProbePolicy(){
  const mapId=policyMap.value,{signal,isCurrent}=policyLoader();
  loadedPolicy='';delete policyDialog.dataset.original;
  const generation=++policyLoad, save=$('probe-policy-form').querySelector('[type=submit]');
  save.disabled=true;policyOn.disabled=policyNetworks.disabled=true;policyPreview.hidden=true;notice('probe-policy-status');
  if(!policyMap.value)return;
  try{
    const {networks,revision,generation:epoch}=await api(probePolicyPath(mapId),{signal});
    if(!isCurrent()||generation!==policyLoad||policyMap.value!==mapId)return false;
    loadedPolicy=mapId;policyGeneration=epoch;
    policyPreview.disabled=false;
    policyRevision=revision;
    policyPreview.hidden=!sharedPolicyMap();
    policyOn.checked=networks!==null;
    policyNetworks.value=(networks||[]).join('\n');
    save.disabled=policyOn.disabled=false;policyNetworks.disabled=!policyOn.checked;
    rememberForm($('probe-policy-form'));return true;
  }catch(error){if(isCurrent())notice('probe-policy-status',error.message);return false;}
}
$('probe-policy-button').addEventListener('click',async()=>{
  policyLoad++;
  policyMap.replaceChildren();policyDialog.showModal();
  const {signal,isCurrent}=policyLoader(),maps=[];
  policyMap.disabled=true;
  $('probe-policy-form').querySelector('[type=submit]').disabled=true;
  policyOn.disabled=policyNetworks.disabled=true;policyPreview.hidden=true;
  try{
    let after=0;
    for(;;){
      const page=await api('api/admin/probe-maps'+(after?'?after='+after:''),{signal});
      if(!isCurrent())return;
      maps.push(...page.maps);
      if(page.maps.length<200||page.maps.at(-1).id<=after)break;
      after=page.maps.at(-1).id;
    }
    policyMaps=maps;policyMap.disabled=false;
    setOptions('probe-policy-map',[new Option(tr('Новые личные карты'),'default'),
      ...maps.map(map=>new Option(map.name||tr('Личная карта {0} · {1}',map.id,map.owner),map.id))],activeMapId||'default');
    await loadProbePolicy();
  }catch(error){if(isCurrent())notice('probe-policy-status',error.message);}
});
policyMap.addEventListener('change',()=>{
  const next=policyMap.value;
  if(loadedPolicy){
    policyMap.value=loadedPolicy;
    if(!mayDiscard(policyDialog))return;
    policyMap.value=next;
  }
  loadProbePolicy();
});
const probePolicyDraft=()=>({
  revision:policyRevision,networks:policyOn.checked?policyNetworks.value.split(/\s+/).filter(Boolean):null
});
policyOn.addEventListener('change',()=>{policyNetworks.disabled=!policyOn.checked;notice('probe-policy-status');});
policyNetworks.addEventListener('input',()=>notice('probe-policy-status'));
policyPreview.addEventListener('click',async()=>{
  const map=sharedPolicyMap();
  if(!map||policyPreview.hidden)return;
  const generation=policyLoad,body=probePolicyDraft();
  policyPreview.disabled=true;
  try{
    const result=await api(probePolicyPath(map.id)+'/preview',policyOptions('POST',body));
    if(policyDialog.open&&generation===policyLoad&&JSON.stringify(body)===JSON.stringify(probePolicyDraft())){
      notice('probe-policy-status',tr('Разрешатся: {0} · запретятся: {1} · DNS без предварительной проверки: {2}',
        result.enabled,result.disabled,result.dns)+' · '+
        tr("После применения разрешено IP — {0} из {1}, запрещено — {2}",result.allowed,result.allowed+result.denied,result.denied));
    }
  }catch(error){
    if(policyDialog.open&&generation===policyLoad){
      if(error.status===409&&mayDiscard(policyDialog)&&!await loadProbePolicy())return;
      notice('probe-policy-status',error.message);
    }
  }finally{if(generation===policyLoad&&!policyDialog.hasAttribute('aria-busy'))policyPreview.disabled=false;}
});
bindAccessForm('probe-policy-form','probe-policy-status',async()=>{
  const mapId=policyMap.value,generation=++policyLoad;
  policyPreview.disabled=false;
  const current=()=>policyDialog.open&&policyLoad===generation&&mapId===policyMap.value;
  const draft=probePolicyDraft();
  const release=lockEditorForm($('probe-policy-form'));
  try{
    const {networks,revision,generation:epoch}=await api(probePolicyPath(mapId),policyOptions('PUT',draft));
    if(!current())return;
    policyRevision=revision;policyGeneration=epoch;policyOn.checked=networks!==null;
    policyNetworks.value=(networks||[]).join('\n');
    rememberForm($('probe-policy-form'));notice('probe-policy-status',tr('Настройки сохранены'));
  }catch(error){
    if(!current())return;
    release();
    if(error.status===409&&mayDiscard(policyDialog)&&!await loadProbePolicy())return;
    if(policyDialog.open)notice('probe-policy-status',error.message);
  }finally{release();}
});

function drawMembers(){
  if(!directoryData)return;
  const generation=directoryLoad,directory=directoryData;
  const groupId=Number($('group-picker').value);
  const members=new Set(directoryData.members.filter(entry=>entry.group_id===groupId).map(entry=>entry.user_id));
  $('group-members').replaceChildren(...(groupId?directoryData.users.map(user=>{
    const label=html('label','check'),checkbox=html('input');
    checkbox.type='checkbox';checkbox.checked=members.has(user.id);
    label.append(checkbox,document.createTextNode(user.username));
    checkbox.addEventListener('change',async()=>{
      checkbox.disabled=true;
      notice('directory-error');
      try{
        await api(`api/admin/groups/${groupId}/members/${user.id}`,jsonOptions('PUT',{member:checkbox.checked}));
        if(generation!==directoryLoad||directoryData!==directory)return;
        directoryData.members=directoryData.members.filter(entry=>entry.group_id!==groupId||entry.user_id!==user.id);
        if(checkbox.checked)directoryData.members.push({group_id:groupId,user_id:user.id});
        if(Number($('group-picker').value)===groupId&&!checkbox.isConnected)drawMembers();
      }catch(error){if(generation!==directoryLoad||directoryData!==directory)return;checkbox.checked=!checkbox.checked;notice('directory-error',error.message);}
      finally{checkbox.disabled=false;}
    });
    return label;
  }):[]));
}

$('group-picker').addEventListener('change',drawMembers);
bindAccessForm('create-group-form','directory-error',async()=>{
  const group=await api('api/admin/groups',jsonOptions('POST',{name:$('new-group-name').value}));
  $('create-group-form').reset();
  notice('directory-status',tr('Группа создана'));
  await loadDirectory(group.id);
});

let grantDirectory=null;
const grantLoader=createDialogLoader($('access-dialog'));
async function loadGrants(mapId){
  const {signal,isCurrent}=grantLoader();
  const loadPrincipals=!grantDirectory;
  const data=await Promise.all([
    api(`api/admin/maps/${mapId}/access`,{signal}),
    grantDirectory||api('api/admin/directory',{signal})
  ]).catch(error=>{if(isCurrent())throw error;});
  if(!isCurrent())return;
  const [{grants},directory]=data;
  const previews=webCore('grants',{grants,members:directory.members,groups:directory.groups,
    users:directory.users.map(({id,disabled})=>({id,disabled:!!disabled}))});
  const preview=()=>{
    const [kind,ident]=$('grant-principal').value.split(':'),id=Number(ident);
    if(kind!=='user'){notice('grant-preview');return;}
    const {direct,inherited,edit,disabled}=previews[id];
    const groups=inherited.map(([name,access])=>name+' · '+accessLabel(access));
    const effective=edit?'edit':$('grant-level').value;
    notice('grant-preview',tr("Прямое право — {0}. Через группы — {1}. После сохранения — {2}.",
      direct?accessLabel(direct):tr("нет"),groups.join(', ')||tr("нет"),disabled?tr("нет"):accessLabel(effective)));
  };
  $('grant-principal').onchange=$('grant-level').onchange=preview;
  if(loadPrincipals){
    grantDirectory=directory;
    const users=directory.users.filter(user=>!user.admin).map(user=>new Option(`${tr('Пользователь')} · ${user.username}`,`user:${user.id}`));
    const groups=directory.groups.map(group=>new Option(`${tr('Группа')} · ${group.name}`,`group:${group.id}`));
    setOptions('grant-principal',[...users,...groups]);
    $('grant-empty').hidden=users.length+groups.length>0;
    $('grant-form').hidden=$('grant-principal').disabled;
  }
  preview();
  $('grant-list').replaceChildren(...grants.map(grant=>{
    const user=grant.kind==='user';
    const label=(user?directory.users:directory.groups).find(row=>row.id===grant.principal_id);
    const name=(user?label?.username:label?.name)??String(grant.principal_id);
    const remove=html('button','text-button',tr('Отозвать'));
    remove.addEventListener('click',async()=>{
      remove.disabled=true;
      try{await putGrant(mapId,grant.kind,grant.principal_id,null);}
      catch(error){notice('access-error',error.message);remove.disabled=false;}
    });
    return accessRow(`${user?tr('Пользователь'):tr('Группа')} · ${name} · ${accessLabel(grant.access)}`,remove);
  }));
}

$('access-button').addEventListener('click',async()=>{
  const mapId=activeMapId;
  if(!state?.account?.admin||!mapId||!graph||state.personal)return;
  $('maps-dialog').close();
  grantDirectory=null;
  $('access-map-name').textContent=graph.name;
  $('grant-list').replaceChildren();
  $('grant-form').hidden=$('grant-empty').hidden=true;
  notice('access-error');
  notice('access-status');
  $('access-dialog').showModal();
  try{await loadGrants(mapId);}
  catch(error){notice('access-error',error.message);}
});

async function putGrant(mapId,kind,principalId,access){
  notice('access-error');
  const directory=grantDirectory;
  const result=await api(`api/admin/maps/${mapId}/access`,jsonOptions('PUT',{kind,principal_id:Number(principalId),access}));
  if(!$('access-dialog').open||grantDirectory!==directory)return;
  const remaining=result.effective_access
    ?tr('Действующее право: {0}. Группы: {1}',accessLabel(result.effective_access),result.groups.map(group=>group.name).join(', '))
    :kind==='user'?tr('У пользователя больше нет доступа.'): '';
  notice('access-status',access?tr('Доступ сохранён'):[tr('Назначение удалено.'),remaining].filter(Boolean).join(' '));
  await loadGrants(mapId);
}

bindAccessForm('grant-form','access-error',async()=>{
  const [kind,principalId]=$('grant-principal').value.split(':');
  if(activeMapId&&principalId)await putGrant(activeMapId,kind,principalId,$('grant-level').value);
});

for(const id of ['edit-layout','group-select','edit-node','duplicate-node','import-button','poll-now'])$(id).dataset.mapEdit='';
$('map-export').href=$('import-export').href=mapEndpoint('api/export');
if(requestedMap!==null&&!activeMapId)$('unavailable-map').showModal();
else refreshLoop();

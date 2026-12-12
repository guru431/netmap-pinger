'use strict';

let statisticsRequest,compareRequest;
const comparisonSelection=new Map();
const statNumber=new Intl.NumberFormat(uiLocale,{maximumFractionDigits:2});
const statDateOptions={timeZone:'Europe/Moscow',day:'numeric',month:'short',hour:'2-digit',minute:'2-digit'};
const statDate=new Intl.DateTimeFormat(uiLocale,statDateOptions);
const statYearDate=new Intl.DateTimeFormat(uiLocale,{...statDateOptions,year:'2-digit'});

function statisticsNodes(nodeId='',target=''){
  const site=$('statistics-site').value,channel=$('statistics-channel').value;
  const nodes=graph.nodes.filter(node=>(!site||'site:'+ (node.site||'')===site)&&
    (!channel||Object.values(node.address_channels||{}).includes(channel)));
  nodes.sort((a,b)=>a.name.localeCompare(b.name,uiLocale,{numeric:true}));
  const select=$('statistics-node');
  select.replaceChildren(new Option(tr("Все узлы"),''),...nodes.map(node=>new Option(node.name+(node.site?' · '+node.site:''),node.id)));
  select.value=nodes.some(node=>node.id===nodeId)?nodeId:'';
  const node=nodes.find(node=>node.id===select.value);
  const addresses=(node?.addresses||[]).filter(address=>!channel||node.address_channels?.[address]===channel);
  const targets=$('statistics-target');
  targets.replaceChildren(new Option(tr("Все адреса"),''),...addresses.map(address=>new Option(address,address)));
  targets.value=addresses.includes(target)?target:'';
  targets.disabled=!addresses.length;
}

function openStatistics(nodeId='',target=''){
  if(!graph)return;
  $('statistics-site').replaceChildren(new Option(tr("Все площадки"),''),...siteNames().map(site=>new Option(site,'site:'+site)),new Option(tr("Без площадки"),'site:'));
  $('statistics-channel').replaceChildren(...channelOptions(tr("Все каналы")));
  statisticsNodes(nodeId,target);clearStatisticsComparison();
  $('statistics-dialog').showModal();
  loadStatistics();
}

function statisticsLoss(value){
  return value===null?'—':statNumber.format(value)+'%';
}

function historyFromChart(item, since, until){
  openHistory(item.node_id,item.target,{since,until,level:'address',problems:false});
}

function statisticsChart(item,data){
  const card=html('article','statistics-card');
  const heading=html('h3','',item.name+(item.target?' · '+item.target:''));
  const metadata=[item.site,channelLabels[item.channel],item.enabled?'':tr("Опрос приостановлен"),item.comment].filter(Boolean);
  card.append(heading);
  if(item.target){
    const binding=item.node_id+':'+item.target;
    const field=html('label','check statistics-select'),choice=html('input');
    choice.type='checkbox';choice.dataset.binding=binding;choice.checked=comparisonSelection.has(binding);
    choice.onchange=()=>{
      if(choice.checked&&comparisonSelection.size===4){choice.checked=false;toast(tr("Выберите не больше четырёх адресов"));return;}
      if(choice.checked)comparisonSelection.set(binding,{label:heading.textContent,channel:item.channel});
      else comparisonSelection.delete(binding);
      compareRequest?.abort();$('statistics-comparison').hidden=true;
      updateCompareControls();
    };
    field.append(choice,document.createTextNode(tr("Сравнить")));card.append(field);
    card.append(html('p','muted',tr("Измерения по адресу · заполнено интервалов: {0}",item.points.length)));
    if(item.binding_since!=null)card.append(html('p','muted',tr("Привязка с {0} МСК. Учтены корзины, в которых первый замер сделан после привязки.",historyTime(item.binding_since))));
  }
  if(metadata.length)card.append(html('p','muted statistics-meta',metadata.join(' · ')));
  if(!item.points.length){
    card.append(html('p','muted',item.target?tr("За выбранный период нет замеров."):tr("У узла нет адресов для опроса.")));
    return card;
  }
  const stats=item.summary,rtt=stats.rtt_ms;
  const metrics=[
    [tr("Медиана RTT"),rtt&&statNumber.format(rtt.median)+tr(" мс")],
    ['P95',rtt&&statNumber.format(rtt.p95)+tr(" мс")],
    [tr("Средняя RTT"),rtt&&statNumber.format(rtt.mean)+tr(" мс")],
    [tr("Мин.–макс."),rtt&&tr("{0}–{1} мс", statNumber.format(rtt.min), statNumber.format(rtt.max))],
    [tr("Разброс (σ)"),rtt&&statNumber.format(rtt.stddev)+tr(" мс")],
    [tr("Потери"),statisticsLoss(stats.loss)],
    [tr("Ответы / отправлено"),`${statNumber.format(stats.received)} / ${statNumber.format(stats.sent)}`],
    [tr("Ошибки опроса"),statNumber.format(stats.errors)]
  ];
  const summary=html('dl','statistics-metrics');
  for(const [label,value] of metrics){
    const metric=html('div');
    metric.append(html('dt','',label),html('dd','',value??'—'));
    summary.append(metric);
  }
  card.append(summary);

  const width=1000, height=144, latencyBottom=93, lossTop=107;
  const plot=html('canvas','statistics-plot');
  plot.width=width;plot.height=height;plot.tabIndex=0;
  plot.setAttribute('role','img');
  plot.setAttribute('aria-label',tr("Задержка и потери · {0}. Стрелки выбирают интервал.", heading.textContent));
  const ctx=plot.getContext('2d');
  const styles=getComputedStyle($('statistics-dialog'));
  const palette=Object.fromEntries(['background','line','range','median','loss','received','error','cursor']
    .map(name=>[name,styles.getPropertyValue('--chart-'+name).trim()]));
  const plotMax=rtt?Math.max(.1,rtt.max)*1.05:1;
  const y=value=>latencyBottom-(latencyBottom-3)*value/plotMax;
  const x=time=>width*(time-data.since)/(data.until-data.since);
  const byTime=new Map(item.points.map(point=>[point.time,point]));
  const lastIndex=Math.ceil((data.until-data.since)/data.step)-1;
  let index=Math.round((item.points.at(-1).time-data.since)/data.step);
  const axes=html('div','statistics-axes'),times=html('div','statistics-times');
  const date=data.step>=86400?statYearDate:statDate;
  axes.append(html('span','',rtt?statNumber.format(plotMax)+tr(" мс"):'RTT'),html('span','','0'),
    html('span','','100%'),html('span','','0%'));
  times.append(html('span','',date.format(data.since*1000)),html('span','',date.format(data.until*1000)));
  const figure=html('div','statistics-figure');
  figure.append(axes,plot,times);
  const cursor=html('p','statistics-cursor');
  cursor.setAttribute('aria-live','polite');
  const history=html('button','text-button',tr("История за интервал"));
  history.type='button';
  card.append(figure,cursor,history);
  history.onclick=()=>{
    const time=data.since+index*data.step,point=byTime.get(time);
    historyFromChart(item,Math.max(point?.since??time,item.binding_since??time),point?.until??Math.min(time+data.step,data.until));
  };

  function render(){
    if(ctx){
      ctx.fillStyle=palette.background;ctx.fillRect(0,0,width,height);
      ctx.fillStyle=palette.line;ctx.fillRect(0,latencyBottom,width,1);ctx.fillRect(0,lossTop,width,1);
      let previous=null;
      for(const point of item.points){
        const left=x(point.since??point.time),right=Math.min(width,x(point.until??point.time+data.step)),center=(left+right)/2;
        const r=point.rtt_ms;
        if(r){
          ctx.fillStyle=palette.range;ctx.fillRect(left,y(r.max),right-left,Math.max(1,y(r.min)-y(r.max)));
          ctx.fillStyle=palette.median;ctx.fillRect(left,y(r.median)-1,right-left,2);
          if(previous&&previous.time+data.step===point.time){
            ctx.strokeStyle=palette.median;ctx.lineWidth=1.5;ctx.beginPath();
            ctx.moveTo(previous.x,previous.y);ctx.lineTo(center,y(r.median));ctx.stroke();
          }
          previous={time:point.time,x:center,y:y(r.median)};
        }else previous=null;
        if(point.loss!==null){
          const bar=Math.max(2,(height-lossTop-1)*point.loss/100);
          ctx.fillStyle=point.loss?palette.loss:palette.received;ctx.fillRect(left,height-bar,right-left,bar);
        }
        if(point.errors){
          ctx.fillStyle=palette.error;ctx.fillRect(left,lossTop-6,right-left,4);
        }
      }
    }
    const time=data.since+index*data.step,point=byTime.get(time);
    if(ctx){
      ctx.fillStyle=palette.cursor;
      const left=x(time),right=Math.min(width,x(time+data.step));
      ctx.fillRect((left+right)/2,0,1.5,height);
    }
    const left=Math.max(point?.since??time,item.binding_since??time),right=point?.until??Math.min(time+data.step,data.until);
    history.disabled=left>=right;
    const interval=`${date.format((left<right?left:time)*1000)} — ${date.format(right*1000)}`;
    const detail=point?[
      point.rtt_ms?tr("RTT {0} мс", statNumber.format(point.rtt_ms.median)):'',
      point.sent?tr("потери {0} · ответы {1}/{2}", statisticsLoss(point.loss), point.received, point.sent):'',
      point.errors?tr("ошибки опроса {0}", point.errors):''
    ].filter(Boolean).join(' · '):tr("Нет измерений");
    cursor.textContent=`${interval} · ${detail}`;
  }
  plot.addEventListener('pointermove',event=>{
    const bounds=plot.getBoundingClientRect();
    const time=data.since+(event.clientX-bounds.left)/bounds.width*(data.until-data.since);
    const next=Math.min(lastIndex,Math.max(0,Math.floor((time-data.since)/data.step)));
    if(next!==index){index=next;render();}
  });
  plot.addEventListener('keydown',event=>{
    const choices={ArrowLeft:index-1,ArrowRight:index+1,Home:0,End:lastIndex};
    if(!Object.hasOwn(choices,event.key))return;
    event.preventDefault();index=Math.min(lastIndex,Math.max(0,choices[event.key]));render();
  });
  render();
  return card;
}

async function loadStatistics(page=1){
  statisticsRequest?.abort();
  const controller=new AbortController();statisticsRequest=controller;
  const query=new URLSearchParams({period:$('statistics-period').value,page:String(page)});
  for(const [key,id] of [['site','site'],['channel','channel'],['node_id','node'],['target','target']]){
    const value=$('statistics-'+id).value;
    if(value)query.set(key,key==='site'?value.slice(5):value);
  }
  $('statistics-results').replaceChildren();
  $('statistics-status').textContent=tr("Загрузка замеров…");
  $('statistics-pagination').hidden=true;
  try{
    const data=await api('api/statistics?'+query,{signal:AbortSignal.any([controller.signal,AbortSignal.timeout(8000)])});
    if(controller.signal.aborted)return;
    const pages=Math.ceil(data.total/data.page_size);
    if(data.total&&page>pages){loadStatistics(pages);return;}
    $('statistics-results').replaceChildren(...data.items.map(item=>statisticsChart(item,data)));
    const offset=(page-1)*data.page_size;
    const step=data.step<3600?tr("{0} мин", data.step/60):data.step<86400?tr("{0} ч", data.step/3600):tr("сутки");
    $('statistics-status').textContent=data.total?tr("Показано {0}–{1} из {2} · интервал графика {3}", offset+1, offset+data.items.length, data.total, step):tr("Узлы с выбранными метками не найдены.");
    $('statistics-pagination').hidden=pages<=1;
    $('statistics-page').textContent=tr("Страница {0} из {1}", page, pages);
    $('statistics-previous').disabled=page===1;$('statistics-previous').onclick=()=>loadStatistics(page-1);
    $('statistics-next').disabled=page===pages;$('statistics-next').onclick=()=>loadStatistics(page+1);
  }catch(error){
    if(!controller.signal.aborted)$('statistics-status').textContent=tr("Не удалось получить статистику. ")+error.message;
  }
}

$('statistics-button').addEventListener('click',()=>openStatistics());
$('node-statistics').addEventListener('click',()=>openStatistics(selected));
$('statistics-filters').addEventListener('submit',event=>{
  event.preventDefault();loadStatistics();
  if(!$('statistics-comparison').hidden&&comparisonSelection.size>=2)loadStatisticsComparison(false);
});
for(const id of ['site','channel','node']){
  $('statistics-'+id).addEventListener('change',()=>{
    statisticsNodes($('statistics-node').value,$('statistics-target').value);
    loadStatistics();
  });
}
for(const id of ['period','target'])$('statistics-'+id).addEventListener('change',()=>{
  if(id==='period'){compareRequest?.abort();$('statistics-comparison').hidden=true;}
  loadStatistics();
});
$('statistics-dialog').addEventListener('close',()=>{statisticsRequest?.abort();compareRequest?.abort();});

function updateCompareControls(){
  const count=comparisonSelection.size;
  $('statistics-compare').disabled=count<2;
  $('statistics-compare').textContent=count?tr("Сравнить адреса ({0})",count):tr("Сравнить адреса");
  $('statistics-clear-comparison').hidden=!count;
  const list=$('statistics-selected');
  list.hidden=!count;
  list.replaceChildren(...Array.from(comparisonSelection,([binding,{label,channel}])=>{
    const row=html('li','history-actions');
    const remove=html('button','text-button',tr("Удалить из сравнения"));
    remove.type='button';
    remove.setAttribute('aria-label',tr("Удалить из сравнения: {0}",label));
    remove.onclick=()=>{
      const index=Array.from(list.querySelectorAll('button')).indexOf(remove);
      comparisonSelection.delete(binding);compareRequest?.abort();$('statistics-comparison').hidden=true;
      for(const check of $('statistics-results').querySelectorAll('input[data-binding]')){
        if(check.dataset.binding===binding)check.checked=false;
      }
      updateCompareControls();
      const buttons=list.querySelectorAll('button');
      (buttons[Math.min(index,buttons.length-1)]||$('statistics-period')).focus();
    };
    row.append(html('span','',[label,channelLabels[channel]].filter(Boolean).join(' · ')),remove);
    return row;
  }));
}
function clearStatisticsComparison(){
  comparisonSelection.clear();compareRequest?.abort();
  $('statistics-comparison').hidden=true;updateCompareControls();
  for(const choice of $('statistics-results').querySelectorAll('input[type=checkbox]'))choice.checked=false;
}
$('statistics-clear-comparison').addEventListener('click',clearStatisticsComparison);
async function loadStatisticsComparison(focus=true){
  compareRequest?.abort();
  const controller=new AbortController();compareRequest=controller;
  const query=new URLSearchParams({period:$('statistics-period').value});
  for(const binding of comparisonSelection.keys())query.append('series',binding);
  const output=$('statistics-comparison');
  output.hidden=false;output.textContent=tr("Загрузка замеров…");
  try{
    const data=await api('api/statistics/compare?'+query,{signal:AbortSignal.any([controller.signal,AbortSignal.timeout(8000)])});
    if(!controller.signal.aborted)renderStatisticsComparison(output,data,focus);
  }catch(error){if(!controller.signal.aborted)output.textContent=error.message;}
}
$('statistics-compare').addEventListener('click',()=>loadStatisticsComparison());
function renderStatisticsComparison(output,data,focus=true){
  const {since,until,step,items}=data;
  const plot=html('canvas','statistics-plot');plot.width=1000;plot.height=160;plot.tabIndex=0;
  plot.setAttribute('role','img');plot.setAttribute('aria-label',tr("Задержка и потери · {0}. Стрелки выбирают интервал.",tr("Сравнить адреса")));
  const ctx=plot.getContext('2d'),width=plot.width,height=plot.height;
  const styles=getComputedStyle($('statistics-dialog')),palette=['median','loss','received','error'].map(name=>styles.getPropertyValue('--chart-'+name).trim());
  const chartBackground=styles.getPropertyValue('--chart-background').trim(),cursorColor=styles.getPropertyValue('--chart-cursor').trim();
  const series=items.map((item,index)=>({item,color:palette[index],points:new Map(item.points.map(point=>[point.time,point]))}));
  const maxRTT=Math.max(1,...items.map(item=>item.summary.rtt_ms?.max??0));
  const size=Math.max(1,Math.ceil((until-since)/step));
  const x=time=>Math.max(0,Math.min(width-1,(time-since)*width/(until-since)));
  const y=value=>height-5-(height-10)*value/maxRTT;
  let index=size-1;
  const legend=html('ol','comparison-series'),details=html('ul','comparison-series'),current=html('p','statistics-cursor');
  current.setAttribute('aria-live','polite');
  for(const row of series){
    const li=html('li'),dot=html('i','dot');dot.style.backgroundColor=row.color;
    li.append(dot,document.createTextNode(' '+row.item.name+' · '+row.item.target+' · '+
      tr("Заполнено: {0}/{1} интервалов",row.item.points.length,size)));legend.append(li);
  }
  const historyActions=html('div','history-actions'), chooser=html('select');
  const label=html('label','',tr("Адрес для истории"));
  chooser.replaceChildren(...items.map((item,i)=>new Option(item.name+' · '+item.target,String(i))));
  const inspect=html('button','text-button',tr("История за интервал"));
  inspect.type='button';label.append(chooser);historyActions.append(label,inspect);
  function chosenBounds(){
    const row=series[Number(chooser.value)],time=since+index*step,point=row?.points.get(time);
    return [row,Math.max(point?.since??time,row?.item.binding_since??time),point?.until??Math.min(time+step,until)];
  }
  inspect.onclick=()=>{
    const [row,left,right]=chosenBounds();
    if(row&&left<right)historyFromChart(row.item,left,right);
  };
  chooser.onchange=()=>{const [row,left,right]=chosenBounds();inspect.disabled=!row||left>=right;};
  output.replaceChildren(html('h3','',tr("Сравнение RTT")),legend,html('p','muted','0 – '+statNumber.format(maxRTT)+tr(" мс")),plot,current,details,historyActions);
  function draw(){
    const time=since+index*step;
    current.textContent=historyTime(time)+' → '+historyTime(Math.min(time+step,until));
    if(ctx){
      ctx.fillStyle=chartBackground;ctx.fillRect(0,0,width,height);
      ctx.fillStyle=cursorColor;ctx.fillRect(x((time+Math.min(time+step,until))/2),0,1.5,height);
    }
    chooser.onchange();
    details.replaceChildren();
    for(const row of series){
      const point=row.points.get(time);
      const values=point?[tr("{0} пакетов · ошибок: {1}",point.sent,point.errors),
        point.rtt_ms?tr("RTT {0} мс",statNumber.format(point.rtt_ms.median)):'',
        point.loss!=null?tr("потери {0}",statisticsLoss(point.loss)):''].filter(Boolean).join(' · '):tr("Нет измерений");
      details.append(html('li','',row.item.target+' · '+values));
      if(!ctx)continue;
      ctx.strokeStyle=ctx.fillStyle=row.color;ctx.lineWidth=2;
      ctx.beginPath();
      let previous=null;
      for(const sample of row.item.points){
        if(!sample.rtt_ms){previous=null;continue;}
        const i=(sample.time-since)/step;
        const middle=((sample.since??sample.time)+(sample.until??Math.min(sample.time+step,until)))/2;
        const px=x(middle),py=y(sample.rtt_ms.median);
        if(previous===i-1)ctx.lineTo(px,py);else ctx.moveTo(px,py);
        ctx.fillRect(px-1.5,py-1.5,3,3);previous=i;
      }
      ctx.stroke();
    }
  }
  function select(indexCandidate){
    index=Math.max(0,Math.min(size-1,indexCandidate));draw();
  }
  plot.addEventListener('pointermove',event=>{
    const rect=plot.getBoundingClientRect();
    const next=Math.floor((event.clientX-rect.left)/rect.width*(until-since)/step);
    if(next!==index)select(next);
  });
  plot.addEventListener('keydown',event=>{
    const options={ArrowLeft:index-1,ArrowRight:index+1,Home:0,End:size-1};
    if(Object.hasOwn(options,event.key)){event.preventDefault();select(options[event.key]);}
  });
  draw();if(focus)plot.focus({preventScroll:true});
}

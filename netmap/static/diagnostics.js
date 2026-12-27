'use strict';

// Both forms use the same translated labels, units and input constraints.
const defaultIperfPort=5201;
const defaultIperf={protocol:'tcp',streams:1,duration:10,bandwidth_mbps:10,block_size:null};
const iperfFields=[...$('settings-iperf').querySelectorAll('[name]')];
const iperfLabels=Object.fromEntries(iperfFields.map(field=>
  [field.name,field.closest('label').querySelector('span').textContent]));
for(const label of $('settings-iperf').children)$('run-iperf').append(label.cloneNode(true));
for(const group of ['settings-iperf','run-iperf']){
  for(const field of $(group).querySelectorAll('[name]'))field.id=group+'-'+field.name;
  $(group+'-protocol').addEventListener('change',()=>syncIperfSize(group));
}

function syncIperfSize(group){
  const udp=$(group+'-protocol').value==='udp',size=$(group+'-block_size');
  size.min=udp?'16':'1';
  size.max=udp?'65507':'1048576';
}
function iperfFieldValues(group,settings=defaultIperf){
  return Object.fromEntries(iperfFields.map(({name})=>[group+'-'+name,String(settings[name]??'')]));
}
function readIperfFields(group){
  return Object.fromEntries(iperfFields.map(({name})=>{
    const field=$(group+'-'+name);
    if(field.type==='number')return [name,field.value===''?null:field.valueAsNumber];
    return [name,field.value];
  }));
}

function fillTCPPorts(input,ports){
  input.value=(ports||[]).join(', ');
  input.setCustomValidity('');
}
function readTCPPorts(input){
  const text=input.value.trim();
  if(!text&&!input.required)return [];
  const parts=text.split(/[\s,;]+/).filter(Boolean);
  const valid=parts.every(part=>/^\d+$/.test(part)&&Number(part)>=1&&Number(part)<=65535);
  if(!valid||!parts.length||parts.length>16){
    input.setCustomValidity(tr("Укажите до 16 TCP-портов от 1 до 65535 через запятую."));
    input.reportValidity();
    return null;
  }
  return [...new Set(parts.map(Number))];
}
for(const field of [$('node-tcp-ports'),$('run-tcp-ports')])
  field.addEventListener('input',()=>field.setCustomValidity(''));

let diagnosticController=null;
const diagnosticLabels={ping:'Ping',trace:tr("Трассировка"),iperf:'iperf3',tcp:tr("TCP-порты")};
const tcpStatuses={
  open:tr("Доступен"),refused:tr("Соединение отклонено"),
  timeout:tr("Истекло время ожидания"),error:tr("Не удалось подключиться")
};
function diagnosticBusy(busy){
  for(const group of $('diagnostic-form').querySelectorAll('fieldset'))group.disabled=busy||group.hidden;
  $('diagnostic-stop').disabled=!busy;
  $('diagnostic-stop').hidden=!busy;
}
function stopDiagnostic(){
  if(diagnosticController){
    diagnosticController.abort();
    $('diagnostic-status').textContent=tr("Остановлено");
  }
}
function diagnosticTarget(node,target,port){
  return [node.name,target,own(node.address_comments,target),port&&tr("Порт iperf3")+' '+port].filter(Boolean).join(' · ');
}
function runDiagnostic(node,target,kind){
  if(!canEditMap()||state?.monitoring_paused)return;
  stopDiagnostic();
  const dialog=$('diagnostic-dialog'), form=$('diagnostic-form');
  const iperf=kind==='iperf',tcp=kind==='tcp';
  $('diagnostic-title').textContent=diagnosticLabels[kind];
  $('diagnostic-target').textContent=diagnosticTarget(node,target,iperf?node.iperf_port??defaultIperfPort:null);
  $('probe-help').hidden=iperf||tcp;
  $('iperf-test').hidden=!iperf;
  $('tcp-test').hidden=!tcp;
  form.hidden=!iperf&&!tcp;
  $('diagnostic-output').textContent='';
  $('diagnostic-status').textContent='';
  diagnosticBusy(false);
  if(iperf){
    for(const [id,value] of Object.entries(iperfFieldValues('run-iperf',graph.settings.iperf)))$(id).value=value;
    syncIperfSize('run-iperf');
  }
  if(tcp)fillTCPPorts($('run-tcp-ports'),node.tcp_ports);
  form.onsubmit=event=>{
    event.preventDefault();
    if(!canEditMap()||state?.monitoring_paused)return;
    if(diagnosticController&&!diagnosticController.signal.aborted)return;
    if(iperf){
      const direction=event.submitter?.value==='iperf-reverse'?'iperf-reverse':'iperf';
      $('diagnostic-title').textContent='iperf3 · '+(direction==='iperf'?tr("Прямой тест"):tr("Обратный тест"));
      void streamDiagnostic(node,target,direction,{options:readIperfFields('run-iperf')});
    }else if(tcp){
      const ports=readTCPPorts($('run-tcp-ports'));
      if(ports)void streamDiagnostic(node,target,'tcp',{ports});
    }
  };
  if(!dialog.open)dialog.showModal();
  if(!iperf&&!tcp)return streamDiagnostic(node,target,kind);
}

async function streamDiagnostic(node,target,kind,parameters={}){
  const controller=new AbortController();
  diagnosticController=controller;
  const output=$('diagnostic-output'),status=$('diagnostic-status');
  const port=parameters.options?node.iperf_port??defaultIperfPort:null;
  $('diagnostic-target').textContent=diagnosticTarget(node,target,port);
  output.textContent='';
  status.textContent=tr("Запуск…");
  diagnosticBusy(true);
  const timeout=parameters.options?(parameters.options.duration+30)*1000:65000;
  const timer=setTimeout(()=>{
    controller.abort();
    if(diagnosticController===controller)status.textContent=tr("Превышено время ожидания ответа сервера");
  },timeout);
  let reader,finished=false;
  try{
    const response=await fetch(mapEndpoint('api/diagnostics'),{method:'POST',headers:{'X-Netmap-Request':'1','Content-Type':'application/json'},
      body:JSON.stringify({node_id:node.id,target,command:kind,...parameters}),signal:controller.signal});
    if(!response.ok){
      if(response.status===401)handleSessionError(response);
      const data=await response.json().catch(()=>null);
      if(Array.isArray(data?.detail)&&data.detail[0]?.msg)throw new Error(serverMessage(data.detail[0].msg.replace(/^Value error, /,'')));
      throw new Error(data?.detail?apiMessage(data.detail):tr("Не удалось запустить команду (HTTP {0})",response.status));
    }
    reader=response.body.getReader();
    const decoder=new TextDecoder();
    let pending='';
    function consume(line){
      if(finished||controller.signal.aborted||diagnosticController!==controller||!line.trim())return;
      const message=JSON.parse(line);
      if(message.type==='line'||message.type==='port'){
        const follow=output.scrollHeight-output.scrollTop-output.clientHeight<40;
        const text=message.type==='port'?'TCP '+message.port+' — '+tcpStatuses[message.status]:message.text;
        output.textContent=(output.textContent+text+'\n').slice(-100000);
        if(follow)output.scrollTop=output.scrollHeight;
      }else if(message.type==='done'){
        finished=true;
        if(kind==='tcp')status.textContent=tr("Доступно портов: {0} из {1}",message.open_ports,message.total_ports);
        else status.textContent=message.returncode===0?tr("Команда завершена"):tr("Команда завершена с кодом {0}",message.returncode);
      }else if(message.type==='error'){
        finished=true;status.textContent=apiMessage(message.text);
      }else if(message.type==='start'){
        status.textContent=tr("Выполняется…");
        const sample=own(state?.nodes,node.id)?.addresses.find(item=>item.target===target);
        const old=/^DNS → ([^;]+)/.exec(sample?.detail)?.[1];
        let description=diagnosticTarget(node,target,message.port??port);
        if(message.target&&target!==message.target){
          const resolved=old&&old!==message.target?
            tr("Сейчас {0}, в последнем опросе {1} в {2} МСК",message.target,old,historyTime(sample.checked_at)):message.target;
          description+=' · '+resolved;
        }
        $('diagnostic-target').textContent=description;
      }
    }
    while(!finished){
      const {value,done}=await reader.read();pending+=decoder.decode(value||new Uint8Array(),{stream:!done});
      const lines=pending.split('\n');pending=lines.pop();for(const line of lines)consume(line);
      if(done){if(pending)consume(pending);break;}
    }
  }catch(error){
    if(!reader&&!controller.signal.aborted)status.textContent=error.message;
  }finally{
    if(reader&&!finished&&!controller.signal.aborted)status.textContent=tr("Связь прервалась до завершения команды");
    clearTimeout(timer);if(reader)await reader.cancel().catch(()=>{});
    if(diagnosticController===controller){diagnosticController=null;diagnosticBusy(false);}
  }
}
$('diagnostic-stop').addEventListener('click',stopDiagnostic);
$('diagnostic-dialog').addEventListener('close',()=>{if(!$('diagnostic-dialog').open)stopDiagnostic();});

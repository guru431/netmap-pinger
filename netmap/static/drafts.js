'use strict';

const draftForms=['node-form','edge-form','settings-form'];
const draftPrefix='netmap-draft:';
function draftKey(form){
  const dialog=form.closest('dialog');
  return [draftPrefix+(state?.map_id||1),state?.account?.username||'',dialog.id,dialog.dataset.id||''].join(':');
}
function dirtyForms(){
  return draftForms.map($).filter(form=>{
    const dialog=form.closest('dialog');
    return dialog.open&&dialog.dataset.original&&dialog.dataset.original!==JSON.stringify(formValues(form));
  });
}
function storeDrafts(){
  if(!state?.account)return;
  for(const form of dirtyForms()){
    const dialog=form.closest('dialog');
    const fields={};
    for(const input of form.querySelectorAll('input[id]:not([type=password]),select[id],textarea[id]'))
      fields[input.id]=input.type==='checkbox'?input.checked:input.value;
    const addresses=form.id==='node-form'?[...$('node-addresses').children].map(row=>
      [...row.querySelectorAll('input,textarea,select')].map(input=>input.value)):null;
    const base=addresses?draftBase:form.id==='edge-form'?edgeFields:settingsFields;
    try{sessionStorage.setItem(draftKey(form),JSON.stringify({revision:dialog.dataset.revision,fields,addresses,base}));}
    catch{/* Storage may be disabled or full. */}
  }
}
function clearDrafts(exceptUser){
  try{
    for(const key of Object.keys(sessionStorage))
      if(key.startsWith(draftPrefix)&&key.split(':')[2]!==exceptUser)sessionStorage.removeItem(key);
  }catch{}
}
let checkedDrafts=false;
function restoreDrafts(){
  if(checkedDrafts||!state?.account)return;
  checkedDrafts=true;
  const username=state.account.username;
  clearDrafts(username);
  if(!canEditMap())return;
  try{
    for(const key of Object.keys(sessionStorage)){
      if(!key.startsWith(draftPrefix+state.map_id+':'+username+':'))continue;
      const [,,,dialogId,id]=key.split(':'),draft=JSON.parse(sessionStorage.getItem(key));
      const form=draftForms.map($).find(f=>f.closest('dialog').id===dialogId);
      if(!form)continue;
      const restore=confirm(tr('Восстановить черновик карты из ревизии {0}?',draft.revision));
      sessionStorage.removeItem(key);
      if(!restore)continue;
      if(form.id==='node-form'){
        openNode(id||null);
        draftBase=draft.base;
        $('node-addresses').replaceChildren();
        for(const row of draft.addresses)addAddress(...row);
        updateAddressOrder();
      }else if(form.id==='edge-form'){openEdge(id||null);edgeFields=draft.base;}
      else{openSettings();settingsFields=draft.base;}
      for(const field of form.querySelectorAll('input[id]:not([type=password]),select[id],textarea[id]')){
        if(!Object.hasOwn(draft.fields,field.id))continue;
        field[field.type==='checkbox'?'checked':'value']=draft.fields[field.id];
      }
      const dialog=$(dialogId);
      dialog.dataset.revision=draft.revision;
      dialog.dataset.generation='-1'; // Always review restored data against the current topology.
      if(form.id==='settings-form')syncIperfSize('settings-iperf');
      if(draft.addresses){updateNetwatchControl();updateEditorAddressStates();}
    }
  }catch{/* An unavailable storage area must not prevent login. */}
}
window.addEventListener('beforeunload',event=>{
  if(dirtyForms().length){
    storeDrafts();
    event.preventDefault();
    event.returnValue=true;
  }
});

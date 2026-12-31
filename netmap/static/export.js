'use strict';

function updateExportDialog(){
  const empty=!graph.nodes.length&&!graph.edges.length;
  $('export-map').hidden=empty;
  $('export-picture').hidden=empty||(diagramView&&!graph.nodes.length);
  $('export-view').textContent=diagramView?tr("Изображение всей схемы"):tr("Изображение всей карты");
  $('export-diagram-map').hidden=!diagramView||!graph.nodes.length;
  $('export-friendly').href=mapEndpoint('api/export?format=friendly');
  $('export-json').href=mapEndpoint('api/export');
}

$('export-button').onclick=()=>{
  if(!graph)return;
  updateExportDialog();
  $('export-status').hidden=true;
  $('export-dialog').showModal();
};

function downloadExport(blob,filename){
  const url=URL.createObjectURL(blob),link=html('a');
  link.download=filename;link.href=url;link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}

function friendlyDiagramLayout(){
  return webCore('friendly',{
    revision:graph.revision,
    positions:[...diagramLayout].map(([id,{x,y}])=>[id,[x,y]]),
    captions:diagramSites.map(({name,caption})=>[name,[caption.x,caption.y]]),
    routes:[...diagramRoutes].map(([id,points])=>[id,edgeElements.get(id).from.id,points])
  });
}

function picturePDF(jpeg,width,height){
  const [before,after]=webCore('picture-pdf',[width,height,jpeg.size]);
  return new Blob([before,jpeg,after],{type:'application/pdf'});
}

async function mapPicture(bounds,format){
  const {w,h}=bounds;
  const [width,height]=webCore('picture-size',[w,h]);
  const xml=format==='svg'?exportDiagram(svg,bounds):exportDiagram(svg,bounds,width,height);
  const source=new Blob([xml],{type:'image/svg+xml;charset=utf-8'});
  if(format==='svg')return source;
  // The page's image policy permits data URLs. The SVG is self-contained.
  const image=new Image();
  image.src=await new Promise((resolve,reject)=>{
    const reader=new FileReader();
    reader.onload=()=>resolve(reader.result);
    reader.onerror=()=>reject(reader.error);
    reader.readAsDataURL(source);
  });
  await image.decode();
  const canvas=document.createElement('canvas');
  canvas.width=width;canvas.height=height;
  try{
    const context=canvas.getContext('2d',{alpha:false});
    context.drawImage(image,0,0,width,height);
    const type=format==='png'?'image/png':'image/jpeg';
    const file=await new Promise(resolve=>canvas.toBlob(resolve,type,.97));
    if(file?.type!==type)throw new Error('Image encoding failed');
    return format==='pdf'?picturePDF(file,width,height):file;
  }finally{canvas.width=canvas.height=0;}
}

async function exportFile(format){
  if(!graph)return;
  const bounds=fullMapViewport();
  if(!bounds)return;
  const dialog=$('export-dialog'),status=$('export-status');
  const filename=(diagramView?'netmap-diagram.':'netmap-map.')+format;
  dialog.setAttribute('aria-busy','true');
  const buttons=dialog.querySelectorAll('.export-formats button');
  for(const button of buttons)button.disabled=true;
  status.textContent=tr("Подготовка файла…");status.hidden=false;
  try{
    const file=format==='map'?await api('api/export/diagram',{
      method:'POST',headers:{'Content-Type':'application/json',...topologyHeaders()},
      body:JSON.stringify(friendlyDiagramLayout())
    },response=>response.blob()):await mapPicture(bounds,format);
    if(graph)downloadExport(file,filename);
    status.hidden=true;
  }catch(error){
    status.textContent=format==='map'?error.message:tr("Не удалось создать файл. Попробуйте скачать SVG.");
    if(!dialog.open)toast(status.textContent);
  }finally{
    dialog.removeAttribute('aria-busy');
    for(const button of buttons)button.disabled=false;
  }
}

for(const button of $('export-picture').querySelectorAll('[data-format]')){
  button.onclick=()=>exportFile(button.dataset.format);
}
$('export-diagram-map').onclick=()=>exportFile('map');
$('diagram-export').onclick=()=>exportFile('svg');

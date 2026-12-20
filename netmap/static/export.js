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
  const pixel=({x,y})=>[Math.round(x),Math.round(y)];
  const positions=Object.fromEntries([...diagramLayout].map(([id,node])=>[id,pixel(node)]));
  const captions=Object.fromEntries(diagramSites.map(site=>[site.name,pixel(site.caption)]));
  const bends=Object.create(null);
  for(const [id,points] of diagramRoutes){
    if(points.length<=2)continue;
    // A tree wire runs from parent to child, which can reverse the stored link.
    const from=diagramLayout.get(edgeElements.get(id).from.id);
    const distance=([x,y])=>Math.hypot(x-from.x,y-from.y);
    const corners=points.slice(1,-1).map(([x,y])=>[Math.round(x),Math.round(y)]);
    bends[id]=distance(points[0])<distance(points.at(-1))?corners:corners.reverse();
  }
  return {revision:graph.revision,positions,bends,captions};
}

// One A4 page. Embed the browser's JPEG unchanged so labels need no installed PDF fonts.
function picturePDF(jpeg,width,height){
  const [pageWidth,pageHeight]=width>height?[842,595]:[595,842];
  const scale=Math.min((pageWidth-36)/width,(pageHeight-36)/height);
  const w=width*scale,h=height*scale;
  const matrix=[w,0,0,h,(pageWidth-w)/2,(pageHeight-h)/2].map(n=>n.toFixed(3)).join(' ');
  const draw='q\n'+matrix+' cm\n/Map Do\nQ\n';
  // Only ASCII syntax and raw image bytes. The cross-reference table needs byte offsets.
  const parts=['%PDF-1.4\n'],offsets=[];
  let length=parts[0].length;
  function object(...body){
    offsets.push(length);
    const part=new Blob([offsets.length+' 0 obj\n',...body,'\nendobj\n']);
    parts.push(part);length+=part.size;
  }
  object('<< /Type /Catalog /Pages 2 0 R >>');
  object('<< /Type /Pages /Count 1 /Kids [3 0 R] >>');
  object('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 '+pageWidth+' '+pageHeight+'] '+
    '/Resources << /XObject << /Map 4 0 R >> >> /Contents 5 0 R >>');
  object('<< /Type /XObject /Subtype /Image /Width '+width+' /Height '+height+
    ' /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length '+jpeg.size+' >>\nstream\n',
    jpeg,'\nendstream');
  object('<< /Length '+draw.length+' >>\nstream\n'+draw+'endstream');
  const size=offsets.length+1;
  parts.push('xref\n0 '+size+'\n0000000000 65535 f \n');
  for(const offset of offsets)parts.push(String(offset).padStart(10,'0')+' 00000 n \n');
  parts.push('trailer\n<< /Size '+size+' /Root 1 0 R >>\nstartxref\n'+length+'\n%%EOF\n');
  return new Blob(parts,{type:'application/pdf'});
}

async function mapPicture(bounds,format){
  const {w,h}=bounds;
  // Bound both the decoded SVG and the canvas, including on mobile WebKit.
  const scale=Math.min(3,8192/Math.max(w,h),Math.sqrt(16000000/(w*h)));
  const width=Math.max(1,Math.floor(w*scale)),height=Math.max(1,Math.floor(h*scale));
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

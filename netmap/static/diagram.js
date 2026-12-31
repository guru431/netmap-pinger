'use strict';

const diagramIcon = {width:60,height:47};
const diagramLabelY = diagramIcon.height/2+3;

function diagramMeasure(fontFamily, fontScale) {
  const text = document.createElement('canvas').getContext('2d');
  const width = font => value => { text.font = font; return text.measureText(value).width; };
  return {name:width(`650 ${12*fontScale}px ${fontFamily}`),
    address:width(`${10.5*fontScale}px ui-monospace, Consolas, monospace`),
    channel:width(`650 ${8*fontScale}px ${fontFamily}`),
    caption:(value,scale)=>width(`750 ${19*fontScale*scale}px ${fontFamily}`)(value)};
}

// The browser supplies actual canvas measurements and ICU collation for the active locale.
// Measure captions after Rust has calculated their scale from the area of all device labels.
function layoutDiagram(nodes, edges, viewport) {
  const style = getComputedStyle(viewport);
  const font = Number(style.getPropertyValue('--font-scale')) || 1;
  const measure = diagramMeasure(style.fontFamily,font);
  const sites = new Set(nodes.map(node=>node.site||''));
  const [labels,scale] = webCore('diagram-metrics',{font,multisite:sites.size>1,nodes:nodes.map(node=>({
    id:node.id,site:node.site||'',kind:node.kind,name:measure.name(node.name),addresses:node.addresses.map(target=>{
      const channel = channels[own(node.address_channels,target)]?.short;
      return [target,channel,measure.address(displayTarget(target)),channel?measure.channel(channel):0];
    })
  }))});
  const captions = scale?Object.fromEntries([...sites].map(site=>[site,measure.caption(site||tr("Без площадки"),scale)])):{};
  const compare = new Intl.Collator(uiLocale,{numeric:true}).compare;
  const names = [...new Set(nodes.map(node=>node.name))].sort(compare), order = new Map();
  let rank = 0;
  names.forEach((name,i)=>{
    if(i && compare(names[i-1],name))rank++;
    order.set(name,rank);
  });
  const result = webCore('diagram',{
    font,scale,captions,aspect:innerWidth>=innerHeight?1.6:.8,
    nodes:nodes.map(({id,site,name},i)=>({id,site:site||'',order:order.get(name),rank:labels[i].rank,bounds:labels[i].bounds})),
    edges:edges.map(({id,from_id,to_id,label})=>({id,from_id,to_id,label}))
  });
  result.positions = new Map(result.positions.map(([i,position])=>[nodes[i].id,Object.assign(labels[i],position)]));
  result.routes = new Map(result.routes);
  return result;
}

function diagramText(x, y, width, height, className, ...children) {
  const field = elem('foreignObject',{x,y,width,height,class:'diagram-text','aria-hidden':'true'});
  const line = html('div',className);
  line.append(...children);
  field.append(line);
  return field;
}

function drawDiagramSite({name,caption:{x,y,width,height,scale}}, onFocus) {
  const label = name || tr("Без площадки");
  const group = elem('g',{class:`diagram-site${name?'':' unlabeled'}`});
  group.style.setProperty('--caption-scale',scale);
  const title = elem('g',{class:'diagram-site-title',tabindex:'0',role:'button','aria-label':tr("Приблизить площадку {0}", label)});
  title.append(elem('rect',{x,y,width,height,rx:4,fill:'transparent'}),
    diagramText(x,y,width,height,'diagram-site-label',html('span','diagram-ellipsis',label)));
  title.addEventListener('click',onFocus);
  title.addEventListener('keydown',event=>{
    if(event.key==='Enter'||event.key===' '){event.preventDefault();onFocus();}
  });
  group.append(title);
  return group;
}

function drawDiagramNode(group, node, layout) {
  const {width,height} = diagramIcon;
  const hit = elem('rect',{class:'diagram-symbol-hit',x:-width/2,y:-height/2,width,height,fill:'transparent'});
  const outline = elem('rect',{class:'diagram-selection',x:-width/2-4,y:-height/2-4,width:width+8,height:height+8,rx:6});
  const icon = elem('use',{class:'node-icon diagram-device-icon',href:`#${layout.symbol}`,x:-width/2,y:-height/2,width,height});
  const title = elem('title');
  const {nameWidth,nameHeight} = layout;
  const nameHit = elem('rect',{x:-nameWidth/2,y:diagramLabelY,width:nameWidth,height:nameHeight,fill:'transparent'});
  group.append(hit,outline,icon,nameHit,
    diagramText(-nameWidth/2,diagramLabelY,nameWidth,nameHeight,'diagram-name',html('span','diagram-ellipsis',node.name)),title);
  return {content:group,icon,title};
}

function drawDiagramAddress(layout, target, index) {
  const {rowHeight,rows} = layout, {x,y,width,channel} = rows[index];
  const point = elem('g',{class:'address-point diagram-address',transform:`translate(0 ${y})`});
  const hit = elem('rect',{class:'diagram-address-hit',x,y:0,width,height:rowHeight,rx:3});
  const circle = elem('circle',{class:'diagram-address-status',cx:x+5,cy:rowHeight/2,r:2.8,fill:colors.unknown});
  const labels = [html('span','diagram-target',displayTarget(target))];
  if (channel) labels.push(html('span','diagram-channel',channel));
  point.append(hit,circle,diagramText(x+12,0,width-12,rowHeight,'diagram-address-label',...labels));
  return {point,circle};
}

// Links inside a site follow the drawn tree; any other link is a straight line between the symbols.
function diagramEdgePoints(edge, from, to, layout, routes) {
  if (routes.has(edge.id)) return routes.get(edge.id);
  const start = layout.get(from.id), end = layout.get(to.id);
  return [[start.x,start.y],[end.x,end.y]];
}

function exportDiagram(source,{x,y,w,h},width=w,height=h){
  const snapshot=elem('svg',{viewBox:[x,y,w,h].join(' '),width,height});
  const defs=elem('defs'),symbols=new Map();
  snapshot.append(defs,elem('rect',{x,y,width:w,height:h,fill:getComputedStyle(source.parentElement).backgroundColor}));
  const styles=['fill','stroke','stroke-width','stroke-dasharray','stroke-linecap','stroke-linejoin',
    'opacity','font-family','font-size','font-weight','text-anchor','paint-order'];
  const paint=(from,to)=>{
    const style=getComputedStyle(from);
    for(const key of styles)to.setAttribute(key,style.getPropertyValue(key));
    if(style.display==='none')to.setAttribute('display','none');
    if(from.classList.contains('dimmed'))to.setAttribute('opacity',1);
  };
  function copy(node){
    if(node.localName==='foreignObject'){
      const label=node.firstElementChild;
      const left=Number(node.getAttribute('x')),top=Number(node.getAttribute('y'));
      const width=Number(node.getAttribute('width')),height=Number(node.getAttribute('height'));
      const align=label.classList.contains('diagram-name')?'middle':'start';
      const text=elem('text',{x:left+(align==='middle'?width/2:0),y:top+height/2,
        'dominant-baseline':'central','text-anchor':align});
      for(const span of label.children){
        const style=getComputedStyle(span);
        text.append(elem('tspan',{dx:span===label.firstElementChild?0:4,fill:style.color,
          'font-family':style.fontFamily,'font-size':style.fontSize,'font-weight':style.fontWeight,
          'font-style':style.fontStyle},span.textContent));
        if(span.scrollWidth>span.clientWidth){text.setAttribute('textLength',width);text.setAttribute('lengthAdjust','spacingAndGlyphs');}
      }
      return text;
    }
    const result=node.cloneNode(false);
    result.removeAttribute('style');
    paint(node,result);
    if(node.localName==='use'){
      const original=node.getAttribute('href').slice(1);
      const key=original+getComputedStyle(node).getPropertyValue('--device');
      if(!symbols.has(key)){
        const id='device-'+symbols.size,symbol=$(original).cloneNode(true);
        symbol.id=id;
        // Classic icons inherit the stroke of <use>. Diagram shapes use per-device CSS variables.
        if(node.classList.contains('diagram-device-icon')){
          const group=elem('g',{visibility:'hidden'});
          group.append(...symbol.children);
          node.parentNode.append(group);
          try{
            for(const shape of group.querySelectorAll('*'))paint(shape,shape);
            symbol.append(...group.children);
          }finally{group.remove();}
        }
        symbols.set(key,id);defs.append(symbol);
      }
      result.setAttribute('href','#'+symbols.get(key));
    }else if(!node.children.length)result.textContent=node.textContent;
    else for(const child of [...node.children])result.append(copy(child));
    return result;
  }
  for(const layer of source.children)snapshot.append(copy(layer));
  return new XMLSerializer().serializeToString(snapshot);
}

function drawDiagramSiteBar({points,bar}) {
  const d = `M${points[0].join(' ')} L${points[1].join(' ')} M${bar[0].join(' ')} L${bar[1].join(' ')}`;
  return elem('path',{class:'diagram-site-bar',d});
}

function drawDiagramSiteLink({sites,edges,points,label,routing}) {
  const group = elem('g',{class:'diagram-site-link',role:'button',tabindex:0});
  const fallback=routing==='shared'?tr('Общий коридор'):routing==='direct'?tr('Прямой маршрут'):'';
  if(fallback)label=[label,fallback].filter(Boolean).join(' · ');
  const d = points.map(([x,y],i)=>`${i?'L':'M'}${x} ${y}`).join(' ');
  group.append(elem('path',{class:'diagram-site-link-path',d}),
    elem('title',{},`${sites.map(name=>name||tr("Без площадки")).join(' ↔ ')}${label?' · '+label:''}`));
  group.dataset.edges = edges.join(' ');
  group.append(elem('path',{d,fill:'none',stroke:'transparent','stroke-width':14,'pointer-events':'stroke','vector-effect':'non-scaling-stroke'}));
  const open=()=>{
    const dialog=$('site-links-dialog'),list=$('site-links-list');
    list.replaceChildren();
    for(const edge of graph.edges.filter(edge=>edges.includes(edge.id))){
      const pair=[edge.from_id,edge.to_id].map(id=>graph.nodes.find(node=>node.id===id));
      const row=html('div','edge-detail');
      row.append(html('strong','',pair.map(nodeChoice).join(' ↔ ')),html('p','',edge.label));
      const show=html('button','text-button',tr("Показать оба на карте"));
      show.onclick=()=>{dialog.close();focusMapNodes(pair);};row.append(show);
      for(const node of pair){
        const button=html('button','text-button',tr("Открыть узел {0}",nodeChoice(node)));
        button.onclick=()=>{dialog.close();selectNode(node.id);};row.append(button);
      }
      list.append(row);
    }
    dialog.showModal();
  };
  group.addEventListener('click',open);
  group.addEventListener('keydown',event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();open();}});
  return group;
}

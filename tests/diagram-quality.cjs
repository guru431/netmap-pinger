'use strict';

// Runs inside the page: lays out synthetic maps of very different shapes and reports every broken rule.
// The rules hold for any map, so the layout is checked on combinations rather than on one network.
function checkDiagramQuality(runDensePerformance=false) {
  const random = seed => () => {
    seed = seed + 0x6D2B79F5 | 0;
    let t = Math.imul(seed ^ seed >>> 15, 1 | seed);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return ((t ^ t >>> 14) >>> 0) / 4294967296;
  };
  const kinds = ['Router','Switch','Server','WorkStation','Firewall','NAS','Access point','Cloud','Network printer','Camera','Phone','Device'];
  function map(name, seed, build) {
    const next = random(seed), nodes = [], edges = [];
    const node = (site, kind, addresses = 1 + Math.floor(next()*3), label = '') => {
      const id = `${name}-${nodes.length}`;
      nodes.push({id, name: label || `${site || 'node'} ${kind} ${nodes.length}`, kind, site, x: Math.floor(next()*900), y: Math.floor(next()*700),
        addresses: Array.from({length: addresses}, (_, k) => k % 4 === 3 ? `if${k}.${id}.example` : `192.0.2.${(nodes.length*7+k)%250+1}`),
        address_channels: {}, address_comments: {}, enabled: true, allow_offline: false, notes: ''});
      return id;
    };
    const link = (from, to, label = '') => { if (from !== to) edges.push({id: `${name}-e${edges.length}`, from_id: from, to_id: to, points: [], label, color: '#7894a5'}); };
    const pick = list => list[Math.floor(next()*list.length)];
    const lan = (site, count) => {
      const router = node(site, 'Router', 2), ids = [router];
      for (let i = 1; i < count; i++) {
        const id = node(site, i < 3 ? 'Switch' : pick(kinds.slice(2)));
        link(i < 3 ? router : pick(ids.slice(0, Math.min(ids.length, 3))), id);
        ids.push(id);
      }
      return ids;
    };
    build({node, link, pick, lan, next});
    return {name, nodes, edges};
  }
  const families = [
    map('no-sites', 1, ({node, link, pick, next}) => {
      const ids = [node('', 'Router')];
      for (let i = 0; i < 40; i++) { const id = node('', pick(kinds)); link(pick(ids), id); ids.push(id); }
      for (let i = 0; i < 10; i++) link(pick(ids), pick(ids));
    }),
    map('one-big-site', 2, ({lan}) => { lan('Campus', 150); }),
    map('long-chain', 11, ({node, link}) => {
      let previous=node('Campus','Router',2);
      for(let i=0;i<50;i++){
        const current=node('Campus','Switch',2);
        link(previous,current);previous=current;
      }
    }),
    map('detached-gateway', 12, ({node, link, lan}) => {
      lan('Campus',22);
      link(node('Campus','Switch',2),node('Satellite','Router',2),'WAN');
    }),
    map('many-singles', 3, ({node, link, pick, lan}) => {
      const hub = lan('Core', 10), singles = [];
      for (let i = 0; i < 30; i++) {
        const id = node(`VPS${i}`, 'Internet server', 4); singles.push(id);
        link(id, hub[0], 'OVPN'); link(id, pick(hub), 'WG');
      }
      for (let i = 0; i < 30; i++) link(singles[i], singles[(i + 7) % 30], 'mesh');
    }),
    map('operator', 4, ({node, link, pick, lan}) => {
      const sites = [['MSK', 70], ['HNM', 12], ['SK', 10], ['OFFICE', 7], ['SI', 4], ['REMOTE', 2]].map(([site, count]) => lan(site, count));
      const internet = lan('', 6);
      for (const ids of sites) link(ids[0], internet[0], 'WAN');
      link(sites[0][0], sites[1][0], 'WG'); link(sites[0][1], sites[2][0], 'WG');
      for (let i = 0; i < 14; i++) {
        const id = node(`VPS${i}`, 'Internet server', 3 + i % 4);
        for (let k = 0; k < 3; k++) link(id, pick(pick(sites).slice(0, 3)), 'OVPN');
      }
    }),
    map('full-mesh', 5, ({link, lan}) => {
      const sites = Array.from({length: 8}, (_, i) => lan(`Site ${i}`, 6));
      for (const ids of sites) { link(ids[3], ids[4]); link(ids[4], ids[5]); link(ids[5], ids[3]); }
      for (let a = 0; a < 8; a++) for (let b = a + 1; b < 8; b++) link(sites[a][0], sites[b][0], 'VPN');
    }),
    map('no-links', 6, ({node, pick}) => {
      for (let i = 0; i < 60; i++) node(`Site ${i % 5}`, pick(kinds));
    }),
    map('long-labels', 7, ({node, link, next}) => {
      const ids = [];
      for (let i = 0; i < 24; i++) ids.push(node(`Branch ${i % 3}`, kinds[i % kinds.length], Math.floor(next()*26),
        `a-device-with-a-really-long-name-${i}.branch.example.org`));
      for (let i = 1; i < 24; i++) link(ids[i - (i % 3 ? 1 : 3) < 0 ? 0 : i - (i % 3 ? 1 : 3)], ids[i]);
    }),
  ];

  window.diagramQualityMaps = families;
  const separate = (a, b) => a[2] <= b[0] || b[2] <= a[0] || a[3] <= b[1] || b[3] <= a[1];
  const crosses = ([x1, y1], [x2, y2], [l, t, r, b]) => {
    const inside = 0.5;
    if (x1 === x2) return x1 > l + inside && x1 < r - inside && Math.max(y1, y2) > t + inside && Math.min(y1, y2) < b - inside;
    return y1 > t + inside && y1 < b - inside && Math.max(x1, x2) > l + inside && Math.min(x1, x2) < r - inside;
  };
  const segments = points => points.slice(1).map((point, i) => [points[i], point]);
  const report = [];
  const fallbackFrom={column:1,row:2},fallbackTo={column:5,row:6};
  const throughCorridor=[[10,20],[50,20],[50,60]];
  const shared=routeBetweenSites((from,to,strict)=>strict?null:throughCorridor,fallbackFrom,fallbackTo,10);
  const direct=routeBetweenSites(()=>null,fallbackFrom,fallbackTo,10);
  const fallbackProblems=[];
  if(shared.routing!=='shared'||JSON.stringify(shared.points)!==JSON.stringify(throughCorridor))fallbackProblems.push('shared corridor fallback is incorrect');
  if(direct.routing!=='direct'||JSON.stringify(direct.points)!=='[[10,20],[50,60]]')fallbackProblems.push('direct fallback is incorrect');
  report.push({name:'route-fallbacks',problems:fallbackProblems,time:0,used:0});
  if(runDensePerformance){
    const denseNodes=Array.from({length:16},(_,i)=>({id:'m'+i,name:'Mesh '+i,kind:'Router',site:'S'+i,
      x:0,y:0,addresses:['192.0.2.1'],address_channels:{}}));
    const denseEdges=denseNodes.flatMap((from,i)=>denseNodes.slice(i+1).map(to=>({
      id:from.id+'-'+to.id,from_id:from.id,to_id:to.id,points:[]
    })));
    layoutDiagram(denseNodes,denseEdges,svg);
    const denseSamples=Array.from({length:3},()=>{const start=performance.now();layoutDiagram(denseNodes,denseEdges,svg);return performance.now()-start;});
    const densityTime=Math.round(denseSamples.sort((a,b)=>a-b)[1]);
    report.push({name:'dense-inter-site-performance',problems:densityTime>900?['dense routing exceeded 900 ms']:[],time:densityTime,used:0});
  }
  const crowdedLabelWidths = {'many-singles':8.5,operator:6.75};
  for (const {name, nodes, edges} of families) {
    const problems = [];
    const layout = layoutDiagram(nodes, edges, svg);
    const samples=Array.from({length:runDensePerformance?3:1},()=>{
      const started=performance.now();layoutDiagram(nodes,edges,svg);return performance.now()-started;
    });
    const time=samples.sort((a,b)=>a-b)[Math.floor(samples.length/2)];
    const again = layoutDiagram(nodes, edges, svg);
    const snapshot = value => JSON.stringify({positions: [...value.positions].map(([id, p]) => [id, p.x, p.y]),
      sites: value.sites, links: value.siteLinks.map(link => link.points), routes: [...value.routes]});
    if (snapshot(layout) !== snapshot(again)) problems.push('layout differs between runs');
    if(name==='detached-gateway'){
      const gateway=layout.positions.get(edges.at(-1).from_id);
      const bar=layout.siteBars.find(bar=>bar.site==='Campus');
      if(bar.points[0][0]!==gateway.x)problems.push('site bar does not start at the external gateway');
    }
    const labelWidth = crowdedLabelWidths[name];
    if(labelWidth){
      // These label metrics crowd the ports enough to reproduce on any browser font stack.
      const prototype = CanvasRenderingContext2D.prototype;
      const measureText = prototype.measureText;
      prototype.measureText = text => ({width:text.length*labelWidth});
      try {
        const crowded = layoutDiagram(nodes,edges,svg);
        if(crowded.siteLinks.some(link=>link.routing!=='dedicated'))problems.push('crowded ports require a fallback');
      } finally {
        prototype.measureText = measureText;
      }
    }
    const boxes = nodes.map(node => [node.id, layout.positions.get(node.id).bounds]);
    boxes.forEach(([a, boxA], i) => boxes.slice(i + 1).forEach(([b, boxB]) => { if (!separate(boxA, boxB)) problems.push(`devices ${a} and ${b} overlap`); }));
    const sites = layout.sites.map(site => site.bounds);
    sites.forEach((a, i) => sites.slice(i + 1).forEach(b => { if (!separate(a, b)) problems.push('sites overlap'); }));
    const lines = layout.siteLinks.map(link => link.points);
    const bars = new Map(layout.siteBars.map(site=>[site.site,site.bar]));
    for (const {points,routing,sites: endpoints} of layout.siteLinks) {
      const correctlyAttached = points.length>=2 && [points[0],points.at(-1)].every(([x,y],i)=>{
        const bar = bars.get(endpoints[i]);
        return bar && y===bar[0][1] && x>=bar[0][0] && x<=bar[1][0];
      });
      if (!correctlyAttached) problems.push('a link does not end at both site bars');
      if (routing==='direct') {
        if (points.length!==2) problems.push('a direct fallback is not a single segment');
        continue;
      }
      if (routing!=='dedicated' && routing!=='shared') problems.push('unknown routing mode');
      for (const [p, q] of segments(points)) {
        if (p[0] !== q[0] && p[1] !== q[1]) problems.push('a link between sites is not right-angled');
        else if (sites.some(site => crosses(p, q, site))) problems.push('a link between sites runs through a site');
      }
    }
    // Shared paths may use existing corridors. Dedicated paths cannot overlap each other.
    const runs = layout.siteLinks.flatMap(({points,routing}, index) =>
      routing==='dedicated' ? segments(points).map(([p, q])=>({index,p,q})) : []);
    runs.forEach((a, i) => runs.slice(i + 1).forEach(b => {
      if (a.index === b.index) return;
      const vertical = a.p[0] === a.q[0] && b.p[0] === b.q[0] && a.p[0] === b.p[0];
      const horizontal = a.p[1] === a.q[1] && b.p[1] === b.q[1] && a.p[1] === b.p[1];
      const axis = vertical ? 1 : 0;
      if (!vertical && !horizontal) return;
      const overlap = Math.min(Math.max(a.p[axis], a.q[axis]), Math.max(b.p[axis], b.q[axis])) -
        Math.max(Math.min(a.p[axis], a.q[axis]), Math.min(b.p[axis], b.q[axis]));
      if (overlap > 2) problems.push(`two links between sites overlap at ${a.p} – ${a.q} and ${b.p} – ${b.q}`);
    }));
    const all = [...boxes.map(([, box]) => box), ...sites, ...lines.flat().map(([x, y]) => [x, y, x, y])];
    const width = Math.max(...all.map(box => box[2])) - Math.min(...all.map(box => box[0]));
    const height = Math.max(...all.map(box => box[3])) - Math.min(...all.map(box => box[1]));
    const used = boxes.reduce((sum, [, [l, t, r, b]]) => sum + (r - l) * (b - t), 0) / (width * height);
    const aspect = innerWidth >= innerHeight ? 1.6 : .8;
    if ((layout.sites.length > 2 || name==='long-chain') && (width / height > aspect * 3 || width / height < aspect / 3)) problems.push(`diagram is ${Math.round(width)}×${Math.round(height)}`);
    if (used < .12) problems.push(`devices fill only ${Math.round(used * 100)}% of the diagram`);
    if (runDensePerformance && time > 900) problems.push(`layout took ${Math.round(time)} ms`);
    report.push({name, problems: [...new Set(problems)], time: Math.round(time), used: Math.round(used * 100)});
  }
  return report;
}

module.exports = {checkDiagramQuality};

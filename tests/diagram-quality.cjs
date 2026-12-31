'use strict';

// Runs inside the page: lays out synthetic maps of very different shapes and reports every broken rule.
// The rules hold for any map, so the layout is checked on combinations rather than on one network.
function checkDiagramQuality({families,mesh,runDensePerformance=false}) {
  window.diagramQualityMaps = families;
  const separate = (a, b) => a[2] <= b[0] || b[2] <= a[0] || a[3] <= b[1] || b[3] <= a[1];
  const crosses = ([x1, y1], [x2, y2], [l, t, r, b]) => {
    const inside = 0.5;
    if (x1 === x2) return x1 > l + inside && x1 < r - inside && Math.max(y1, y2) > t + inside && Math.min(y1, y2) < b - inside;
    return y1 > t + inside && y1 < b - inside && Math.max(x1, x2) > l + inside && Math.min(x1, x2) < r - inside;
  };
  const segments = points => points.slice(1).map((point, i) => [points[i], point]);
  const report = [];
  // The shared-corridor and direct fallback paths are exercised in diagram/routing/grid.rs.
  if(runDensePerformance){
    const {nodes:denseNodes,edges:denseEdges}=mesh;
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

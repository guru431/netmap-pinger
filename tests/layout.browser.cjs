'use strict';

// Isolated browser checks: real UI with an in-memory API, no probes or production data.
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const fs = require('node:fs/promises');
const path = require('node:path');
const {runInNewContext} = require('node:vm');
const playwrightPath = process.argv[2] || 'playwright';
const {chromium, firefox, webkit} = require(playwrightPath);
const {checkDiagramQuality} = require('./diagram-quality.cjs');
const staticRoot = path.resolve(__dirname, '../netmap/static');
const fixture = () => ({revision:1,name:'Layout test',source:'',import_notes:[],
  settings:{interval:15,timeout:1,concurrency:32,netwatch_recipient:'alerts@example.org',netwatch_minutes:10},
  nodes:[['a',100,100],['b',260,100],['c',550,240],['d',100,400]].map(([id,x,y])=>({
    id,name:id,kind:{a:'Server',b:'Router',c:'Switch',d:'Firewall'}[id],x,y,addresses:{a:['192.0.2.1','router.example'],b:['192.0.2.2'],c:['192.0.2.3','192.0.2.4'],d:['192.0.2.5']}[id],notes:id==='a'?'Template notes':'',
    enabled:id!=='a',allow_offline:id==='a',site:id==='a'?'Site B':'',
    address_comments:id==='a'?{'192.0.2.1':'LAN','router.example':'DNS\nsecondary'}:{},
    address_channels:id==='a'?{'192.0.2.1':'lan','router.example':'wan'}:{}})),
  edges:[
    {id:'internal',from_id:'a',to_id:'b',points:[[98,119],[180,50],[263,121]],label:'',color:'#7894a5'},
    {id:'external',from_id:'b',to_id:'c',points:[[257,118],[420,120],[552,262]],label:'',color:'#7894a5'},
    {id:'free',from_id:null,to_id:null,points:[[440,350],[500,400]],label:'',color:'#7894a5'},
    {id:'partial-from',from_id:'c',to_id:null,points:[[552,262],[578,286],[620,310]],label:'',color:'#7894a5'},
    {id:'partial-to',from_id:null,to_id:'d',points:[[50,460],[98,421]],label:'',color:'#7894a5'},
    {id:'new',from_id:'a',to_id:'d',points:[],label:'',color:'#7894a5'}
  ]});

async function check(browserType, mobile=false) {
  const label=`${browserType.name()} ${mobile?'touch':'desktop'}`;
  console.log(`Checking ${label}...`);
  const started=performance.now();
  const elapsed=since=>Math.round(performance.now()-since);
  // Individual actions and measured layouts keep their own tighter deadlines.
  const deadline=setTimeout(()=>{
    console.error(`Browser layout checks exceeded 120 seconds for ${label}`);
    process.exit(1);
  },120000).unref();
  let browser,passed=false;
  try {
    browser=await browserType.launch({headless:true});
    console.log(`  ${label} ${browser.version()} launched in ${elapsed(started)} ms`);
    const context = await browser.newContext({viewport:mobile?{width:390,height:844}:{width:1366,height:900},hasTouch:mobile,
      timezoneId:'Asia/Tokyo'});
    const page = await context.newPage();
    page.setDefaultTimeout(5000);
    await page.addInitScript(() => {
      const schedule = window.setTimeout.bind(window);
      // Keep the initial state load and explicit refreshes. A recurring poll can be
      // cancelled while a test reloads the page and Playwright is fulfilling its route.
      window.setTimeout = (callback, delay, ...args) => {
        if (callback === window.refreshLoop) return 0;
        return schedule(callback, delay, ...args);
      };
    });
    const errors=[];page.on('pageerror',error=>errors.push(error.message));
    let stored=fixture(),writes=0,rejectSave=false,diagnosticCalls=0,statisticsQuery;
    const networkTests=[];
    let partialAddress=false,stateUnavailable=false;
    const awaitingProbe=new Set();
    let availableWatch=null,watchRequests=0,remoteRevisions=0,heldSave=null;
    const historyQueries=[];
    let comparisonFixture=false,compareRequests=0,mailEnabled=true,queueSize=0;
    const maintenance=[];
    let account=null,generation='browser-1',reloads=1;
    const quota={maps:0,map_limit:5,targets:0,target_limit:500,archived_targets:{}};
    const directory={users:[{id:1,username:'fixture-admin',admin:true}],groups:[],members:[]};
    const maps=[{id:1,name:'Initial map',personal:false,access:'edit'},{id:2,name:'Shared map',personal:false,access:'edit'}];
    const grants=new Map();
    const policyPreviews=[];
    const assets=new Map(await Promise.all((await fs.readdir(staticRoot,{recursive:true}))
      .filter(file=>/\.(?:js|css|html|webmanifest)$/.test(file))
      .map(async file=>[file.replaceAll(path.sep,'/'),await fs.readFile(path.join(staticRoot,file))])));
    const translated=runInNewContext(assets.get('en.js').toString()+'\nnetmapEnglish');
    for(const [name, asset] of assets){
      if(!name.endsWith('.js')||name==='en.js')continue;
      for(const match of asset.toString().matchAll(/\btr\(\s*("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g)){
        const key=runInNewContext(match[1]);
        if(/[а-яё]/i.test(key))assert.ok(Object.hasOwn(translated,key),name+' missing translation: '+key);
      }
    }
    await page.route('https://netmap.test/**',async route=>{
      const url=new URL(route.request().url()),name=url.pathname;
      if(name.startsWith('/api/')&&route.request().method()!=='GET'){
        const headers=route.request().headers();
        assert.equal(headers['x-netmap-request'],'1',name);
        if(['/api/map','/api/map/preview','/api/maintenance'].includes(name)||name.includes('probe-policy')){
          assert.equal(headers['x-netmap-generation'],generation,name);
        }
        if(name==='/api/map/preview'||url.searchParams.has('import_revision')){
          assert.equal(url.searchParams.get('import_revision'),String(stored.revision));
        }
      }
      if(name==='/api/state'){
        if(url.searchParams.get('map_id')==='404')return route.fulfill({status:404,
          headers:{'X-Netmap-Error':'map-unavailable'},json:{detail:'Missing'}});
        if(stateUnavailable)return route.fulfill({status:503,body:'Fixture outage'});
        const map=account&&maps.find(map=>map.id===Number(url.searchParams.get('map_id')||1));
        const nodes=Object.fromEntries(stored.nodes.map(node=>{
          const status=!node.enabled?'paused':!node.addresses.length?'unmonitored':
            node.addresses.every(target=>awaitingProbe.has(node.id+':'+target))?'unknown':
            ({b:'down',c:node.addresses.includes('broken.example')?'error':node.addresses.length>1?'partial':'up',d:'stale'})[node.id]||'up';
          const addresses=node.addresses.map((target,i)=>{
            const sample=partialAddress&&node.id==='c'&&i===0?'partial':
              awaitingProbe.has(node.id+':'+target)&&node.enabled?'unknown':status==='partial'?(i===0?'up':'down'):status;
            return {target,status:sample,checked_at:['paused','unknown'].includes(sample)?null:sample==='stale'?40:100,rtt_ms:sample==='up'?1:null};
          });
          return [node.id,{status,addresses}];
        }));
        const known=url.searchParams.get('generation')===generation&&url.searchParams.get('revision')===String(stored.revision);
        return route.fulfill({json:{generation,revision:stored.revision,
          ...(!known&&{graph:map?{...stored,name:map.name}:stored}),nodes,server_time:100,stale_after:45,
          netwatch_mail:mailEnabled,netwatch_ready:mailEnabled&&!!stored.settings.netwatch_recipient,
          idna:{'xn--e1afmkfd.xn--p1ai':'пример.рф'},
          monitor:{last_completed:100,running:true,duration:0,completed:0,targets:0},
          ...(map&&{account,map_id:map.id,personal:map.personal,access:account.admin||map.personal?'edit':'view'})}});
      }
      if(name==='/api/maintenance'){
        if(route.request().method()==='POST'){
          const item={id:1,version:0,...route.request().postDataJSON()};
          maintenance.push(item);return route.fulfill({json:{id:item.id}});
        }
        return route.fulfill({json:{items:maintenance,generation,server_time:100}});
      }
      if(name==='/watch/navigation.json'||name==='/api/watch'){
        watchRequests++;
        return availableWatch?route.fulfill({json:availableWatch}):route.fulfill({status:503,body:'Fixture outage'});
      }
      if(name==='/api/maps'){
        if(route.request().method()==='GET')return route.fulfill({json:{maps:maps.map(m=>({archived:false,...m})),quota}});
        const map={...route.request().postDataJSON(),id:3,access:'edit'};
        maps.push(map);
        return route.fulfill({status:201,json:{id:map.id}});
      }
      if(name==='/api/maps/3/archive'){
        assert.deepEqual(route.request().postDataJSON(),{archived:true});
        maps[2].archived=true;
        quota.archived_targets[3]=quota.target_limit+1;
        return route.fulfill({json:{archived:true}});
      }
      if(name==='/api/admin/directory')return route.fulfill({json:directory});
      if(name==='/api/admin/probe-maps')return route.fulfill({json:{maps:maps.map(map=>({...map,owner:null}))}});
      if(['/api/admin/maps/2/probe-policy','/api/admin/personal-probe-policy'].includes(name)){
        return route.fulfill({json:{networks:null,revision:0,generation}});
      }
      if(name.endsWith('probe-policy/preview')){
        policyPreviews.push(name);
        return route.fulfill({json:{enabled:0,disabled:1,allowed:0,denied:1,dns:0,revision:0}});
      }
      if(name==='/api/admin/users'){
        const user={id:2,username:route.request().postDataJSON().username,admin:false};
        directory.users.push(user);
        return route.fulfill({json:user});
      }
      if(name==='/api/admin/groups'){
        const group={id:1,name:route.request().postDataJSON().name};
        directory.groups.push(group);
        return route.fulfill({json:group});
      }
      if(/^\/api\/admin\/maps\/\d+\/access$/.test(name)){
        const mapId=Number(name.split('/')[4]);
        if(route.request().method()==='GET')return route.fulfill({json:{grants:grants.get(mapId)||[]}});
        const grant=route.request().postDataJSON();
        grants.set(mapId,grant.access?[grant]:[]);
        return route.fulfill({json:{access:grant.access}});
      }
      if(name==='/api/export'){
        const map=maps.find(item=>item.id===Number(url.searchParams.get('map_id')||1));
        return route.fulfill({json:{...stored,name:map.name},
          headers:{'Content-Disposition':'attachment; filename="network-map.json"'}});
      }
      if(name==='/api/map/addresses'){
        return route.fulfill({json:{rows:route.request().postDataJSON().map(target=>
          target.includes('/')?{error:'Invalid URL'}:{target:target.toLowerCase()})}});
      }
      if(name==='/api/map'){
        if(heldSave)await heldSave;
        if(rejectSave){
          if(rejectSave==='node'){
            remoteRevisions++;
            stored={...stored,revision:stored.revision+1,
              nodes:stored.nodes.map(n=>n.id==='a'?{...n,notes:'New note from another window'}:n)};
          }
          if(rejectSave==='restart')generation='browser-'+(++reloads);
          rejectSave=false;
          return route.fulfill({status:409,headers:{'X-Netmap-Error':'revision-conflict'},json:{detail:'Test conflict'}});
        }
        const next=route.request().postDataJSON();
        assert.equal(next.revision,stored.revision);
        const prior=new Map(stored.nodes.map(node=>[node.id,node]));
        for(const node of next.nodes){
          const old=prior.get(node.id);
          for(const target of node.addresses){
            if(node.enabled&&(!old?.enabled||!old.addresses.includes(target)))awaitingProbe.add(node.id+':'+target);
          }
        }
        stored={...next,revision:next.revision+1};writes++;
        return route.fulfill({json:stored});
      }
      if(name==='/api/map/preview'){
        const next=route.request().postDataJSON(),newNode=next.nodes.find(n=>n.id==='replacement');
        assert.equal(next.revision,stored.revision);
        assert.equal(next.nodes.length,stored.nodes.length);
        assert.equal(next.edges.length,stored.edges.length);
        if(account)return route.fulfill({json:{revision:stored.revision,unchanged:true,nodes:{added:[],removed:[],changed:[]},
          edges:{added:[],removed:[],changed:[]},metadata:{},settings:{},stopped_targets:[]}});
        return route.fulfill({json:{revision:stored.revision,
          nodes:{added:[newNode],removed:[stored.nodes.find(n=>n.id==='d')],
            changed:[{before:{...newNode,x:0},after:{...newNode,x:100}}]},
          edges:{added:[],removed:[],changed:[{before:{...next.edges[0],geometry:[[0,0],[1,1]]},
            after:{...next.edges[0],geometry:[[0,0],[2,1]]}}]},
          metadata:{source:{before:'',after:'Fixture source'}},
          settings:{interval:{before:stored.settings.interval,after:next.settings.interval}},
          stopped_targets:['192.0.2.2']}});
      }
      if(name==='/api/diagnostics'){
        const request=route.request().postDataJSON();
        if(['iperf','iperf-reverse','tcp'].includes(request.command)){
          networkTests.push(request);
          const events=request.command==='tcp'?
            [{type:'port',port:22,status:'open'},{type:'port',port:443,status:'refused'},
             {type:'done',returncode:0,open_ports:1,total_ports:2}]:
            [{type:'line',text:request.command+' 8.00 Mbits/sec'},{type:'done',returncode:0}];
          return route.fulfill({contentType:'application/x-ndjson',body:events.map(row=>JSON.stringify(row)+'\n').join('')});
        }
        diagnosticCalls++;
        if(diagnosticCalls===1)return route.fulfill({status:502,contentType:'text/html',body:'<h1>Bad gateway</h1>'});
        if(diagnosticCalls===3)return route.fulfill({contentType:'application/x-ndjson',
          body:[{type:'start',target:'192.0.2.1',command:'ping'},{type:'line',text:'Reply from 192.0.2.1'},
            {type:'done',returncode:0}].map(event=>JSON.stringify(event)+'\n').join('')});
        if(diagnosticCalls===4)return route.fulfill({contentType:'application/x-ndjson',
          body:'{"type":"line","text":"First reply"}\n{"type":"do'});
        const detail=diagnosticCalls===2?'Diagnostic unavailable (test)':'Адрес не найден у выбранного узла';
        return route.fulfill({status:503,json:{detail}});
      }
      if(name==='/api/history/objects'){
        return route.fulfill({json:{server_time:100,items:[{node_id:'__incident__',node_name:'Удалённый узел',
          target:'',started_at:80,ended_at:95,last_at:90}]}});
      }
      if(name==='/api/history'){
        const query=Object.fromEntries(url.searchParams);
        historyQueries.push(query);
        if(query.node_id==='a'&&query.level==='node')return route.fulfill({json:{
          items:[],timeline:[[Number(query.since),Number(query.until),'up',1]],work_spans:[],
          summary:{observed:86400,duration:86400,states:{up:86400}},server_time:100,recorded_since:80}});
        if(query.node_id==='b')return route.fulfill({status:503,json:{detail:'Fixture error'}});
        const item={id:1,node_id:query.node_id||'a',node_name:query.node_id?'Удалённый узел':'Первый результат',
          started_at:80,ended_at:95,duration:15,status:'down',target:query.node_id?'':'192.0.2.1',
          display_start:80,display_end:95,display_duration:15};
        return route.fulfill({json:{items:[item],next_cursor:query.node_id?null:'fixture-cursor',recorded_since:80}});
      }
      if(name==='/api/operations')return route.fulfill({json:{maps:[{id:1,name:'Layout test',
        collector:{status:'ready',completed:2,targets:2,last_completed:100}}],mail:{status:'ready',queued:queueSize,oldest_age:queueSize?3000:null,last_delivered:null}}});
      if(name==='/api/netwatch/test')return route.fulfill({json:{sent:true}});
      if(name==='/api/statistics'||name==='/api/statistics/compare'){
        const measurement={sent:3,received:2,errors:1,loss:100/3,rtt_ms:{min:10,median:14,p95:18,max:20,mean:15,stddev:5}};
        const makeItem=(node_id,name,target,channel)=>({node_id,name,target,channel,site:'Site B',enabled:true,
          summary:measurement,points:[{...measurement,time:600},{...measurement,time:1200}]});
        const items=[makeItem('a','Router','router.example','wan')];
        if(comparisonFixture)items.push(makeItem('a','Router LAN','192.0.2.1','lan'));
        if(name.endsWith('/compare')){
          compareRequests++;
          return route.fulfill({json:{since:0,until:1500+compareRequests*30,step:300,items}});
        }
        statisticsQuery=Object.fromEntries(url.searchParams);
        const total=statisticsQuery.channel||statisticsQuery.target?1:9;
        return route.fulfill({json:{since:0,until:10000,step:300,total,page_size:8,items}});
      }
      const file=name==='/'?'index.html':/^\/static\/(?:[a-z0-9.]+|pwa\/manifest(?:\.en)?\.webmanifest)$/.test(name)?name.slice(8):null;
      if(file&&assets.has(file))return route.fulfill({body:assets.get(file),
        headers:name==='/'?{'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'"}:{},
        contentType:file.endsWith('.js')?'application/javascript':file.endsWith('.css')?'text/css':
          file.endsWith('.webmanifest')?'application/manifest+json':'text/html'});
      return route.fulfill({status:404,body:'Not found'});
    });
    const reloadMap=async selector=>{
      const started=Date.now();
      await page.reload({waitUntil:'domcontentloaded'});
      await page.waitForFunction(()=>typeof loading!=='undefined'&&!loading);
      await page.evaluate(async()=>{if(!online)await refresh();});
      await page.locator(selector).first().waitFor();
      return Date.now()-started;
    };
    const selection=()=>page.locator('.map-node[aria-pressed="true"]').evaluateAll(nodes=>nodes.map(n=>n.dataset.id).sort());
    const point=(x,y)=>page.locator('#map').evaluate((svg,[x,y])=>{
      const p=new DOMPoint(x,y).matrixTransform(svg.getScreenCTM());return {x:p.x,y:p.y};
    },[x,y]);
    async function clickNode(id,modifier=null,touch=false){
      const box=await page.locator(`.map-node[data-id="${id}"] .node-box`).boundingBox();
      if(modifier)await page.keyboard.down(modifier);
      try {if(touch)await page.touchscreen.tap(box.x+box.width/2,box.y+box.height/2);
        else await page.mouse.click(box.x+box.width/2,box.y+box.height/2);}
      finally {if(modifier)await page.keyboard.up(modifier);}
    }
    async function dragWorld(x,y,dx,dy,cancel=false){
      const from=await point(x,y),to=await point(x+dx,y+dy);
      await page.mouse.move(from.x,from.y);await page.mouse.down();
      await page.mouse.move(to.x,to.y,{steps:5});
      if(cancel)await page.locator('#map').dispatchEvent('pointercancel',{pointerId:await page.evaluate(()=>drag.pointerId),pointerType:'mouse'});
      await page.mouse.up();
    }
    const waitWrites=async count=>{
      await page.waitForFunction(revision=>graph?.revision===revision&&!saving,count+1+remoteRevisions);
      assert.equal(writes,count);
    };
    async function downloadPicture(view,format){
      const start=performance.now();
      let ready;
      try{
        // The download event also waits for SVG decoding and canvas encoding.
        const [file]=await Promise.all([
          page.waitForEvent('download',{timeout:15000}),
          page.locator('#export-picture [data-format="'+format+'"]').click()
        ]);
        ready=elapsed(start);
        assert.equal(file.suggestedFilename(),'netmap-'+view+'.'+format);
        return await fs.readFile(await file.path());
      }finally{
        console.log(`  ${view}.${format} export: ${ready===undefined?'no download':ready+' ms to download'}, ${elapsed(start)} ms total`);
      }
    }
    await page.goto('https://netmap.test/');
    await page.locator('.map-node').first().waitFor();
    const availabilitySymbols=page.locator('.map-node:is([data-id="b"],[data-id="c"]) .status-symbol');
    assert.deepEqual(await availabilitySymbols.allTextContents(),['','!']);
    assert.ok(await page.evaluate(()=>{
      const zone=state.timezone;
      state.timezone='America/New_York';
      const skipped=inputTime('2025-03-09T02:30'),repeated=inputTime('2025-11-02T01:30');
      state.timezone=zone;
      return Number.isNaN(skipped)&&repeated===Date.parse('2025-11-02T05:30Z')/1000;
    }));
    const beforePan=await page.evaluate(()=>view.x);
    await dragWorld(100,100,30,10);
    assert.notEqual(await page.evaluate(()=>view.x),beforePan);
    assert.equal(await page.evaluate(()=>selected),null);
    await page.locator('#fit').click();
    // Imported endpoints can sit outside today's icons; only attached ends snap to node centers.
    assert.deepEqual(await page.locator('#edge-layer .edge-path').evaluateAll(paths=>paths.map(p=>p.getAttribute('d'))),[
      'M100 100 L180 50 L260 100','M260 100 L420 120 L550 240','M440 350 L500 400',
      'M550 240 L578 286 L620 310','M50 460 L100 400','M100 100 L100 400'
    ]);
    const singleMove=await page.evaluate(()=>{
      const before=JSON.stringify(graph),moved=structuredClone(graph);
      const preview=edgePoints(graph.edges[1],new Map([['c',{dx:15,dy:10}]]));
      moveGraphNodes(moved,['c'],15,10);
      return {preview,external:moved.edges[1].points,partial:moved.edges[3].points,unchanged:JSON.stringify(graph)===before};
    });
    assert.deepEqual(singleMove,{preview:[[260,100],[420,120],[565,250]],
      external:[[260,100],[420,120],[565,250]],partial:[[565,250],[578,286],[620,310]],unchanged:true});
    await page.locator('#export-button').click();
    const jpeg=await downloadPicture('map','jpg');
    assert.equal(jpeg.readUInt16BE(0),0xffd8);
    assert.equal(jpeg.readUInt16BE(jpeg.length-2),0xffd9);
    const savedSVG=(await downloadPicture('map','svg')).toString();
    assert.ok(savedSVG.includes('M440 350 L500 400')&&savedSVG.includes('192.0.2.1'));
    await page.locator('#export-dialog [data-close]').click();
    assert.deepEqual(stored,fixture());assert.equal(writes,0);
    await page.locator('#view-diagram').click();
    assert.equal(await page.locator('#view-diagram').getAttribute('aria-pressed'),'true');
    assert.deepEqual(await availabilitySymbols.allTextContents(),['','!']);
    assert.deepEqual(await page.locator('.map-node .node-icon').evaluateAll(icons=>icons.map(icon=>icon.getAttribute('href'))),
      ['#diagram-server','#diagram-router','#diagram-switch','#diagram-firewall']);
    assert.equal(await page.locator('.diagram .node-box').count(),0);
    assert.equal(await page.locator('.diagram .diagram-symbol-hit').count(),stored.nodes.length);
    assert.ok(await page.evaluate(()=>{
      const xml=exportDiagram(svg,diagramViewport(graph.nodes));
      const doc=new DOMParser().parseFromString(xml,'image/svg+xml');
      return !doc.querySelector('parsererror,foreignObject')&&doc.querySelectorAll('symbol').length>0&&
        [...doc.querySelectorAll('use')].every(e=>doc.querySelector(e.getAttribute('href')))&&
        !xml.includes('var(--device');
    }));
    // The whole device symbol carries the node state, as the icon does on the classic map.
    assert.deepEqual(await page.locator('.diagram .map-node').evaluateAll(nodes=>nodes.map(node=>node.style.getPropertyValue('--device'))),
      ['var(--stale)','var(--down)','var(--partial)','var(--stale)']);
    const deviceFronts=await page.locator('.diagram .map-node').evaluateAll(nodes=>nodes.map(node=>getComputedStyle(node).getPropertyValue('--device-front')));
    assert.notEqual(deviceFronts[0],deviceFronts[1]);
    assert.equal(await page.locator('.diagram-status-mark, .diagram-state-ring, .diagram-more').count(),0);
    // Sites are captioned groups: no frames and no extra toolbar row.
    assert.equal(await page.locator('#diagram-tools, #diagram-group, #diagram-links, .diagram-site-area').count(),0);
    assert.equal(await page.locator('#diagram-site').isVisible(),true);
    assert.deepEqual(await page.locator('#site-layer .diagram-site').allTextContents(),['Site B','Без площадки']);
    assert.equal(await page.locator('.diagram-site-title[aria-label="Приблизить площадку Site B"]').count(),1);
    const fitWidth=await page.evaluate(()=>view.w);
    await page.locator('#diagram-overview').click();
    assert.equal(await page.locator('#map').isHidden(),true);
    await page.locator('#site-overview').getByRole('button',{name:/Site B.*Недоступность допускается/}).press('Enter');
    assert.equal(await page.locator('#site-overview').isHidden(),true);
    assert.equal(await page.locator('#diagram-site').inputValue(),'site:Site B');
    await page.locator('#diagram-site').selectOption('');
    await page.locator('.diagram-site-title[aria-label="Приблизить площадку Site B"]').click();
    assert.ok(await page.evaluate(previous=>view.w<previous,fitWidth));
    const focusedView=await page.locator('#map').getAttribute('viewBox');
    await page.locator('#export-button').click();
    const png=await downloadPicture('diagram','png');
    assert.equal(png.toString('hex',0,8),'89504e470d0a1a0a');
    assert.equal(png.readUInt32BE(16),Math.floor(fitWidth*3));
    // The red router is on another site. It must still be painted in the exported picture.
    assert.ok(await page.evaluate(async data=>{
      const image=new Image();
      image.src='data:image/png;base64,'+data;
      await image.decode();
      const canvas=document.createElement('canvas');
      canvas.width=image.width;canvas.height=image.height;
      const ctx=canvas.getContext('2d');
      ctx.drawImage(image,0,0);
      const rgba=ctx.getImageData(0,0,image.width,image.height).data;
      for(let i=0;i<rgba.length;i+=4)if(rgba[i]>150&&rgba[i]>rgba[i+1]*1.6&&rgba[i]>rgba[i+2]*1.5)return true;
      return false;
    },png.toString('base64')));
    const pdf=(await downloadPicture('diagram','pdf')).toString('latin1');
    assert.ok(pdf.startsWith('%PDF-1.4')&&pdf.includes('/Filter /DCTDecode')&&pdf.includes('/Map Do'));
    const xref=Number(pdf.match(/startxref\n(\d+)\n%%EOF/)[1]);
    assert.ok(pdf.startsWith('xref\n',xref));
    for(const [index,entry] of pdf.slice(xref).split('\n').slice(3,8).entries()){
      assert.ok(pdf.startsWith((index+1)+' 0 obj',Number(entry.slice(0,10))));
    }
    await page.locator('#export-dialog [data-close]').click();
    assert.equal(await page.locator('#map').getAttribute('viewBox'),focusedView);
    assert.equal(await page.locator('#diagram-site').inputValue(),'site:Site B');
    assert.equal(await page.locator('#edit-tools').isHidden(),true);
    await page.locator('#edit-tools-toggle').click();
    await page.locator('#add-node').click();
    assert.equal(await page.locator('#node-site').inputValue(),'Site B');
    await page.locator('#node-dialog').getByRole('button',{name:'Отмена',exact:true}).click();
    await page.locator('#diagram-site').selectOption('');
    assert.equal(await page.evaluate(()=>view.w),fitWidth);
    assert.equal(await page.locator('#edit-layout').isDisabled(),true);
    // Inside a site the router heads a tree of right-angled wires; links between sites become one
    // summary line per pair of sites. Lines with a free end stay on the classic map.
    const centres=Object.fromEntries(await page.locator('.diagram .map-node').evaluateAll(nodes=>nodes.map(node=>
      [node.dataset.id,/^translate\((\S+) (\S+)\)$/.exec(node.getAttribute('transform')).slice(1).map(Number)])));
    const routes=await page.locator('#edge-layer .edge-path').evaluateAll(paths=>paths.map(path=>
      path.getAttribute('d').split(/ ?[ML]/).filter(Boolean).map(point=>point.split(' ').map(Number))));
    assert.deepEqual([routes[0],routes[2]],[[centres.a,centres.b],[centres.a,centres.d]]);
    const wire=routes[1],[routerX,routerY]=centres.b,[switchX,switchY]=centres.c;
    assert.deepEqual([wire[0],wire.at(-1)],[[routerX-30,routerY],[switchX,switchY-23.5]]);
    assert.ok(wire.slice(1).every(([x,y],i)=>x===wire[i][0]||y===wire[i][1]),'wires inside a site are orthogonal');
    assert.deepEqual(await page.locator('#edge-layer > g').evaluateAll(groups=>groups.map(group=>group.classList.value)),
      ['diagram-link-remote','diagram-wire','diagram-link-remote']);
    assert.equal(await page.locator('#edge-layer > g.diagram-link-remote').first().isVisible(),false);
    assert.deepEqual(await page.locator('.diagram-site-link').evaluateAll(links=>links.map(link=>[link.dataset.edges,link.textContent])),
      [['internal new','Без площадки ↔ Site B · ×2']]);
    await page.locator('.diagram-site-link').press('Enter');
    assert.equal(await page.locator('#site-links-list .edge-detail').count(),2);
    await page.locator('#site-links-dialog [data-close]').click();
    assert.equal(await page.locator('.edge-open, .edge-end').count(),0);
    assert.deepEqual(await page.locator('[data-id="a"] .diagram-target').allTextContents(),['192.0.2.1','router.example']);
    assert.deepEqual(await page.locator('[data-id="a"] .diagram-channel').allTextContents(),['LAN','WAN']);
    await page.locator('.map-node[data-id="a"] .diagram-symbol-hit').click();
    // The real links of the selected device show up over the summary line.
    assert.deepEqual(await page.locator('#edge-layer > g.diagram-link-active .edge-path').evaluateAll(paths=>paths.map(path=>path.getAttribute('d'))),
      [`M${centres.a.join(' ')} L${centres.b.join(' ')}`,`M${centres.a.join(' ')} L${centres.d.join(' ')}`]);
    assert.equal(await page.locator('#edge-layer > g.diagram-link-active').first().isVisible(),true);
    assert.equal(await page.locator('#address-results .address-row').count(),2);
    await page.locator('#address-results button[aria-label="История router.example"]').click();
    assert.equal(await page.locator('#history-target').inputValue(),'router.example');
    await page.locator('#history-dialog [data-close]').first().click();
    await page.locator('#close-details').click();
    await page.locator('.diagram-address[data-target="192.0.2.1"] .diagram-address-hit').click();
    assert.equal(await page.locator('#history-target').inputValue(),'192.0.2.1');
    await page.locator('#history-dialog [data-close]').first().click();
    const arranged=await page.locator('.diagram .map-node').evaluateAll(nodes=>nodes.map(node=>node.getAttribute('transform')));
    await reloadMap('.diagram-address');
    assert.equal(await page.locator('#view-diagram').getAttribute('aria-pressed'),'true');
    assert.deepEqual(await page.locator('.diagram .map-node').evaluateAll(nodes=>nodes.map(node=>node.getAttribute('transform'))),arranged);
    const screenshotDir=process.env.NETMAP_BROWSER_OUTPUT_DIR;
    if(screenshotDir){
      await fs.mkdir(screenshotDir,{recursive:true});
      await page.screenshot({path:path.join(screenshotDir,`${browserType.name()}-${mobile?'touch':'desktop'}-diagram.png`)});
    }
    await page.locator('#view-classic').click();
    assert.equal(await page.locator('#diagram-site').isHidden(),true);
    assert.equal(await page.locator('#edge-layer .edge-path').first().getAttribute('d'),'M100 100 L180 50 L260 100');
    assert.deepEqual(stored,fixture());assert.equal(writes,0);
    // Invalid report URLs neither consume the ten visible slots nor inflate the remainder.
    await page.waitForFunction(()=>watchNavigationError);
    const valid=Array.from({length:12},(_,i)=>({url:'/watch/2026-11-15.html#object-'+i.toString(16).padStart(16,'0'),
      day:'2026-11-15',start:1,end:2,sources:['check']}));
    availableWatch={version:1,identities:{'192.0.2.1':['test-router'],'router.example':['test-router']},
      objects:{'test-router':[{...valid[0],url:'javascript:alert(1)'},...valid]}};
    const beforeRetry=watchRequests;
    await page.evaluate(async()=>{
      watchRetryAt=0;
      selectNode('a');
      await Promise.all([loadWatchNavigation(),loadWatchNavigation()]);
    });
    assert.equal(watchRequests,beforeRetry+1);
    const watchBox=page.locator('#watch-links');
    assert.equal(await watchBox.locator('a').count(),10);
    await watchBox.getByRole('button',{name:'Показать ещё (2)'}).click();
    assert.equal(await watchBox.locator('a').count(),12);
    const focused=await page.evaluate(()=>document.activeElement.getAttribute('href'));
    assert.equal(focused,valid[10].url);
    await page.evaluate(async()=>{await refresh();await refresh();});
    assert.equal(await page.evaluate(()=>document.activeElement.getAttribute('href')),focused);
    assert.equal(await watchBox.locator('a').count(),12);
    const fresh={...valid[0],url:'/watch/2026-12-09.html#object-0000000000000020',day:'2026-12-09'};
    availableWatch.objects['test-router'].unshift(fresh);
    await page.evaluate(async()=>{watchRetryAt=0;await loadWatchNavigation();});
    assert.equal(await watchBox.locator('a').first().getAttribute('href'),fresh.url);
    availableWatch=null;
    await page.evaluate(async()=>{watchRetryAt=0;await loadWatchNavigation();});
    assert.equal(await watchBox.locator('a').first().getAttribute('href'),fresh.url);
    assert.match(await page.locator('#watch-index-status').textContent(),/Последняя загрузка/);
    await page.locator('#close-details').click();
    const incidentSources=await page.evaluate(()=>{
      const row={day:'2026-11-15',url:'/watch/2026-11-15.html#object-0000000000000000',observed_from:0,observed_until:86400};
      const index=readWatchNavigation({version:2,identities:{},objects:{host:[
        {...row,source:'zabbix',start:100,end:120},{...row,source:'mikrotik',start:80000,end:80010},
        {...row,source:'checks',start:85000,end:null}
      ]}});
      const old=readWatchNavigation({version:1,identities:{},objects:{host:[{...row,start:0,end:86400,sources:['zabbix']}]}});
      return [
        watchLinks(index,'host',{since:110,until:115}).map(issue=>issue.sources),
        watchLinks(index,'host',{since:300,until:400}).map(issue=>issue.sources),
        watchLinks(index,'host',{since:85010,until:85020}).map(issue=>issue.sources),
        watchLinks(index,'host',{since:86410,until:86420}).map(issue=>issue.sources),
        watchLinks(old,'host',{since:110,until:115}).map(issue=>issue.sources),
        watchLinks(old,'host',null).map(issue=>issue.sources)
      ];
    });
    assert.deepEqual(incidentSources,[[['zabbix']],[],[['checks']],[],[],[['zabbix']]]);
    const historyBounds=await page.evaluate(()=>{
      historyItems=[{id:1,node_name:'a',target:'192.0.2.1',status:'down',started_at:100,ended_at:145,
        duration:45,display_start:112,display_end:120,display_duration:8},
        {id:2,node_name:'a',target:'192.0.2.1',status:'down',started_at:100,ended_at:119,
          duration:19,display_start:112,display_end:119,display_duration:7,next_status:'gap'}];
      historyWindow=[112,120];
      $('history-node').replaceChildren(new Option('a','a'));$('history-target').replaceChildren(new Option('192.0.2.1','192.0.2.1'));
      drawHistory();
      const cells=$('history-rows').querySelector('tr').children;
      const interval=$('history-timeline').lastElementChild;
      return {ended:cells[4].textContent===historyTime(145),duration:cells[5].textContent,
        width:interval.getAttribute('width'),caption:interval.querySelector('title').textContent,
        gapLabel:$('history-event-2').children[4].querySelector('small').textContent};
    });
    assert.equal(historyBounds.ended,true);
    assert.equal(historyBounds.duration,'45 с');
    assert.equal(historyBounds.width,'1000');
    assert.match(historyBounds.caption,/В выбранном окне: 8 с/);
    assert.equal(historyBounds.gapLabel,'последний замер перед пропуском измерений');
    assert.deepEqual(await page.evaluate(()=>{
      historyDisplay={server_time:118};
      historyItems=[{id:1,status:'down',started_at:100,ended_at:114},
        {id:2,status:'up',started_at:114,ended_at:null}];
      drawHistoryTimeline();
      return [...$('history-timeline').children].map(rect=>[
        Math.round(+rect.getAttribute('x')),Math.round(+rect.getAttribute('width'))]);
    }),[[333,667],[0,333]]);
    assert.ok(await page.evaluate(()=>{
      historyWindow=[0,10000];
      historyDisplay={server_time:10000,timeline:[[9999,10000,'up',1],[9998,9999,'down',3]]};
      drawHistoryTimeline();
      const last=$('history-timeline').lastElementChild;
      last.dispatchEvent(new KeyboardEvent('keydown',{key:' '}));
      const visible=last.getAttribute('fill')===colors.down&&+last.getAttribute('x')+ +last.getAttribute('width')<=1000;
      historyDisplay=null;
      return visible&&!$('timeline-status').hidden&&$('history-ticks').childElementCount===3;
    }));
    await page.evaluate(()=>runDiagnostic(graph.nodes[0],'192.0.2.1','ping'));
    assert.equal(await page.locator('#diagnostic-status').textContent(),'Не удалось запустить команду (HTTP 502)');
    await page.evaluate(()=>runDiagnostic(graph.nodes[0],'192.0.2.1','ping'));
    assert.equal(await page.locator('#diagnostic-status').textContent(),'Diagnostic unavailable (test)');
    await page.evaluate(()=>runDiagnostic(graph.nodes[0],'192.0.2.1','ping'));
    assert.equal(await page.locator('#diagnostic-status').textContent(),'Команда завершена');
    assert.match(await page.locator('#diagnostic-output').textContent(),/Reply from 192\.0\.2\.1/);
    await page.evaluate(()=>runDiagnostic(graph.nodes[0],'192.0.2.1','ping'));
    assert.equal(await page.locator('#diagnostic-status').textContent(),'Связь прервалась до завершения команды');
    assert.equal(await page.locator('#diagnostic-output').textContent(),'First reply\n');
    await page.locator('#diagnostic-dialog [data-close]').first().click();
    await page.locator('#diagnostic-dialog').waitFor({state:'hidden'});
    if(await page.locator('#edit-tools').isHidden())await page.locator('#edit-tools-toggle').click();
    await page.locator('#edit-layout').click();
    if(mobile)await page.locator('#group-select').click();
    await clickNode('a',null,mobile);await clickNode('b',mobile?null:'Control',mobile);
    assert.deepEqual(await selection(),['a','b']);
    await dragWorld(100,100,40,30);await waitWrites(1);
    // Browsers quantize screen coordinates; the whole group must share the exact delta.
    const dx=stored.nodes[0].x-100,dy=stored.nodes[0].y-100;
    assert.ok(Math.abs(dx-40)<1&&Math.abs(dy-30)<1);
    assert.deepEqual(stored.nodes.map(n=>[n.x,n.y]),[[100+dx,100+dy],[260+dx,100+dy],[550,240],[100,400]]);
    assert.deepEqual(stored.edges[0].points,[[100+dx,100+dy],[180+dx,50+dy],[260+dx,100+dy]]);
    assert.deepEqual(stored.edges[1].points,[[260+dx,100+dy],[420,120],[550,240]]);
    assert.deepEqual(stored.edges[2].points,fixture().edges[2].points);
    assert.deepEqual(await selection(),['a','b']);
    const internalPath=await page.locator('#edge-layer .edge-path').first().getAttribute('d');
    assert.equal(internalPath,stored.edges[0].points.map(([x,y],i)=>`${i?'L':'M'}${x} ${y}`).join(' '));
    await page.locator('.map-node[data-id="a"]').focus();
    await page.keyboard.press('ArrowRight');await waitWrites(2);
    await page.keyboard.press('Shift+ArrowDown');await waitWrites(3);
    assert.deepEqual(stored.nodes.slice(0,2).map(n=>[n.x,n.y]),[[101+dx,110+dy],[261+dx,110+dy]]);
    const {x:ax,y:ay}=stored.nodes[0],{x:bx,y:by}=stored.nodes[1];
    const beforeCancel=structuredClone(stored);
    const movedPath=await page.locator('#edge-layer .edge-path').first().getAttribute('d');
    await dragWorld(ax,ay,20,20,true);
    assert.deepEqual(stored,beforeCancel);assert.equal(writes,3);
    assert.equal(await page.locator('.map-node[data-id="a"]').getAttribute('transform'),`translate(${ax} ${ay})`);
    assert.equal(await page.locator('#edge-layer .edge-path').first().getAttribute('d'),movedPath);
    console.log('  move, edges, arrows and pointer cancellation passed');
    rejectSave=true;
    await dragWorld(ax,ay,20,20);
    await page.waitForFunction(()=>!saving);
    await page.locator('#toast').filter({hasText:'Test conflict'}).waitFor();
    assert.deepEqual(stored,beforeCancel);
    assert.equal(await page.locator('.map-node[data-id="a"]').getAttribute('transform'),`translate(${ax} ${ay})`);
    console.log('  conflict rollback passed');
    await page.keyboard.press('Escape');assert.deepEqual(await selection(),[]);
    if(!mobile)await page.keyboard.down('Shift');
    await dragWorld(60,55,300,130);
    if(!mobile)await page.keyboard.up('Shift');
    assert.deepEqual(await selection(),['a','b']);assert.equal(writes,3);
    await clickNode('b',mobile?null:'Shift',mobile);assert.deepEqual(await selection(),['a']);
    await clickNode('b',mobile?null:'Meta',mobile);assert.deepEqual(await selection(),['a','b']);
    if(mobile)await page.locator('#toggle-list').click();
    await page.locator('#search').fill('c');
    await page.locator('#visible-selection').waitFor();
    await page.keyboard.press('ArrowRight');assert.equal(writes,3);
    await page.locator('#search').fill('');
    if(mobile)await page.locator('#collapse-list').click();
    await page.locator('#settings-button').click();
    await page.locator('#settings-name').press('ArrowRight');assert.equal(writes,3);
    await page.locator('#settings-dialog [data-close]').first().click();
    if(mobile&&browserType===chromium){
      const session=await context.newCDPSession(page);
      const a=await point(ax,ay),b=await point(bx,by);
      await session.send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[{...a,id:1}]});
      await session.send('Input.dispatchTouchEvent',{type:'touchMove',touchPoints:[{x:a.x+15,y:a.y+15,id:1}]});
      await session.send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:[{x:a.x+15,y:a.y+15,id:1},{...b,id:2}]});
      await session.send('Input.dispatchTouchEvent',{type:'touchMove',touchPoints:[{x:a.x-20,y:a.y+15,id:1},{x:b.x+20,y:b.y,id:2}]});
      await session.send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});
      assert.equal(writes,3);assert.deepEqual(stored,beforeCancel);
      assert.equal(await page.locator('.map-node[data-id="a"]').getAttribute('transform'),`translate(${ax} ${ay})`);
    }
    if(screenshotDir){
      await fs.mkdir(screenshotDir,{recursive:true});
      await page.screenshot({path:path.join(screenshotDir,`${browserType.name()}-${mobile?'touch':'desktop'}.png`)});
    }
    // The diagram arranges devices itself: switching to it ends the move mode and saves nothing.
    await page.locator('#view-diagram').click();
    assert.equal(await page.locator('#edit-layout').getAttribute('aria-pressed'),'false');
    assert.equal(await page.locator('#edit-layout').isDisabled(),true);
    assert.equal(await page.locator('#group-select').isHidden(),true);
    assert.equal(await page.locator('#map').evaluate(map=>map.classList.contains('editing')),false);
    await page.locator('#view-classic').click();
    assert.equal(await page.locator('#edit-layout').isDisabled(),false);
    assert.equal(writes,3);
    await reloadMap('.map-node');
    assert.equal(await page.locator('.map-node[data-id="b"]').getAttribute('transform'),`translate(${bx} ${by})`);
    assert.equal(await page.locator('#edge-layer .edge-path').first().getAttribute('d'),
      stored.edges[0].points.map(([x,y],i)=>`${i?'L':'M'}${x} ${y}`).join(' '));
    assert.equal(await page.locator('#layout-help').isVisible(),false);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true);
    partialAddress=true;
    await page.evaluate(()=>refresh());
    await clickNode('c',null,mobile);
    await page.locator('#edit-node').click();
    assert.equal(await page.locator('.editor-address-state').first().evaluate(badge=>badge.classList.contains('partial')),true);
    stateUnavailable=true;
    await page.evaluate(()=>refresh());
    assert.equal(await page.locator('.editor-state-label').first().textContent(),'Устарело');
    await page.locator('#node-dialog [data-close]').first().click();
    stateUnavailable=partialAddress=false;
    await page.evaluate(()=>refresh());
    await page.locator('#close-details').click();
    const beforeDuplicate=structuredClone(stored),original=beforeDuplicate.nodes[0];
    await clickNode('a',null,mobile);
    const duplicateButton=page.getByRole('button',{name:'Дублировать',exact:true});
    const buttonFits=await duplicateButton.evaluate(button=>{
      const box=button.getBoundingClientRect(),panel=button.closest('aside').getBoundingClientRect();
      return box.x>=panel.x&&box.right<=panel.right&&box.right<=window.innerWidth;
    });
    assert.equal(buttonFits,true);
    await duplicateButton.click();
    assert.equal(await page.locator('#node-dialog-title').textContent(),'Копия узла');
    assert.equal(await page.locator('#node-name').inputValue(),'a (копия)');
    assert.equal(await page.locator('#node-kind').inputValue(),original.kind);
    assert.deepEqual(await page.locator('.address-input').evaluateAll(inputs=>inputs.map(input=>input.value)),original.addresses);
    assert.deepEqual(await page.locator('.comment-input').evaluateAll(inputs=>inputs.map(input=>input.value)),['LAN','DNS\nsecondary']);
    assert.equal(await page.locator('#node-notes').inputValue(),original.notes);
    assert.equal(await page.locator('#node-enabled').isChecked(),false);
    assert.equal(await page.locator('#node-allow-offline').isChecked(),true);
    assert.equal(await page.locator('#node-netwatch').isChecked(),true);
    assert.equal(await page.locator('#node-netwatch').isDisabled(),true);
    assert.equal(await page.locator('#delete-node').isVisible(),false);
    assert.deepEqual(await page.locator('.editor-state-label').allTextContents(),['Нет данных','Нет данных']);
    if(screenshotDir)await page.screenshot({path:path.join(screenshotDir,`${browserType.name()}-${mobile?'touch':'desktop'}-duplicate.png`)});
    await page.locator('#node-dialog').getByRole('button',{name:'Отмена',exact:true}).click();
    assert.deepEqual(stored,beforeDuplicate);assert.equal(writes,3);
    await duplicateButton.click();
    await page.locator('#node-name').fill('New router');
    assert.equal(await page.locator('#node-iperf-port').inputValue(),'5201');
    await page.locator('#node-iperf-port').fill('5501');
    await page.locator('#node-tcp-ports').fill('22, 443, 22');
    await page.locator('.address-input').first().fill('192.0.2.2');
    await page.locator('.comment-input').first().fill('New LAN');
    await page.locator('#node-enabled').check();
    assert.equal(await page.locator('#node-netwatch').isDisabled(),true);
    await page.locator('#node-allow-offline').uncheck();
    await page.locator('#node-netwatch').uncheck();
    rejectSave='restart';
    await page.locator('#node-dialog button[type="submit"]').click();
    await page.locator('#node-dialog').getByRole('alert').filter({hasText:'Проверьте изменения'}).waitFor();
    assert.match(await page.locator('#node-dialog').ariaSnapshot(),/Проверьте изменения/);
    assert.equal(await page.locator('#node-dialog').isVisible(),true);
    assert.equal(await page.locator('#node-name').inputValue(),'New router');
    assert.deepEqual(stored,beforeDuplicate);
    await page.locator('#node-dialog button[type="submit"]').click();await waitWrites(4);
    const copy=stored.nodes.at(-1);
    assert.equal(stored.nodes.length,beforeDuplicate.nodes.length+1);
    assert.notEqual(copy.id,original.id);
    assert.deepEqual(copy,{...original,id:copy.id,name:'New router',addresses:['192.0.2.2','router.example'],
      address_comments:{'192.0.2.2':'New LAN','router.example':'DNS\nsecondary'},address_channels:{'192.0.2.2':'lan','router.example':'wan'},
      iperf_port:5501,tcp_ports:[22,443],enabled:true,allow_offline:false,netwatch:false,x:copy.x,y:copy.y});
    assert.ok(beforeDuplicate.nodes.every(n=>Math.abs(n.x-copy.x)>40||Math.abs(n.y-copy.y)>70));
    assert.deepEqual(stored.nodes.slice(0,-1),beforeDuplicate.nodes);
    assert.deepEqual(stored.edges,beforeDuplicate.edges);
    assert.equal(await page.locator('#detail-name').textContent(),copy.name);
    assert.equal(await page.locator('#detail-status').textContent(),'Ещё не проверен');
    assert.equal(await page.locator('#detail-netwatch').textContent(),'Netwatch выключен');
    await reloadMap(`.map-node[data-id="${copy.id}"]`);
    await clickNode('a',null,mobile);await page.locator('#edit-node').click();
    assert.equal(await page.locator('#node-name').inputValue(),original.name);
    assert.equal(await page.locator('#delete-node').isVisible(),true);
    await page.locator('#node-name').fill('Original renamed');
    await page.locator('.address-input').nth(1).fill('192.0.2.1');
    await page.locator('#node-dialog button[type="submit"]').click();
    await page.locator('#node-dialog').getByRole('alert').filter({hasText:'обозначают одну цель'}).waitFor();
    await page.locator('.address-input').nth(1).fill('router.example');
    rejectSave='node';
    await page.locator('#node-dialog button[type="submit"]').click();
    await page.locator('#node-conflict').getByText('Стало — New note from another window').waitFor();
    assert.equal(await page.locator('#node-notes').inputValue(),original.notes);
    await page.locator('#node-dialog').getByRole('button',{name:'Подтвердить сохранение'}).click();await waitWrites(5);
    assert.deepEqual(stored.nodes[0],{...original,name:'Original renamed',notes:'New note from another window',netwatch:true});
    assert.deepEqual(stored.nodes.at(-1),copy);
    if(await page.locator('#edit-tools').isHidden())await page.locator('#edit-tools-toggle').click();
    await page.locator('#add-node').click();
    assert.equal(await page.locator('#node-name').inputValue(),'');
    assert.equal(await page.locator('#node-netwatch').isChecked(),true);
    assert.equal(await page.locator('#node-netwatch').isEnabled(),true);
    assert.equal(await page.locator('#node-dialog').getAttribute('data-template-id'),'');
    assert.equal(await page.locator('.address-input').count(),1);
    assert.equal(await page.locator('.address-input').inputValue(),'');
    await page.locator('#node-dialog').getByRole('button',{name:'Отмена',exact:true}).click();
    const originalEdge=structuredClone(stored.edges.find(edge=>edge.id==='partial-from'));
    const edgeHit=page.locator('#edge-layer .edge-hit').nth(3);
    await edgeHit.press('Enter');
    await page.locator('#edge-label').fill('Ломаная');
    await page.locator('#edge-dialog button[type="submit"]').click();await waitWrites(6);
    assert.deepEqual(stored.edges[3],{...originalEdge,label:'Ломаная'});
    await edgeHit.press('Enter');
    await page.locator('#edge-to').selectOption('d');
    await page.locator('#edge-dialog button[type="submit"]').click();await waitWrites(7);
    const attached=stored.nodes.find(node=>node.id==='d');
    assert.deepEqual(stored.edges[3],{...originalEdge,to_id:'d',label:'Ломаная',
      points:[...originalEdge.points.slice(0,-1),[attached.x,attached.y]]});
    const replacement=structuredClone(stored);
    replacement.nodes.find(n=>n.id==='d').id='replacement';
    replacement.nodes.find(n=>n.id==='replacement').name='Новый узел';
    const revisedCopy=replacement.nodes.find(n=>n.id===copy.id);
    revisedCopy.addresses=revisedCopy.addresses.filter(address=>address!=='192.0.2.2');
    delete revisedCopy.address_comments['192.0.2.2'];
    for(const edge of replacement.edges)for(const end of ['from_id','to_id'])if(edge[end]==='d')edge[end]='replacement';
    replacement.settings.interval=25;
    const upload=()=>page.locator('#import-file').setInputFiles({name:'map.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(replacement))});
    await upload();await page.locator('#import-dialog').waitFor();
    const preview=await page.locator('#import-changes').textContent();
    assert.match(preview,/Новый узел \[replacement\].*d \[d\].*15 → 25.*Адреса, которые перестанут проверяться192\.0\.2\.2/s);
    assert.match(preview,/Fixture source/);
    assert.equal(await page.locator('.import-geometry polyline').count(),2);
    await page.locator('#import-changes summary').first().click();
    assert.match(await page.locator('#import-changes details[open]').textContent(),/Было — 0.*Стало — 100/s);
    assert.equal(writes,7);
    await page.locator('#import-dialog').getByRole('button',{name:'Отмена',exact:true}).click();
    assert.equal(writes,7);
    await upload();await page.locator('#import-dialog').waitFor();
    await page.locator('#apply-import').click();await waitWrites(8);
    assert.deepEqual(stored,{...replacement,revision:replacement.revision+1});
    if(await page.locator('#close-details').isVisible())await page.locator('#close-details').click();
    await page.locator('#history-button').click();
    await page.locator('#history-rows').getByText('Первый результат').waitFor();
    await page.locator('#history-node').selectOption('b');
    await page.locator('#history-summary').getByText(/Fixture error/).waitFor();
    assert.equal(await page.locator('#history-rows tr').count(),0);
    assert.equal(await page.locator('#history-more').isVisible(),false);
    await page.locator('#history-dialog summary:has-text("Поиск по истории узлов и адресов")').click();
    await page.locator('#history-search').fill('удалённый');
    await page.locator('#history-search-form button').click();
    await page.locator('#history-search-results button').first().click();
    await page.locator('#history-rows').getByText('Удалённый узел').waitFor();
    assert.equal(historyQueries.at(-1).node_id,'__incident__');
    assert.equal(historyQueries.at(-1).cursor,undefined);
    await page.locator('#history-timeline').waitFor();
    await page.evaluate(()=>{$('history-dialog').close();openHistory('a');});
    const coverageBar=page.locator('#history-timeline rect').first();
    await coverageBar.waitFor();
    assert.equal(Number(historyQueries.at(-1).until)-Number(historyQueries.at(-1).since),86400);
    assert.equal(Number(historyQueries.at(-1).until),100);
    assert.ok(await coverageBar.evaluate(el=>{
      const svg=el.closest('svg'),bounds=el.getBoundingClientRect();
      return Math.abs(bounds.width-svg.clientWidth)<1&&Math.abs(bounds.height-svg.clientHeight)<1;
    }));
    await page.locator('#history-from').fill('1970-01-01T03:00:20');
    for(const id of ['history-share','history-download','history-more'])assert.ok(await page.locator('#'+id).isHidden());
    await page.locator('#history-dialog [data-close]').click();
    await page.locator('#settings-button').click();
    const recipient=page.getByLabel('Почта для уведомлений');
    const minutes=page.getByLabel('Задержка уведомления об обрыве, минут');
    assert.equal(await recipient.inputValue(),'alerts@example.org');
    assert.equal(await minutes.inputValue(),'10');
    for(const field of [minutes,page.locator('#settings-interval'),page.locator('#settings-timeout')]){
      const original=await field.inputValue();
      await field.fill('');
      assert.ok(await field.evaluate(input=>input.validity.valueMissing&&!input.form.checkValidity()));
      await field.fill(original);
    }
    assert.ok(await page.evaluate(()=>[...Object.keys(edgeValues()),...Object.keys(settingsValues())]
      .every(id=>$(id)?.form===$(id.startsWith('edge-')?'edge-form':'settings-form'))));
    await page.locator('#netwatch-test').click();
    await page.locator('#netwatch-test-status').getByText('Пробное письмо отправлено').waitFor();
    await page.locator('#operations-button').click();
    await page.locator('#operations-results').getByText('Layout test').waitFor();
    await page.locator('#operations-dialog [data-close]').click();
    await recipient.fill('alerts+map@example.org');
    assert.equal(await page.locator('#netwatch-test').isDisabled(),true);
    assert.equal(await page.locator('#netwatch-test-status').isVisible(),false);
    await minutes.fill('3');
    await page.locator('#settings-iperf-protocol').selectOption('udp');
    await page.locator('#settings-iperf-streams').fill('2');
    await page.locator('#settings-iperf-duration').fill('15');
    await page.locator('#settings-iperf-bandwidth_mbps').fill('8');
    await page.locator('#settings-iperf-block_size').fill('1200');
    await page.locator('#settings-dialog').getByRole('button',{name:'Сохранить'}).click();
    await waitWrites(9);
    await reloadMap('.map-node');
    await page.locator('#settings-button').click();
    assert.equal(await recipient.inputValue(),'alerts+map@example.org');
    assert.equal(await minutes.inputValue(),'3');
    await page.locator('#settings-dialog').getByRole('button',{name:'Отмена'}).click();
    const savedIperf={protocol:'udp',streams:2,duration:15,bandwidth_mbps:8,block_size:1200};
    assert.deepEqual(stored.settings.iperf,savedIperf);
    await page.evaluate(id=>selectNode(id),copy.id);
    const diagnostic=page.locator('#diagnostic-dialog');
    const target={node_id:copy.id,target:'router.example'};
    await page.getByRole('button',{name:'iperf3: router.example',exact:true}).click();
    assert.equal(networkTests.length,0);
    assert.match(await diagnostic.locator('#diagnostic-target').textContent(),/5501/);
    assert.ok(await diagnostic.evaluate(el=>el.scrollWidth<=el.clientWidth));
    await diagnostic.getByRole('button',{name:'Прямой тест'}).click();
    await diagnostic.getByText('iperf 8.00 Mbits/sec').waitFor();
    assert.deepEqual(networkTests[0],{...target,command:'iperf',options:savedIperf});
    await diagnostic.locator('#run-iperf-protocol').selectOption('tcp');
    await diagnostic.locator('#run-iperf-streams').fill('4');
    await diagnostic.locator('#run-iperf-duration').fill('5');
    await diagnostic.locator('#run-iperf-bandwidth_mbps').fill('0');
    await diagnostic.locator('#run-iperf-block_size').fill('');
    await diagnostic.getByRole('button',{name:'Обратный тест'}).click();
    await diagnostic.getByText('iperf-reverse 8.00 Mbits/sec').waitFor();
    assert.deepEqual(networkTests[1],{...target,command:'iperf-reverse',
      options:{protocol:'tcp',streams:4,duration:5,bandwidth_mbps:0,block_size:null}});
    await diagnostic.locator('[data-close]').first().click();
    await page.getByRole('button',{name:'TCP-порты: router.example',exact:true}).click();
    const ports=diagnostic.locator('#run-tcp-ports');
    assert.equal(await ports.inputValue(),'22, 443');
    await ports.fill('65536');
    await diagnostic.getByRole('button',{name:'Проверить порты'}).click();
    assert.ok(await ports.evaluate(input=>!input.validity.valid));
    await ports.fill('22, 443');
    await diagnostic.getByRole('button',{name:'Проверить порты'}).click();
    await diagnostic.getByText('Доступно портов: 1 из 2').waitFor();
    assert.match(await diagnostic.locator('pre').textContent(),/TCP 22 — Доступен\nTCP 443 — Соединение отклонено/);
    assert.deepEqual(networkTests[2],{...target,command:'tcp',ports:[22,443]});
    await diagnostic.locator('[data-close]').first().click();
    await page.locator('#close-details').click();
    assert.deepEqual(stored.settings.iperf,savedIperf);
    assert.equal(writes,9);
    await page.locator('#statistics-button').click();
    const statistics=page.locator('#statistics-dialog');
    const plot=statistics.locator('canvas');
    await plot.waitFor();
    await statistics.getByRole('button',{name:'Далее'}).click();
    await statistics.getByText('Страница 2 из 2').waitFor();
    assert.equal(statisticsQuery.page,'2');
    await statistics.getByLabel('Площадка').selectOption('site:Site B');
    await statistics.getByLabel('Канал').selectOption('wan');
    await statistics.getByLabel('Период').selectOption('1y');
    await plot.waitFor();
    assert.deepEqual(statisticsQuery,{period:'1y',page:'1',site:'Site B',channel:'wan'});
    await plot.press('Shift+ArrowLeft');
    assert.ok(await plot.evaluate(p=>p.range?.[1]>p.range?.[0]));
    await plot.press('End');
    await plot.press('ArrowLeft');
    assert.match(await statistics.locator('.statistics-cursor').textContent(),/Нет измерений/);
    if(mobile){
      const before=await statistics.locator('.statistics-cursor').textContent();
      await plot.tap({position:{x:5,y:12}});
      assert.notEqual(await statistics.locator('.statistics-cursor').textContent(),before);
    }
    assert.equal(await statistics.evaluate(dialog=>dialog.scrollWidth<=dialog.clientWidth),true);
    if(screenshotDir)await page.screenshot({path:path.join(screenshotDir,`${browserType.name()}-${mobile?'touch':'desktop'}-statistics.png`)});
    await statistics.getByRole('button',{name:'Закрыть'}).click();
    await clickNode('a');
    await page.getByRole('button',{name:'График router.example'}).click();
    await plot.waitFor();
    assert.deepEqual(statisticsQuery,{period:'1y',page:'1',node_id:'a',target:'router.example'});
    if(!mobile){
      comparisonFixture=true;
      await page.evaluate(()=>loadStatistics());
      const choices=statistics.locator('.statistics-select input');
      await choices.nth(0).check();await choices.nth(1).check();
      await statistics.locator('#statistics-compare').click();
      const comparison=statistics.locator('#statistics-comparison');
      const comparisonPlot=comparison.locator('canvas');
      await comparisonPlot.waitFor();
      await comparisonPlot.scrollIntoViewIfNeeded();
      const size=await comparisonPlot.boundingBox();
      await page.mouse.move(size.x+size.width*.25,size.y+12);
      await page.mouse.down();
      await page.mouse.move(size.x+size.width*.75,size.y+12,{steps:4});
      await page.mouse.up();
      assert.ok(await comparisonPlot.evaluate(p=>Math.abs(p.range[1]-p.range[0]-765)<12));
      await comparisonPlot.press('End');
      await comparisonPlot.press('ArrowLeft');
      const cursor=await comparison.locator('.statistics-cursor').textContent();
      await comparison.getByLabel('Адрес для истории').selectOption('1');
      await comparison.getByRole('button',{name:'История за интервал'}).click();
      await page.locator('#history-rows').getByText('Удалённый узел').waitFor();
      assert.equal(historyQueries.at(-1).target,'192.0.2.1');
      assert.equal(historyQueries.at(-1).since,'1200');
      assert.equal(historyQueries.at(-1).until,'1500');
      await page.locator('#history-dialog [data-close]').click();
      assert.equal(await comparison.locator('.statistics-cursor').textContent(),cursor);
      const refreshed=page.waitForRequest(request=>new URL(request.url()).pathname==='/api/statistics/compare');
      await statistics.locator('#statistics-filters button[type="submit"]').click();await refreshed;
      await comparisonPlot.waitFor();
      assert.equal(compareRequests,2);
      await statistics.locator('#statistics-selected button').last().click();
      assert.equal(await statistics.locator('#statistics-selected button').count(),1);
      assert.equal(await comparison.isHidden(),true);
      comparisonFixture=false;
    }
    await statistics.getByRole('button',{name:'Закрыть'}).click();
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true);

    const settings=page.locator('#settings-dialog');
    const openAppearance=async()=>{
      await page.locator('#settings-button').click();
      await page.locator('#settings-appearance-tab').click();
      await page.locator('#appearance-scale').locator('option').first().waitFor({state:'attached'});
    };
    const scale=page.locator('#appearance-scale'),font=page.locator('#appearance-font');
    const language=page.locator('#interface-language');
    const readAppearance=()=>page.evaluate(()=>{
      const root=document.documentElement;
      return {language:root.lang,theme:root.dataset.theme,zoom:getComputedStyle(root).zoom,
        font:getComputedStyle(root).fontSize};
    });
    const fitViewport=()=>page.evaluate(()=>{
      const workspace=document.querySelector('.workspace').getBoundingClientRect();
      const header=document.querySelector('.topbar').getBoundingClientRect();
      return workspace.bottom<=innerHeight+1&&workspace.bottom>=innerHeight-1&&header.right<=innerWidth;
    });

    await openAppearance();
    assert.equal(await language.inputValue(),'ru');
    const zone=page.locator('#interface-zone');
    const zoneLabels=page.locator('[data-zone-label]');
    await zone.selectOption('local');
    assert.ok((await zoneLabels.allTextContents()).every(label=>label.endsWith('Asia/Tokyo')));
    assert.equal(await page.evaluate(()=>zonedInput(0)),'1970-01-01T09:00');
    assert.equal(await scale.locator('option[value="50"]').isDisabled(),mobile);
    await settings.locator('[data-preview="dark"]').click();
    await font.press('End');
    assert.equal(await page.locator('#appearance-font-value').textContent(),'150%');
    assert.equal(await fitViewport(),true);
    const scaleValue=mobile?'75':'50';
    await scale.selectOption(scaleValue);
    const preferences={language:'ru',theme:'dark',zoom:mobile?'0.75':'0.5',font:'21px'};
    assert.deepEqual(await readAppearance(),preferences);
    assert.equal(await fitViewport(),true);
    await language.selectOption('en');
    await page.waitForFunction(()=>document.documentElement.lang==='en');
    await page.locator('.map-node').first().waitFor();
    assert.deepEqual(await readAppearance(),{...preferences,language:'en'});
    assert.equal(await page.locator('label[for=history-from]').textContent(),'Start, Asia/Tokyo');
    assert.equal(await page.locator('#settings-button').textContent(),'Settings');
    assert.equal(await page.locator('#search').getAttribute('placeholder'),'Name or any IP…');
    assert.equal(await page.locator('.map-node[data-id="replacement"] .node-name').textContent(),'Новый узел');
    assert.equal(await page.locator('link[rel="manifest"]').getAttribute('href'),'static/pwa/manifest.en.webmanifest');
    if(mobile)await page.setViewportSize({width:320,height:640});
    await page.getByRole('button',{name:'Diagram',exact:true}).click();
    assert.equal(await page.locator('.map-node[data-id="replacement"] .diagram-name').textContent(),'Новый узел');
    assert.equal(await fitViewport(),true);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth),true);
    if(screenshotDir)await page.screenshot({path:path.join(screenshotDir,`${browserType.name()}-${mobile?'touch':'desktop'}-diagram-dark.png`)});

    await page.locator('#statistics-button').click();
    await plot.waitFor();
    assert.equal(await statistics.locator('#statistics-title').textContent(),'ICMP statistics');
    assert.equal(await statistics.locator('#statistics-page').textContent(),'Page 1 of 2');
    assert.deepEqual(await plot.evaluate(canvas=>[...canvas.getContext('2d').getImageData(0,0,1,1).data]),[24,33,42,255]);
    await statistics.getByRole('button',{name:'Close'}).click();
    await page.evaluate(()=>runDiagnostic(graph.nodes[0],'192.0.2.1','ping'));
    assert.equal(await page.locator('#diagnostic-status').textContent(),'The selected node does not have that address');
    await page.locator('#diagnostic-dialog [data-close]').first().click();

    await openAppearance();
    await zone.selectOption('server');
    assert.ok((await zoneLabels.allTextContents()).every(label=>label.endsWith('MSK')));
    assert.equal(await scale.inputValue(),scaleValue);
    assert.equal(await font.inputValue(),'150');
    assert.equal(await settings.locator('input[value="dark"]').isChecked(),true);
    await page.locator('#appearance-reset').click();
    assert.deepEqual(await readAppearance(),{language:'en',theme:'dark',zoom:'1',font:'14px'});
    await settings.locator('[data-preview="light"]').click();
    await language.selectOption('ru');
    await page.waitForFunction(()=>document.documentElement.lang==='ru');
    await page.locator('.map-node').first().waitFor();
    assert.deepEqual(await readAppearance(),{language:'ru',theme:'light',zoom:'1',font:'14px'});
    assert.equal(writes,9);
    assert.deepEqual(errors,[]);

    // Several sites, stacked imported coordinates, long names and up to ten addresses per device.
    const dense = fixture();
    dense.revision = stored.revision+1;
    dense.nodes = []; dense.edges = [];
    const kinds = ['Router','Switch','Server','WorkStation','Firewall','NAS','Access point','Cloud','Network printer','Camera','Phone','Device'];
    for (const [site,count] of [['North',1],['East',3],['South',8],['West',14],['Core',40],['',6]]) {
      for (let i=0; i<count; i++) {
        const n=dense.nodes.length, id=`n${n}`, kind=kinds[n%kinds.length];
        const addresses=Array.from({length:n%11},(_,k)=>k%3===2?`interface-${k}.device-${n}.long-site-name.example`:`192.0.2.${(n*11+k)%250+1}`);
        dense.nodes.push({id,name:`${site||'Unlabeled'} ${kind} ${i+1}`,kind,site,addresses,notes:'',enabled:true,allow_offline:false,
          x:n%2?200:100+(n%7)*40,y:n%2?170:100+Math.floor(n/7)*35,address_comments:{},
          address_channels:Object.fromEntries(addresses.slice(0,2).map((target,k)=>[target,k?'wan':'lan']))});
      }
    }
    const firstOf = {};
    dense.nodes.forEach((node,index)=>{
      const previous=dense.nodes[index-1];
      if (previous?.site===node.site) dense.edges.push({id:`e${index}`,from_id:previous.id,to_id:node.id,points:[],label:'',color:'#7894a5'});
      firstOf[node.site] ??= node.id;
    });
    for (const site of Object.keys(firstOf)) if (site!=='Core') dense.edges.push({id:`up-${site}`,from_id:firstOf[site],to_id:firstOf.Core,points:[],label:'uplink',color:'#3b82f6'});
    dense.edges.push({id:'loose',from_id:firstOf.North,to_id:null,points:[[100,100],[140,140]],label:'',color:'#7894a5'});
    stored = dense;
    const firstLoad=await reloadMap('.diagram .map-node');
    const separate=(a,b)=>a[2]<=b[0]||b[2]<=a[0]||a[3]<=b[1]||b[3]<=a[1];
    const diagramBoxes=()=>page.locator('.diagram .map-node').evaluateAll(nodes=>nodes.map(node=>{
      const box=node.getBBox(), {e:x,f:y}=node.transform.baseVal.getItem(0).matrix;
      return {id:node.dataset.id,box:[x+box.x,y+box.y,x+box.x+box.width,y+box.y+box.height]};
    }));
    const placed=await diagramBoxes();
    for (const [i,a] of placed.entries()) for (const b of placed.slice(i+1)) assert.ok(separate(a.box,b.box),`${a.id} and ${b.id} overlap`);
    const groups=await page.evaluate(()=>diagramSites.map(({name,bounds})=>({name,bounds})));
    assert.deepEqual(groups.map(group=>group.name).sort(),['','Core','East','North','South','West']);
    for (const [i,a] of groups.entries()) for (const b of groups.slice(i+1)) assert.ok(separate(a.bounds,b.bounds),`sites ${a.name} and ${b.name} overlap`);
    const siteOf=Object.fromEntries(dense.nodes.map(node=>[node.id,node.site]));
    for (const {id,box} of placed) {
      // getBBox() reports single-precision values.
      const [left,top,right,bottom]=groups.find(group=>group.name===siteOf[id]).bounds.map((value,i)=>value+(i<2?-.01:.01));
      assert.ok(box[0]>=left&&box[1]>=top&&box[2]<=right&&box[3]<=bottom,`${id} lies outside its site group`);
    }
    assert.equal(await page.locator('#site-layer .diagram-site').count(),6);
    assert.equal(await page.locator('#edge-layer > g').count(),dense.edges.filter(edge=>edge.from_id&&edge.to_id).length);
    if(screenshotDir)await page.screenshot({path:path.join(screenshotDir,`${browserType.name()}-${mobile?'touch':'desktop'}-diagram-dense.png`)});
    const secondLoad=await reloadMap('.diagram .map-node');
    console.log(`  dense map reloads: ${firstLoad} ms, ${secondLoad} ms`);
    assert.deepEqual(await diagramBoxes(),placed);
    const layoutTime=await page.evaluate(()=>{
      const nodes=Array.from({length:500},(_,i)=>({id:`p${i}`,name:`Perf node ${i}`,kind:'Server',site:`Site ${i%8}`,
        x:(i%25)*40,y:Math.floor(i/25)*40,addresses:['192.0.2.1','192.0.2.2'],address_channels:{}}));
      const edges=nodes.slice(1).map((node,i)=>({id:`pe${i}`,from_id:nodes[i].id,to_id:node.id,points:[]}));
      layoutDiagram(nodes,edges,svg);
      const samples=Array.from({length:3},()=>{const start=performance.now();layoutDiagram(nodes,edges,svg);return performance.now()-start;});
      return samples.sort((a,b)=>a-b)[1];
    });
    console.log(`  diagram layout of 500 nodes: ${Math.round(layoutTime)} ms`);
    if(process.env.NETMAP_CHECK_PERF==='1')assert.ok(layoutTime<500,`diagram layout took ${layoutTime} ms`);
    for (const {name,problems,time,used} of await page.evaluate(checkDiagramQuality,process.env.NETMAP_CHECK_PERF==='1'&&browserType.name()==='chromium'&&!mobile)) {
      if(['many-singles','dense-inter-site-performance'].includes(name))console.log(`  ${name} layout: ${time} ms`);
      assert.deepEqual(problems,[],`diagram rules broken on the "${name}" map (${time} ms, ${used}% filled)`);
    }
    await page.locator('#view-classic').click();
    assert.deepEqual(await page.locator('.map-node').evaluateAll(nodes=>nodes.map(node=>node.getAttribute('transform'))),
      dense.nodes.map(node=>`translate(${node.x} ${node.y})`));
    assert.equal(writes,9);

    account=directory.users[0];
    await page.goto('https://netmap.test/?map=2');
    await page.locator('#maps-button').waitFor();
    assert.equal(new URL(await page.locator('.brand').evaluate(el=>el.href)).searchParams.get('map'),'2');
    assert.equal(await page.locator('#maps-button').textContent(),'Shared map · общая · № 2');
    await page.locator('#export-button').click();
    assert.equal(await page.locator('#export-friendly').getAttribute('href'),'api/export?format=friendly&map_id=2');
    assert.equal(await page.locator('#export-json').getAttribute('href'),'api/export?map_id=2');
    await page.locator('#export-dialog [data-close]').click();
    await page.evaluate(()=>previewImport(JSON.stringify(graph),graph.revision,topologyEpoch));
    const exportLink=page.locator('#import-export');
    assert.ok(await page.locator('#apply-import').isDisabled());
    assert.equal(await exportLink.getAttribute('href'),'api/export?map_id=2');
    let savedMap;
    if(browserType.name()==='firefox'){
      const downloading=page.waitForEvent('download');
      await exportLink.click();
      savedMap=JSON.parse(await fs.readFile(await (await downloading).path(),'utf8'));
    }else{
      savedMap=await exportLink.evaluate(async link=>(await fetch(link.href)).json());
    }
    assert.equal(savedMap.name,'Shared map');
    assert.equal(savedMap.revision,stored.revision);
    assert.deepEqual(savedMap.nodes,stored.nodes);
    await page.locator('#import-dialog [data-close]').first().click();
    await page.locator('#settings-button').click();
    await settings.getByRole('button',{name:'Пользователи',exact:true}).click();
    await settings.getByLabel('Логин',{exact:true}).fill('fixture-viewer');
    await settings.getByLabel('Начальный пароль').fill('synthetic-passphrase');
    await settings.getByRole('button',{name:'Создать аккаунт'}).click();
    await settings.locator('#account-list').getByText('fixture-viewer').waitFor();
    await settings.locator('#probe-policy-button').click();
    const policyDialog=page.locator('#probe-policy-dialog'),policyPreview=policyDialog.locator('#probe-policy-preview');
    await policyPreview.click();
    await policyDialog.getByText('запретятся: 1',{exact:false}).waitFor();
    await policyDialog.locator('#probe-policy-map').selectOption('default');
    await policyDialog.locator('[type=submit]:enabled').waitFor();
    assert.equal(await policyPreview.isHidden(),true);
    const attemptedPreview=await policyPreview.evaluate(button=>{
      const request=window.fetch;
      let called=false;
      window.fetch=(...args)=>{called=true;return request(...args);};
      try{button.click();return called;}finally{window.fetch=request;}
    });
    assert.equal(attemptedPreview,false);
    assert.deepEqual(policyPreviews,['/api/admin/maps/2/probe-policy/preview']);
    await policyDialog.locator('[data-close]').first().click();
    await settings.getByRole('button',{name:'Группы',exact:true}).click();
    await settings.getByLabel('Название новой группы').fill('Operators');
    await settings.getByRole('button',{name:'Создать группу'}).click();
    await settings.locator('#group-members').getByLabel('fixture-viewer').waitFor();
    await settings.locator('[data-close]').first().click();
    await page.locator('#maps-button').click();
    const mapsDialog=page.locator('#maps-dialog');
    await mapsDialog.getByRole('button',{name:'Доступ к текущей карте'}).click();
    const accessDialog=page.getByRole('dialog',{name:'Доступ к текущей карте'});
    assert.equal(await accessDialog.locator('#access-map-name').textContent(),'Shared map');
    for(const [kind,id,name] of [['group',1,'Группа · Operators'],['user',2,'Пользователь · fixture-viewer']]){
      await accessDialog.getByLabel('Пользователь или группа').selectOption(`${kind}:${id}`);
      await accessDialog.getByRole('button',{name:'Сохранить доступ'}).click();
      await accessDialog.getByText(`${name} · Просмотр`,{exact:true}).waitFor();
      assert.deepEqual([...grants],[[2,[{kind,principal_id:id,access:'view'}]]]);
      await accessDialog.getByRole('button',{name:'Отозвать'}).click();
      await accessDialog.getByText(`${name} · Просмотр`,{exact:true}).waitFor({state:'hidden'});
      assert.deepEqual(grants.get(2),[]);
    }
    await accessDialog.locator('[data-close]').click();
    await page.locator('#maps-button').click();
    await mapsDialog.getByLabel('Название новой карты').fill('My map');
    await mapsDialog.getByRole('button',{name:'Создать карту'}).click();
    await page.waitForURL('**/?map=3');
    assert.equal(maps[2].personal,true);
    await page.locator('#maps-button').click();
    assert.equal(await mapsDialog.getByRole('button',{name:'Доступ к текущей карте'}).count(),0);
    await mapsDialog.locator('[data-map-archive="3"]').click();
    await mapsDialog.getByRole('button',{name:/Вернуть из архива/,disabled:true}).waitFor();
    assert.ok(await mapsDialog.evaluate(dialog=>dialog.contains(document.activeElement)));
    await mapsDialog.locator('[data-close]').click();

    await page.evaluate(()=>{
      openNode();
      $('node-name').value='Session draft';
      $('node-addresses').querySelector('.address-input').value='192.0.2.90';
      $('node-addresses').querySelector('.comment-input').value='Recovered note';
      handleSessionError({status:401});
    });
    await page.locator('#login-dialog').waitFor();
    page.once('dialog',dialog=>dialog.accept());
    await page.reload();
    await page.locator('#node-dialog').waitFor();
    assert.equal(await page.locator('#node-name').inputValue(),'Session draft');
    assert.equal(await page.locator('.comment-input').first().inputValue(),'Recovered note');
    await page.locator('#node-dialog').getByRole('button',{name:'Отмена'}).click();

    account=directory.users[1];
    await page.goto('https://netmap.test/?map=2');
    await page.locator('#maps-button').waitFor();
    await page.locator('#settings-button').click();
    assert.equal(await settings.getByRole('button',{name:/^(Пользователи|Группы)$/}).count(),0);
    await settings.getByRole('button',{name:'Аккаунт',exact:true}).click();
    await settings.getByText('fixture-viewer').waitFor();
    await settings.getByRole('button',{name:'Сменить пароль'}).click();
    assert.equal(await page.locator('#password-username').inputValue(),'fixture-viewer');
    await page.locator('#password-cancel').click();
    await page.locator('#maps-button').click();
    assert.equal(await mapsDialog.getByRole('button',{name:'Доступ к текущей карте'}).count(),0);
    await mapsDialog.getByRole('button',{name:'Создать карту'}).waitFor();
    await page.route('**/api/state?**',route=>route.fulfill({status:404,body:'Unknown route'}),{times:1});
    await page.evaluate(()=>refresh());
    assert.ok(await page.evaluate(()=>graph&&state.map_id===2&&$('maps-dialog').open&&!$('unavailable-map').open));
    if(browserType.name()==='chromium'){
      account=null;stored={...fixture(),revision:10};
      await page.goto('https://netmap.test/');
      await page.locator('.map-node[data-id="a"]').waitFor();
      for(const conflict of [false,true]){
        await page.evaluate(()=>openNode('a'));
        await page.locator('#node-name').fill('Saving another node');
        let release;
        heldSave=new Promise(resolve=>{release=resolve;});
        const request=page.waitForRequest(req=>req.url().endsWith('/api/map')&&req.method()==='PUT');
        try{
          await page.locator('#node-form button[type=submit]').click();
          await request;
          assert.equal(await page.locator('#node-dialog [data-close]').first().isDisabled(),true);
          await page.keyboard.press('Escape');
          assert.equal(await page.locator('#node-dialog').isVisible(),true);
          await page.evaluate(()=>$('node-dialog').close());
          await page.evaluate(()=>openNode('b'));
          await page.locator('#node-name').fill('Unsubmitted draft');
          rejectSave=conflict;
        }finally{release();heldSave=null;}
        await page.waitForFunction(()=>!saving);
        assert.equal(await page.locator('#node-dialog').isVisible(),true);
        assert.equal(await page.locator('#node-name').inputValue(),'Unsubmitted draft');
        assert.equal(await page.locator('#node-conflict').isHidden(),true);
        assert.equal(await page.locator('#node-edit-error').textContent(),'');
        page.once('dialog',dialog=>dialog.accept());
        await page.locator('#node-dialog [data-close]').first().click();
      }
      await page.evaluate(()=>openNode('b'));
      await page.locator('#node-name').fill('My draft survives rollback');
      stored={...fixture(),revision:2};
      await page.evaluate(()=>refresh());
      assert.equal(await page.evaluate(()=>graph.revision),2);
      assert.equal(await page.locator('#node-name').inputValue(),'My draft survives rollback');
      await page.locator('#node-form button[type=submit]').click();
      await page.locator('#node-conflict').waitFor();
      page.once('dialog',dialog=>dialog.accept());
      await page.locator('#node-dialog [data-close]').first().click();
      stored={...fixture(),revision:3};
      stored.nodes.forEach(node=>{node.site='Склад';});
      stored.nodes.find(node=>node.id==='b').addresses=[];
      stored.nodes.find(node=>node.id==='c').addresses=['broken.example'];
      await page.evaluate(()=>refresh());
      for(const [id,visual,label] of [['a','optional','Мониторинг приостановлен'],['b','unmonitored','Без мониторинга'],['c','error','Ошибка проверки']]){
        const status=await page.evaluate(id=>{
          selectNode(id);
          return {list:listElements.get(id).dot.className,map:nodeElements.get(id).icon.style.color,
            detail:$('detail-status').textContent};
        },id);
        assert.equal(status.list,'dot '+visual);
        assert.equal(status.map,{optional:'var(--stale)',unmonitored:'var(--quiet)',error:'var(--probe-error)'}[visual]);
        assert.equal(status.detail,label);
      }
      await page.locator('#close-details').click();
      await page.locator('#view-diagram').click();
      await page.locator('#diagram-overview').click();
      await page.locator('#site-overview [data-site="Склад"]').press('Enter');
      await page.locator('#edit-tools-toggle').click();
      await page.locator('#add-node').click();
      assert.equal(await page.locator('#node-site').inputValue(),'Склад');
      await page.locator('#node-dialog [data-close]').first().click();
      await page.locator('#edit-tools-toggle').click();
      await page.locator('#diagram-overview').click();
      await page.evaluate(()=>selectNode('b'));
      await page.locator('#focus-node').press('Enter');
      assert.equal(await page.locator('#map').isVisible(),true);
      assert.equal(await page.evaluate(()=>document.activeElement.dataset.id),'b');
      const bounds=()=>page.locator('#zoom-in').boundingBox();
      await page.locator('#zoom-in').click();
      const zoomed=await page.evaluate(()=>({...view}));
      stored.revision++;stored.settings.interval=45;
      await page.evaluate(()=>refresh());
      assert.deepEqual(await page.evaluate(()=>view),zoomed);
      await page.locator('#view-classic').click();
      await page.locator('#edit-tools-toggle').click();
      await page.locator('#edit-layout').click();
      if(mobile){
        for(const id of ['view-classic','edit-layout','group-select','add-node']){
          assert.ok((await page.locator('#'+id).boundingBox()).height>=43.9,id);
        }
        await page.setViewportSize({width:844,height:390});
        assert.ok((await page.locator('#map').boundingBox()).height>90);
        await page.setViewportSize({width:390,height:844});
      }
      await page.locator('#edit-layout').click();
      const beforeDelete=structuredClone(stored);
      await page.evaluate(()=>openNode('a'));
      const address=page.locator('#node-addresses .address-input').first();
      await address.fill(' ');
      await page.locator('#node-form button[type=submit]').click();
      assert.equal(await address.evaluate(el=>el===document.activeElement),true);
      assert.deepEqual(stored,beforeDelete);
      await address.fill('192.0.2.1');
      await address.evaluate(el=>{
        const clipboardData=new DataTransfer();
        clipboardData.setData('text/plain','192.0.2.7\n192.0.2.1\nhttps://bad.example\n192.0.2.8');
        el.dispatchEvent(new ClipboardEvent('paste',{clipboardData,cancelable:true}));
      });
      await page.locator('#paste-preview button').first().click();
      assert.deepEqual(await page.locator('#node-addresses .address-input').evaluateAll(fields=>fields.map(el=>el.value)),
        ['192.0.2.1','192.0.2.7','192.0.2.8','router.example']);
      assert.equal(await page.locator('#node-addresses .comment-input').first().inputValue(),'LAN');
      page.once('dialog',dialog=>dialog.dismiss());
      await page.keyboard.press('Escape');
      assert.ok(await page.locator('#node-dialog').isVisible());
      page.once('dialog',dialog=>dialog.accept());
      await page.locator('#delete-node').click();
      await page.locator('#undo-map').waitFor();
      assert.ok(!stored.nodes.some(node=>node.id==='a'));
      await page.locator('#undo-map').click();
      await page.locator('#undo-map').waitFor({state:'hidden'});
      assert.deepEqual(stored,{...beforeDelete,revision:beforeDelete.revision+2});
      await page.evaluate(()=>openEdge());
      await page.locator('#edge-to').selectOption('c');
      await page.locator('#edge-from').selectOption('d');
      await page.locator('#edge-label').fill('Saved draft');
      stored.revision++;
      await page.evaluate(()=>refresh());
      await page.locator('#edge-form [type=submit]').click();
      assert.equal(await page.locator('#edge-to').inputValue(),'c');
      assert.equal(await page.locator('#edge-label').inputValue(),'Saved draft');
      await page.locator('#edge-form [type=submit]').click();
      await page.locator('#edge-dialog').waitFor({state:'hidden'});
      assert.equal(stored.edges.at(-1).label,'Saved draft');
      await page.locator('#edit-tools-toggle').click();
      await page.locator('#view-diagram').click();
      await page.locator('#settings-button').click();
      await page.locator('#settings-name').fill('Unsaved map');
      await page.locator('[data-settings-section=appearance]').click();
      page.once('dialog',dialog=>dialog.dismiss());
      await language.selectOption('en');
      assert.equal(await language.inputValue(),'ru');
      assert.equal(await page.locator('#settings-name').inputValue(),'Unsaved map');
      page.once('dialog',dialog=>dialog.accept());
      await settings.locator('[data-close]').first().click();
      if(mobile){
        assert.ok((await bounds()).width>=43.9&&(await bounds()).height>=43.9);
        await openAppearance();
        await scale.selectOption('75');
        await settings.locator('[data-close]').first().click();
        assert.ok((await bounds()).width>=43.9&&(await bounds()).height>=43.9);
        stored.revision++;
        stored.nodes.find(node=>node.id==='d').site='Площадка с длинным названием';
        await page.evaluate(()=>refresh());
        await page.setViewportSize({width:320,height:640});
        await openAppearance();
        await scale.selectOption('100');
        await font.press('End');
        await settings.locator('[data-close]').first().click();
        const selectorFits=()=>page.locator('#diagram-site').evaluate(el=>
          el.getBoundingClientRect().right<=innerWidth+.5&&document.documentElement.scrollWidth<=innerWidth);
        assert.ok(await selectorFits());
        await openAppearance();
        await language.selectOption('en');
        await page.waitForFunction(()=>document.documentElement.lang==='en');
        await page.locator('.diagram .map-node').first().waitFor();
        assert.ok(await selectorFits());
      }
      if(!mobile){
        mailEnabled=false;queueSize=1;
        stored=fixture();
        stored.nodes[0].kind='';
        stored.nodes[0].addresses.push('xn--e1afmkfd.xn--p1ai');
        await page.goto('https://netmap.test/');
        await page.locator('.map-node').first().waitFor();
        await page.locator('#toggle-list').click();
        assert.ok(await page.locator('#search').evaluate(el=>el===document.activeElement));
        const filter=page.locator('#filter');
        const rows=page.locator('#node-list .node-button:visible');
        for(const [status,id] of [['down','b'],['partial','c']]){
          await page.evaluate(status=>{state.nodes.a.status=status;updateState();},status);
          const counter=page.locator('#summary [data-filter="'+status+'"]');
          assert.equal(await counter.locator('strong').textContent(),'1');
          await counter.click();
          assert.deepEqual(await rows.evaluateAll(items=>items.map(item=>item.dataset.id)),[id]);
          await filter.selectOption('all');
          await filter.selectOption(status);
          assert.deepEqual(await rows.evaluateAll(items=>items.map(item=>item.dataset.id)),[id]);
          await filter.selectOption(status+'-all');
          assert.equal(await rows.count(),2);
        }
        await filter.selectOption('all');
        await page.evaluate(()=>refresh());
        for(const target of ['пример.рф','xn--e1afmkfd.xn--p1ai']){
          await page.locator('#search').fill(target);
          assert.equal(await page.locator('#node-list .node-button:visible').count(),1);
        }
        await page.evaluate(()=>openNode('a'));
        assert.equal(await page.locator('#node-kind').inputValue(),'');
        await page.locator('#node-notes').fill('Edited');
        await page.locator('#node-form button[type=submit]').click();
        await page.locator('#node-dialog').waitFor({state:'hidden'});
        assert.equal(stored.nodes[0].kind,'');
        await page.locator('#settings-button').click();
        assert.ok(await page.locator('#netwatch-test').isDisabled());
        await recipient.fill('new@example.org');
        await page.locator('#mail-warning').getByText(/50 мин/).waitFor();
        await page.locator('#mail-log').click();
        await page.locator('#operations-dialog [data-close]').click();
        assert.equal(await recipient.inputValue(),'new@example.org');
        await settings.getByRole('button',{name:'Отмена',exact:true}).click();
        await page.evaluate(()=>openHistory('a'));
        await page.locator('#maintenance-panel summary').click();
        await page.locator('#maintenance-target').waitFor();
        assert.equal(await page.locator('#maintenance-target').inputValue(),'node:a');
        await page.locator('[data-work="range"]').click();
        assert.ok(await page.evaluate(()=>['from','until'].every((name,index)=>
          $('maintenance-'+name).value===zonedInput(historyWindow[index],true))));
        await page.locator('#maintenance-from').fill('1970-01-01T03:02');
        await page.locator('#maintenance-until').fill('1970-01-01T03:03');
        await page.locator('#maintenance-reason').fill('Future work');
        await page.locator('#maintenance-form button[type=submit]').click();
        await page.locator('#maintenance-upcoming').getByText(/Future work/).waitFor();
        assert.equal(maintenance[0].node_id,'a');
        await page.locator('#maintenance-reason').fill('Unsaved work');
        await page.locator('#history-dialog [data-close]').click();
        page.once('dialog',dialog=>dialog.dismiss());
        await page.evaluate(()=>openHistory('d'));
        await page.locator('#maintenance-panel summary').click();
        await page.locator('#maintenance-target').waitFor();
        assert.equal(await page.locator('#maintenance-target').inputValue(),'node:d');
        assert.equal(await page.locator('#maintenance-reason').inputValue(),'');
        stored=fixture();
        stored.nodes[2].addresses=stored.nodes[1].addresses;
        availableWatch={version:2,identities:{'192.0.2.2':['beta']},objects:{}};
        await page.goto('https://netmap.test/?canonical=beta&since=10&until=99');
        const candidates=page.locator('#incident-context input');
        await candidates.first().waitFor();
        assert.equal(await candidates.count(),2);
        assert.ok(await page.locator('#history-dialog').isHidden());
        await candidates.first().check();await candidates.last().check();
        await page.locator('#incident-context button').click();
        await page.locator('#history-share').click();
        const link=await page.locator('#history-share-url').inputValue();
        assert.deepEqual(new URL(link).searchParams.getAll('node_ids'),['b','c']);
        await page.goto(link);await page.locator('#history-share').waitFor();
        assert.deepEqual(await page.evaluate(()=>historyIncidentNodes),['b','c']);
        account=directory.users[1];
        await page.goto('https://netmap.test/?map=404&history=1&since=10&until=99');
        await page.locator('#choose-map').click();
        await page.locator('#unavailable-map').getByText(/Shared map/).waitFor();
        assert.equal(new URL(page.url()).searchParams.get('map'),'404');
      }
    }
    assert.deepEqual(errors,[]);
    console.log(`${browserType.name()} ${mobile?'390px touch':'1366px'}: layout, appearance, settings and current map access OK`);
    const closingContext=performance.now();
    await context.close();
    passed=true;
    console.log(`  ${label} scenario: ${elapsed(started)} ms including ${elapsed(closingContext)} ms to close context`);
  } catch(error) {
    console.error(label, error);
    throw error;
  } finally {
    clearTimeout(deadline);
    // Playwright's process-exit handler cleans up if its browser stops answering during close.
    const closingBrowser=performance.now();
    const closing=setTimeout(()=>{
      console.warn(`Browser close timed out for ${label} after ${elapsed(closingBrowser)} ms`);
      process.exit(passed?0:1);
    },10000);
    try{
      if(browser){
        await browser.close();
        console.log(`  ${label} browser closed in ${elapsed(closingBrowser)} ms`);
      }
    }finally{clearTimeout(closing);}
  }
}
(async()=>{
  const browsers={firefox,chromium,webkit};
  const names=(process.argv[3]||'firefox,chromium,webkit').split(',');
  assert.ok(names.every(name=>Object.hasOwn(browsers,name)));
  const viewport=process.argv[4];
  if(viewport){
    assert.ok(names.length===1&&['desktop','touch'].includes(viewport));
    await check(browsers[names[0]],viewport==='touch');
    return;
  }
  if(names.includes('chromium'))await require('./live.browser.cjs').liveCheck(chromium);
  // Start one Playwright driver at a time with a fresh process for each viewport.
  for(const name of names){
    for(const viewport of name==='firefox'?['desktop']:['desktop','touch']){
      await new Promise((resolve,reject)=>{
        const child=spawn(process.execPath,[__filename,playwrightPath,name,viewport],{stdio:'inherit'});
        child.once('error',reject);
        child.once('exit',code=>code===0?resolve():reject(new Error(`${name} ${viewport} failed (${code})`)));
      });
    }
  }
})().catch(error=>{console.error(error);process.exitCode=1;});

'use strict';

const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {createInterface}=require('node:readline');
const {readFile}=require('node:fs/promises');
const path=require('node:path');
const assert=require('node:assert/strict');

async function withFixture(check){
  const root=path.dirname(__dirname);
  const rust=process.env.NETMAP_RUST_BIN||path.join(root,'target','debug',
    process.platform==='win32'?'netmap-pinger.exe':'netmap-pinger');
  const env=Object.fromEntries(Object.entries(process.env).filter(([name])=>!name.startsWith('NETMAP_')));
  const child=spawn(rust,['fixture','login'],
    {cwd:root,env,stdio:['pipe','pipe','inherit'],windowsHide:true});
  const exit=once(child,'exit');
  const lines=createInterface({input:child.stdout});
  const label='Rust';
  // Use the layout suite's overall budget, keeping the per-action limit below.
  const deadline=setTimeout(()=>{
    console.error(label+' loopback scenario exceeded 120 seconds');
    child.kill();
  },120000);
  let result,stopped;
  try{
    const [line]=await Promise.race([once(lines,'line'),exit.then(()=>{throw Error('Loopback server stopped early');})]);
    result=await check('http://127.0.0.1:'+JSON.parse(line).port+'/');
  }finally{
    lines.close();
    if(child.exitCode===null&&!child.killed)child.stdin.end('\n');
    try{stopped=await exit;}finally{clearTimeout(deadline);}
  }
  // A killed process has a null exit code. Do not mask an earlier Playwright error.
  assert.equal(stopped[0],0,label+' loopback server stopped with '+(stopped[1]||stopped[0]));
  return result;
}

async function checkPage(chromium,url){
  const browser=await chromium.launch();
  try{
    const page=await browser.newPage();
    page.setDefaultTimeout(10000);
    const errors=[];
    page.on('pageerror',error=>errors.push(error.message));
    const requests=[];
    page.on('request',req=>requests.push(new URL(req.url()).pathname));
    await page.goto(url);
    await page.locator('#login-username').fill('fixture');
    await page.locator('#login-password').fill('synthetic-browser-only');
    await page.locator('#login-form button[type=submit]').click();
    await page.locator('.map-node[data-id="test"]').waitFor();
    await page.locator('#export-button').click();
    const downloading=page.waitForEvent('download');
    await page.locator('#export-friendly').click();
    const map=await downloading;
    assert.match(map.suggestedFilename(),/^netmap-1-r1-.*\.map$/);
    const text=new TextDecoder('windows-1251').decode(await readFile(await map.path()));
    await page.locator('#export-dialog [data-close]').click();
    await page.locator('#view-diagram').click();
    await page.locator('#export-button').click();
    const diagramDownload=page.waitForEvent('download');
    await page.locator('#export-diagram-map').click();
    const diagram=await diagramDownload;
    assert.equal(diagram.suggestedFilename(),'netmap-diagram.map');
    const placed=new TextDecoder('windows-1251').decode(await readFile(await diagram.path()));
    for(const exported of [text,placed]){
      assert.ok(exported.startsWith('[Device0]\r\n')&&exported.includes(' Address=192.0.2.1\r\n'));
      assert.ok(exported.includes(' [Name]\r\n  Count=2\r\n  Item0=Fixture\r\n  Item1=%Address\r\n'));
      assert.ok(exported.includes(' Group=36\r\n ID=1\r\n Address=2001:db8::1\r\n'));
      assert.ok(exported.includes(' Addresses=xn--e1afmkfd.xn--p1ai;strasse.example\r\n'));
      assert.ok(exported.includes('  Item0=Aliases\r\n  Item1=%Address\r\n  Item2=xn--e1afmkfd.xn--p1ai\r\n'));
      assert.ok(exported.includes(' Hint=strasse.example\r\n'));
    }
    // The tree is rooted at "aliases". The saved edge starts at the child "test".
    const expected=await page.evaluate(()=>{
      const {x,y}=diagramLayout.get('test'),parent=diagramLayout.get('aliases');
      return [[x,y],...diagramRoutes.get('reverse').slice(1,-1).reverse(),[parent.x,parent.y]]
        .map(([x,y])=>'['+Math.round(x)+';'+Math.round(y)+']').join('');
    });
    assert.ok(placed.includes(' Nodes='+expected+'\r\n'));
    await page.locator('#export-dialog [data-close]').click();
    const response=await page.evaluate(async()=>{
      const {revision,generation,state_version}=state;
      const data=await api('api/state?'+new URLSearchParams({revision,generation,state_version}));
      await runDiagnostic(graph.nodes[0],'192.0.2.1','ping');
      return {id:state.map_id,unchanged:!data.nodes&&!data.graph&&state_version===data.state_version,
        output:$('diagnostic-output').textContent.trim()};
    });
    assert.deepEqual(response,{id:1,unchanged:true,output:'synthetic reply'});
    await page.locator('#diagnostic-dialog [data-close]').first().click();
    await page.evaluate(()=>openNode('aliases'));
    const address=page.locator('.address-input').first();
    const badge=page.locator('.editor-address-state').first();
    for(const value of ['2001:0DB8:0:0:0:0:0:1','ПРИМЕР.РФ.','straße.example']){
      await address.fill('2001:db8::2');
      assert.ok(await badge.evaluate(el=>el.classList.contains('unknown')));
      await address.fill(value);
      await page.waitForFunction(()=>document.querySelector('.editor-address-state').classList.contains('paused'));
      assert.equal(await address.inputValue(),value);
    }
    assert.ok(requests.includes('/static/netmap.wasm'));
    assert.ok(!requests.includes('/api/map/addresses'));
    assert.deepEqual(errors,[]);
  }finally{
    await browser.close();
  }
}

async function liveCheck(chromium){
  const started=performance.now();
  await withFixture(url=>checkPage(chromium,url));
  console.log('Loopback Rust login, Friendly Pinger download, conditional state, NDJSON and address normalization OK ('+
    Math.round(performance.now()-started)+' ms)');
}

module.exports={liveCheck,withFixture};

if(require.main===module){
  liveCheck(require(process.argv[2]||'playwright').chromium)
    .catch(error=>{console.error(error);process.exitCode=1;});
}

'use strict';

const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {createInterface}=require('node:readline');
const path=require('node:path');
const assert=require('node:assert/strict');

async function liveCheck(chromium){
  const root=path.dirname(__dirname);
  const localPython=path.join(root,'.venv',process.platform==='win32'?'Scripts/python.exe':'bin/python');
  const python=process.env.VIRTUAL_ENV||!require('node:fs').existsSync(localPython)?'python':localPython;
  const env=Object.fromEntries(Object.entries(process.env).filter(([name])=>!name.startsWith('NETMAP_')));
  const child=spawn(python,['-m','tests.browser_server'],{cwd:root,env,stdio:['pipe','pipe','inherit'],windowsHide:true});
  const exit=once(child,'exit');
  const lines=createInterface({input:child.stdout});
  const deadline=setTimeout(()=>child.kill(),45000);
  let browser;
  try{
    const [line]=await Promise.race([once(lines,'line'),exit.then(()=>{throw Error('Loopback server stopped early');})]);
    browser=await chromium.launch();
    const page=await browser.newPage();
    page.setDefaultTimeout(10000);
    const errors=[];
    page.on('pageerror',error=>errors.push(error.message));
    await page.goto('http://127.0.0.1:'+JSON.parse(line).port+'/');
    await page.locator('#login-username').fill('fixture');
    await page.locator('#login-password').fill('synthetic-browser-only');
    await page.locator('#login-form button[type=submit]').click();
    await page.locator('.map-node[data-id="test"]').waitFor();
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
    assert.deepEqual(errors,[]);
    console.log('Loopback FastAPI login, conditional state, NDJSON and address normalization OK');
  }finally{
    await browser?.close();
    lines.close();
    if(child.exitCode===null)child.stdin.end('\n');
    const [code]=await exit;
    clearTimeout(deadline);
    assert.equal(code,0);
  }
}

module.exports={liveCheck};

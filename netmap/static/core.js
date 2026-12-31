'use strict';

// One instance per page. The embedded module has no imports or network access.
let coreExports;
const coreEncoder=new TextEncoder(),coreDecoder=new TextDecoder();

async function loadWebCore(){
  const response=await fetch('static/netmap.wasm',{signal:AbortSignal.timeout(30000)});
  if(!response.ok)throw new Error('WebAssembly HTTP '+response.status);
  const {instance}=await WebAssembly.instantiateStreaming(response);
  coreExports=instance.exports;
}

function webCore(name,value=null){
  const prefix=coreEncoder.encode(name);
  const data=value instanceof ArrayBuffer?new Uint8Array(value):coreEncoder.encode(JSON.stringify(value));
  const {memory,prepare,invoke,output}=coreExports;
  const length=prefix.length+data.length;
  const start=prepare(length);
  const input=new Uint8Array(memory.buffer,start,length);
  input.set(prefix);input.set(data,prefix.length);
  const size=invoke(prefix.length);
  if(!size)throw new Error('Invalid input for '+name);
  // Allocation may have grown memory. Do not retain views across calls.
  const result=new Uint8Array(memory.buffer,output(),size);
  return JSON.parse(coreDecoder.decode(result));
}

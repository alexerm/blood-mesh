// Run with node android/liquid.test.cjs.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
let pixels, frame;
const ctx = {
  createImageData: (w,h) => ({data:new Uint8ClampedArray(w*h*4)}),
  putImageData: image => { pixels = image.data; }
};
const canvas = { width:480, height:316, getContext:()=>ctx };
const env = vm.createContext({
  document:{querySelector:selector=>selector==='canvas'?canvas:null},
  performance:{now:()=>0},
  requestAnimationFrame(fn){assert.equal(frame,undefined);frame=fn;return 1},
  cancelAnimationFrame(){frame=undefined}
});
for (const name of ['liquid-solver','liquid']) {
  vm.runInContext(fs.readFileSync(__dirname+'/src/main/assets/'+name+'.js','utf8'),env);
}
function bridge() {
  let count=0;
  for(let y=148;y<168;y++)for(let x=230;x<250;x++){
    if(pixels[4*(480*y+x)+3]>128)count++;
  }
  return count;
}
const motion=vm.runInContext('createLiquid(0)',env);
assert.equal(bridge(),0);
motion.update(true,true);
motion.update(true,true);
function advance(start) {
  for(let i=1;i<=16;i++){
    const tick=frame;
    frame=undefined;
    tick(start+i*100);
  }
}
advance(0);
assert.ok(bridge()>300);
motion.view(true);
assert.ok(bridge()>300);
motion.update(false,true);
advance(1600);
assert.equal(bridge(),0);
motion.update(true,false);
assert.ok(bridge()>300);
assert.equal(frame,undefined);
motion.update(false,false);
assert.equal(bridge(),0);
assert.equal(frame,undefined);
console.log('Liquid connection, rotation, disconnect and reduced motion passed');

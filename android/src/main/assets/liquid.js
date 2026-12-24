function createLiquid(initial){
const canvas=document.querySelector('canvas'),ctx=canvas.getContext('2d');
const W=canvas.width,H=canvas.height,scale=W/3.75;
const frame=ctx.createImageData(W,H),rgba=frame.data;
const depth=new Float32Array(W*H),thickness=new Float32Array(W*H);
const {sin,cos,sqrt,exp,max,min,abs}=Math;
let liquid=new Liquid(initial);
const previous=liquid.xyz.slice(),pos=liquid.xyz.slice();
const h=1/60;
let remainder=0;
let yaw=0,pitch=0,time=0,join=initial,target=initial,pulse=0;
function sphere(x,y,z,r){
  const rr=r*r,weight=1.5/(rr*r);
  for(let j=max(0,Math.ceil(y-r));j<=min(H-1,y+r);j++){
    const span=rr-(y-j)*(y-j), dx=sqrt(span);
    for(let i=max(0,Math.ceil(x-dx));i<=min(W-1,x+dx);i++){
      const n=j*W+i,h=sqrt(span-(x-i)*(x-i));
      const blend=max(0,8-abs(depth[n]-z-h));
      depth[n]=max(depth[n],z+h)+blend*blend/32;
      if(r>7) thickness[n]+=h*h*h*h*weight;
      else if(thickness[n]<=0) thickness[n]-=h;
    }
  }
}
// Smooth the visible surface along each axis while preserving depth breaks.
function smooth(step){
  for(let i=step;i<depth.length;i++){
    const d=depth[i-step]-depth[i];
    if(depth[i] && abs(d)<scale*.16) depth[i]+=.75*d;
  }
  for(let i=depth.length-step-1;i>=0;i--){
    const d=depth[i+step]-depth[i];
    if(depth[i] && abs(d)<scale*.16) depth[i]+=.75*d;
  }
}
function draw(){
  depth.fill(0);thickness.fill(0);rgba.fill(0);
  const a=yaw,b=pitch+.07;
  const ca=cos(a),sa=sin(a),cb=cos(b),sb=sin(b);
  function project(x,y,z,r){
    const u=x*ca-z*sa,v=x*sa+z*ca,h=y*cb-v*sb,d=y*sb+v*cb;
    const k=scale*10/(10-d)/(1+.24*abs(sa*sb));
    sphere(W/2+k*(.966*u-.259*h),H/2-k*(.966*h+.259*u),scale*(d+3),r*k);
  }

  for(let i=0;i<pos.length;i+=3){
    project(pos[i],pos[i+1],pos[i+2],.112);
  }
  smooth(1);smooth(W);smooth(1);smooth(W);
  // Satellite drops drift around the driven streams.
  for(let i=0;i<42;i++){
    const p=i*2.4+time*(.05+.03*sin(i)),r=.85+.15*sin(i*78+time*.37);
    project(1.71*r*cos(p),1.01*r*sin(p),.45*cos(i*63+time*.61),.012+.033*(.5+.5*sin(i*35))**4);
  }
  for(let i=W+1;i<depth.length-W-1;i++){
    const z=depth[i];
    if(!z)continue;
    const t=thickness[i];
    if(t>=0 && t<14)continue;
    const edge=t>0?max(0,1-t/58)*.11:0;
    const dx=(depth[i-1]-depth[i+1])*.5+edge*(thickness[i-1]-thickness[i+1]);
    const dy=(depth[i-W]-depth[i+W])*.5+edge*(thickness[i-W]-thickness[i+W]);
    const nz=1/sqrt(1+dx*dx+dy*dy),nx=dx*nz,ny=dy*nz;
    const rx=2*nz*nx,ry=2*nz*ny,rz=2*nz*nz-1;
    const u=i%W/W-.5;
    const rim=(1-nz)**3,light=max(0,.35*nz-.54*nx-.74*ny);
    const transmission=exp(-abs(t)/85)*(.52+.48*light);
    const flash=pulse>0?exp(-100*(u-pulse+.5)**2):0;
    const key=exp(-48*(ry+.72+.17*rx)**2-3*(rx+.35)**2-2*(rz-.47)**2);
    const strip=exp(-175*(rx-.82)**2-3*(ry+.2)**2-5*(rz-.45)**2);
    const glint=exp(-95*((rx+.43)**2+(ry+.59)**2+(rz-.68)**2));
    const spec=key*185+strip*146+glint*225;
    const red=29+123*light+128*transmission+67*max(0,ry)+90*rim+flash*130+28*(z/scale-3);
    const j=i*4;
    rgba[j]=red+spec;rgba[j+1]=2+red*.024+spec*.88+rim*37+flash*36;
    rgba[j+2]=7+red*.063+spec*.82+rim*38+flash*23;
    rgba[j+3]=min(255,t<0?-t*52:(t-14)*37);
  }
  ctx.putImageData(frame,0,0);
}
const pause=document.querySelector('#pause');
let raf=0,playing=false,last=0;
function play(on){
  playing=on;if(pause)pause.textContent=on?'Pause':'Play';
  cancelAnimationFrame(raf);
  if(on){last=performance.now();raf=requestAnimationFrame(tick)}
}
function tick(now){
  if(!playing)return;
  const dt=max(0,min(.1,(now-last)/1000));last=now;
  time+=dt;
  remainder+=dt;
  // Keep pressure iterations independent of display refresh rate.
  while(remainder>=h){
    remainder-=h;
    previous.set(liquid.xyz);
    const prev=join;
    join+=Math.sign(target-join)*min(abs(target-join),h*.81);
    if(prev<1&&join===1)pulse=.001;
    if(pulse>0){pulse+=h*.93;if(pulse>=1)pulse=0}
    liquid.step(h,join*join*(3-2*join));
  }
  const alpha=remainder/h;
  for(let i=0;i<pos.length;i++)pos[i]=previous[i]+alpha*(liquid.xyz[i]-previous[i]);
  draw();raf=requestAnimationFrame(tick);
}
function update(connected,animate){
  const next=Number(connected);
  if(target!==next)pulse=0;
  target=next;
  if(!animate && join!==target){
    liquid=new Liquid(target);
    join=target;remainder=pulse=0;
    previous.set(liquid.xyz);pos.set(liquid.xyz);draw();
  }
  if(animate!==playing)play(animate);
}
function view(top){yaw=0;pitch=top?Math.PI/2-.07:0;draw()}
function rotate(x,y){yaw+=x;pitch=max(-Math.PI/2-.07,min(Math.PI/2-.07,pitch+y));if(!playing)draw()}
canvas.onpointerdown=e=>canvas.setPointerCapture(e.pointerId);
canvas.onpointermove=e=>{if(canvas.hasPointerCapture(e.pointerId))rotate(e.movementX*.009,e.movementY*.009)};
canvas.onkeydown=e=>{
  if(e.key.startsWith('Arrow')){
    e.preventDefault();rotate((e.key==='ArrowRight')*.15-(e.key==='ArrowLeft')*.15,(e.key==='ArrowDown')*.15-(e.key==='ArrowUp')*.15);
  }
};
draw();
return {update,view,play,isPlaying:()=>playing};
}

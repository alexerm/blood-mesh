// Guided position-based liquid. The pump advances material along two
// equal-length channels. Pressure and cohesion act in world space, including
// between particles from different channels while the streams meet.
class Liquid {
  constructor(join = 0) {
    this.xyz = new Float32Array(1536 * 3);
    this.center = this.xyz.slice();
    this.velocity = this.xyz.slice();
    this.previous = this.xyz.slice();
    this.path = new Float32Array(129 * 3);
    this.lengths = new Float32Array(129);
    this.head = new Int16Array(40 * 24 * 24);
    this.next = new Int16Array(1536);
    this.phase = 0;
    this.branch = new Int8Array(1536);
    this.branch.fill(1, 0, 768);
    this.branch.fill(-1, 768);
    this.guide(join, 0);
    for (let k = 0; k < this.xyz.length; k += 3) {
      // Low-discrepancy seed. The pressure projection fills the cross section.
      const a = k * 2.399963, r = .127 * Math.sqrt((k * .754877666) % 1);
      this.xyz[k] = this.center[k] + r * Math.cos(a);
      this.xyz[k+1] = this.center[k+1] + r * Math.sin(a);
      this.xyz[k+2] = this.center[k+2] + .112 * Math.sin(k * 1.172);
    }
    for (let i = 0; i < 12; i++) this.project();
  }

  guide(join, dt) {
    // At halfway the two inner tips share one point. Switch the outgoing
    // branch there, then lift the overpass in depth as the channels separate.
    const blend = Math.min(1, join * 2), lift = Math.max(0, join * 2 - 1);
    const path = this.path, lengths = this.lengths;
    for (let i = 0; i <= 128; i++) {
      const p = i * Math.PI / 128, s = Math.sin(p), k = i * 3;
      path[k] = (.31 + 1.01 * s * s) * (1-blend) + 1.32 * s * blend;
      path[k+1] = .84 * Math.sin(2*p);
      path[k+2] = .28 * Math.cos(p) * Math.exp(-4*s*s) * lift + .12 * s*s * (1-lift);
      if (i) lengths[i] = lengths[i-1] + Math.hypot(path[k]-path[k-3],
        path[k+1]-path[k-2], path[k+2]-path[k-1]);
    }
    const half = lengths[128];
    const advance = dt * .79 / half;
    this.phase = (this.phase + advance) % 1;
    const c = Math.cos(-.83), s = Math.sin(-.83);
    let segment = 1;
    for (let i = 0; i < 1536; i++) {
      const u = ((i % 768) / 768 + this.phase) % 1, d = u * half;
      // Only a particle crossing the junction can switch channels.
      if (join >= .5 && u < advance) this.branch[i] *= -1;
      const sign = this.branch[i];
      if (lengths[segment-1] > d) segment = 1;
      while (segment < 128 && lengths[segment] < d) segment++;
      const f = (d-lengths[segment-1]) / (lengths[segment]-lengths[segment-1]);
      for (let axis = 0; axis < 3; axis++) {
        const k = 3 * (segment-1) + axis;
        this.center[3*i+axis] = (axis === 1 ? 1 : sign) *
          (path[k] + f * (path[k+3]-path[k]));
      }
      // Tilt the loops into depth, keeping the crossing normal to their plane.
      const k = 3*i, y = this.center[k+1], z = this.center[k+2];
      this.center[k+1] = y*c - z*s;
      this.center[k+2] = y*s + z*c;
    }
  }

  project() {
    // Symmetric pair constraints approximate constant volume with a short
    // attractive shell for surface tension. Each pair is visited once.
    const x = this.xyz, head = this.head, next = this.next, c = this.center;
    head.fill(-1);
    for (let i = 0; i < x.length; i += 3) {
      const cell = (20 + 10*x[i] | 0) + 40*(12 + 10*x[i+1] | 0)
        + 960*(12 + 10*x[i+2] | 0);
      for (let z = cell-960; z <= cell+960; z += 960) {
        for (let y = z-40; y <= z+40; y += 40) {
          for (let n = y-1; n <= y+1; n++) {
            for (let j = head[n]; j >= 0; j = next[j/3]) {
              const a = x[i]-x[j], b = x[i+1]-x[j+1], h = x[i+2]-x[j+2];
              const d2 = a*a + b*b + h*h;
              if (d2 >= .01 || d2 < 1e-12) continue;
              const d = Math.sqrt(d2);
              const f = d < .068 ? .43 * (.068-d)/d : -.012 * (1-((d-.084)/.016)**2);
              x[i] += a*f; x[j] -= a*f;
              x[i+1] += b*f; x[j+1] -= b*f;
              x[i+2] += h*f; x[j+2] -= h*f;
            }
          }
        }
      }
      next[i/3] = head[cell];
      head[cell] = i;
    }
    for (let i = 0; i < x.length; i += 3) {
      const a = x[i]-c[i], b = x[i+1]-c[i+1], h = x[i+2]-c[i+2];
      const d2 = a*a + b*b + h*h;
      if (d2 > .145**2) {
        const f = .145 / Math.sqrt(d2);
        x[i] = c[i] + a*f;
        x[i+1] = c[i+1] + b*f;
        x[i+2] = c[i+2] + h*f;
      }
    }
  }

  step(dt, join) {
    if (dt <= 0) return;
    const x = this.xyz, v = this.velocity, old = this.previous, c = this.center;
    old.set(c);
    this.guide(join, dt);
    const drag = Math.exp(-13*dt);
    for (let i = 0; i < x.length; i++) {
      const offset = x[i]-old[i];
      old[i] = offset;
      x[i] = c[i] + offset + dt * (drag*v[i] - 34*dt*offset);
    }
    this.project();
    for (let i = 0; i < x.length; i++) {
      v[i] = Math.max(-.55, Math.min(.55, (x[i]-c[i]-old[i])/dt));
    }
  }
}
package com.phantom.sentinelx.ui.gl

/** GLSL ES 1.00 sources for the Phantom Sentinel X sci-fi red look. Pure visuals, no app logic. */
object GlShaders {

    const val QUAD_VS = """
attribute vec2 aPos;
void main() { gl_Position = vec4(aPos, 0.0, 1.0); }
"""

    /** Full-screen backdrop: hex grid, scan beam, drifting embers, red atmosphere, vignette. */
    const val BACKDROP_FS = """
#ifdef GL_FRAGMENT_PRECISION_HIGH
precision highp float;
#else
precision mediump float;
#endif
uniform vec2 uRes;
uniform float uTime;

float hash(vec2 p) { return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453); }

float n1(float x) {
    float i = floor(x);
    float f = fract(x);
    f = f * f * (3.0 - 2.0 * f);
    return mix(hash(vec2(i, 1.7)), hash(vec2(i + 1.0, 1.7)), f);
}

// a jagged lightning bolt that flashes now and then
float arc(vec2 uv, float seed, float t) {
    float period = 3.6 + seed * 2.4;
    float tt = (t + seed * 11.0) / period;
    float k = floor(tt);
    float ph = fract(tt);
    float flash = step(ph, 0.10) * (0.55 + 0.45 * sin(ph * 260.0));
    float x0 = hash(vec2(k, seed)) * 0.8 + 0.1;
    float y = uv.y;
    float x = x0 + (n1(y * 8.0 + k * 7.0) - 0.5) * 0.22 + (n1(y * 34.0 + k * 3.0 + t * 30.0) - 0.5) * 0.035;
    float d = abs(uv.x - x);
    float len = smoothstep(hash(vec2(k, seed + 2.0)) * 0.5, 0.9, y);
    return (exp(-d * 150.0) * 0.9 + exp(-d * 16.0) * 0.14) * flash * len;
}

float hexDist(vec2 p) {
    p = abs(p);
    return max(dot(p, vec2(0.5, 0.866025)), p.x);
}

// returns xy = local cell coords, zw = cell id
vec4 hexInfo(vec2 uv) {
    vec2 r = vec2(1.0, 1.7320508);
    vec2 h = r * 0.5;
    vec2 a = mod(uv, r) - h;
    vec2 b = mod(uv - h, r) - h;
    vec2 gv = dot(a, a) < dot(b, b) ? a : b;
    return vec4(gv, uv - gv);
}

void main() {
    vec2 frag = gl_FragCoord.xy;
    vec2 uv = frag / uRes;                       // 0..1, y up
    float aspect = uRes.x / uRes.y;
    vec2 p = vec2((uv.x - 0.5) * aspect, uv.y - 0.5);

    vec3 red = vec3(1.0, 0.09, 0.22);
    vec3 blue = vec3(0.10, 0.58, 1.0);
    vec3 deep = vec3(0.55, 0.02, 0.10);
    vec3 deepBlue = vec3(0.02, 0.18, 0.55);
    vec3 col = vec3(0.008, 0.005, 0.012);

    // atmosphere: red glow from the top, ember glow from the bottom
    float top = exp(-pow(1.0 - uv.y, 2.0) * 7.0);
    float bot = exp(-pow(uv.y, 2.0) * 14.0);
    col += deep * top * 0.20 + deepBlue * bot * 0.34 + blue * bot * 0.05;
    col += deepBlue * exp(-pow(uv.x, 2.0) * 9.0) * 0.12 + deep * exp(-pow(1.0 - uv.x, 2.0) * 9.0) * 0.12;

    // hex grid
    vec2 huv = p * 7.0 + vec2(0.0, uTime * 0.05);
    vec4 hx = hexInfo(huv);
    float edge = 0.5 - hexDist(hx.xy);
    float line = smoothstep(0.045, 0.0, edge);
    float rnd = hash(hx.zw);
    float pulse = smoothstep(0.80, 1.0, 0.5 + 0.5 * sin(uTime * (0.35 + rnd * 0.9) + rnd * 40.0));
    float lit = step(0.90, rnd) * pulse;

    // scan beam travelling down the screen
    float beamY = 1.0 - fract(uTime * 0.07);
    float beam = exp(-abs(uv.y - beamY) * 26.0);

    float bmix = smoothstep(0.15, 0.85, 0.5 + 0.5 * sin(p.x * 2.4 + p.y * 1.6 + uTime * 0.25));
    vec3 lineCol = mix(red, blue, bmix);
    vec3 litCol = rnd > 0.95 ? blue : red;
    col += lineCol * line * (0.05 + beam * 0.30 + top * 0.05);
    col += litCol * (1.0 - smoothstep(0.0, 0.42, edge)) * lit * 0.20;
    col += mix(deep, deepBlue, bmix) * beam * 0.12;

    // fine horizontal scanlines
    col *= 0.93 + 0.07 * sin(frag.y * 3.14159);

    // drifting embers (two parallax layers)
    for (int i = 0; i < 2; i++) {
        float fi = float(i);
        float sc = 9.0 + fi * 8.0;
        vec2 q = vec2(uv.x * aspect, uv.y) * sc;
        q.y -= uTime * (0.35 + fi * 0.3);
        vec2 id = floor(q);
        vec2 f = fract(q) - 0.5;
        float h = hash(id + fi * 17.0);
        if (h > 0.55) {
            vec2 off = vec2(hash(id + 3.1) - 0.5, hash(id + 7.7) - 0.5) * 0.6;
            off.x += 0.12 * sin(uTime * (0.5 + h) + h * 30.0);
            float d = length(f - off);
            float tw = 0.5 + 0.5 * sin(uTime * (1.0 + h * 2.0) + h * 50.0);
            vec3 ec = h > 0.78 ? blue : red;
            col += ec * smoothstep(0.075, 0.0, d) * tw * (0.45 - fi * 0.15);
            col += ec * 0.02 * smoothstep(0.3, 0.0, d) * tw;
        }
    }

    // electric arcs
    float a1 = arc(uv, 0.31, uTime);
    float a2 = arc(uv, 0.74, uTime);
    col += blue * a1 * 0.95 + vec3(0.8, 0.9, 1.0) * a1 * a1 * 0.25;
    col += red * a2 * 0.85 + vec3(1.0, 0.8, 0.85) * a2 * a2 * 0.22;

    // corner HUD brackets
    vec2 cp = abs(uv - 0.5) * 2.0;
    float cb = step(0.965, cp.x) * step(0.88, cp.y) + step(0.965, cp.y) * step(0.88, cp.x);
    col += mix(red, blue, step(0.5, uv.x)) * clamp(cb, 0.0, 1.0) * 0.35;

    // vignette
    float v = smoothstep(1.25, 0.25, length(p * vec2(0.9, 1.15)));
    col *= 0.35 + 0.65 * v;

    col += (hash(frag + uTime) - 0.5) * 0.012;
    gl_FragColor = vec4(max(col, 0.0), 1.0);
}
"""

    /** Radar disc for the hero: rings, ticks, dashed rotating rings, sweep, real-event blips. Premultiplied output. */
    const val RADAR_FS = """
#ifdef GL_FRAGMENT_PRECISION_HIGH
precision highp float;
#else
precision mediump float;
#endif
uniform vec2 uRes;
uniform float uTime;
uniform float uActive;      // 1 = protection running
uniform float uAlert;       // 0..1
uniform int uCount;
uniform vec3 uBlip[14];     // x, y (radar units), size
uniform vec3 uBlipCol[14];

const float PI = 3.14159265;
const float TAU = 6.2831853;

float ring(float r, float R, float w) { return smoothstep(w, 0.0, abs(r - R)); }
float hash1(float x) { return fract(sin(x * 127.1) * 43758.5453); }
float n1(float x) {
    float i = floor(x);
    float f = fract(x);
    f = f * f * (3.0 - 2.0 * f);
    return mix(hash1(i), hash1(i + 1.0), f);
}

void main() {
    float m = min(uRes.x, uRes.y);
    vec2 p = (gl_FragCoord.xy - 0.5 * uRes) / (0.5 * m);   // radius 1 = half the short side
    float r = length(p);
    float ang = atan(p.y, p.x);
    float px = 2.0 / m;                                       // one pixel in radar units

    vec3 red = mix(vec3(1.0, 0.09, 0.22), vec3(1.0, 0.25, 0.30), uAlert);
    vec3 hot = vec3(1.0, 0.55, 0.60);
    vec3 blue = vec3(0.10, 0.58, 1.0);
    vec3 iceHot = vec3(0.65, 0.88, 1.0);
    vec3 col = vec3(0.0);

    // soft disc fill + outer halo
    col += red * smoothstep(0.96, 0.0, r) * 0.035;
    col += red * exp(-pow(max(r - 0.95, 0.0) * 9.0, 2.0)) * (r > 0.95 ? 0.35 : 0.0) * 0.5;

    // concentric rings
    float w = px * 1.4;
    col += blue * (ring(r, 0.25, w) + ring(r, 0.50, w) + ring(r, 0.75, w)) * 0.38;
    col += red * ring(r, 0.95, px * 2.2) * 0.95;
    col += hot * ring(r, 0.95, px * 0.9) * 0.4;

    // crosshair, fading outwards
    float cross = min(abs(p.x), abs(p.y));
    col += red * smoothstep(px * 1.3, 0.0, cross) * smoothstep(0.96, 0.1, r) * 0.28;

    // tick marks
    if (r > 0.88 && r < 0.95) {
        float seg = TAU / 72.0;
        float a = mod(ang + PI, seg);
        float idx = floor((ang + PI) / seg);
        float big = step(mod(idx, 6.0), 0.5);
        float len = mix(0.93, 0.88, big);
        float tick = smoothstep(px * 5.0 / max(r, 0.2), 0.0, abs(a - seg * 0.5)) * step(len, r);
        col += red * tick * (0.45 + 0.4 * big);
    }

    // counter-rotating dashed rings
    {
        float a1 = ang + uTime * 0.35;
        float d1 = step(0.5, fract(a1 * 14.0 / TAU));
        col += blue * ring(r, 0.86, w * 1.2) * d1 * 0.75;
        float a2 = ang - uTime * 0.6;
        float d2 = step(0.62, fract(a2 * 9.0 / TAU));
        col += iceHot * ring(r, 0.40, w * 1.2) * d2 * 0.55;
        float a3 = ang + uTime * 0.9;
        float d3 = step(0.35, fract(a3 * 3.0 / TAU));
        col += red * ring(r, 0.64, w * 2.0) * d3 * 0.55;
    }

    // sweep
    float sweepA = mod(-uTime * 1.75, TAU);
    float diff = mod(sweepA - ang, TAU);
    float trail = exp(-diff * 2.0) * step(r, 0.95);
    float lead = smoothstep(0.035, 0.0, diff) * step(r, 0.95);
    col += (blue * trail * 0.60 + red * trail * trail * 0.5 + iceHot * lead * 0.95) * uActive;

    // electric ring crackling around the shield
    float jag = (n1(ang * 6.0 + uTime * 14.0) - 0.5) * 0.040 + (n1(ang * 23.0 - uTime * 31.0) - 0.5) * 0.014;
    float fl = 0.55 + 0.45 * n1(uTime * 18.0);
    col += blue * ring(r + jag, 0.64, px * 1.7) * fl * 0.9;
    col += iceHot * ring(r + jag * 1.6, 0.64, px * 0.7) * fl * 0.5;
    col += red * ring(r - jag * 1.3, 0.70, px * 1.2) * (1.0 - fl) * 0.8;

    // blips (real events only; none are drawn when there are none)
    for (int i = 0; i < 14; i++) {
        if (i >= uCount) break;
        vec2 bp = uBlip[i].xy;
        float d = length(p - bp);
        float ba = atan(bp.y, bp.x);
        float bd = mod(sweepA - ba, TAU);
        float seen = mix(0.55, 1.0, exp(-bd * 0.9) * uActive);
        float core = smoothstep(uBlip[i].z, uBlip[i].z * 0.45, d);
        float halo = exp(-d * d / (uBlip[i].z * uBlip[i].z * 14.0)) * 0.55;
        float rp = fract(uTime * 0.5 + float(i) * 0.173);
        float wave = smoothstep(px * 2.0, 0.0, abs(d - rp * 0.14)) * (1.0 - rp);
        vec3 c = uBlipCol[i];
        col += c * (core + halo + wave * 0.7) * seen;
    }

    // alert strobe on the rim
    col += red * ring(r, 0.99, px * 3.0) * uAlert * (0.5 + 0.5 * sin(uTime * 6.0)) * 0.7;

    col *= mix(0.55, 1.0, uActive);
    float a = clamp(max(col.r, max(col.g, col.b)), 0.0, 1.0);
    gl_FragColor = vec4(min(col, vec3(a)), a);
}
"""

    /** 3D wireframe/holographic shield + emblem lines + fill. aPos = x y z alpha. */
    const val MESH_VS = """
attribute vec4 aPos;
uniform float uYaw;
uniform float uPitch;
uniform float uScale;
uniform vec2 uFit;
uniform float uBreath;
varying float vA;
varying float vB;
void main() {
    vec3 p = aPos.xyz;
    float cy = cos(uYaw);
    float sy = sin(uYaw);
    p = vec3(cy * p.x + sy * p.z, p.y, -sy * p.x + cy * p.z);
    float cp = cos(uPitch);
    float sp = sin(uPitch);
    p = vec3(p.x, cp * p.y - sp * p.z, sp * p.y + cp * p.z);
    float w = 4.0 - p.z;
    vec2 xy = p.xy * (4.0 / w) * uScale * uBreath;
    gl_Position = vec4(xy * uFit, 0.0, 1.0);
    vA = abs(aPos.w) * (0.55 + 0.45 * (p.z + 1.0) * 0.5);
    vB = step(aPos.w, 0.0);
}
"""

    const val MESH_FS = """
precision mediump float;
uniform vec3 uColor;
uniform vec3 uBlue;
uniform float uGain;
varying float vA;
varying float vB;
void main() {
    float a = clamp(vA * uGain, 0.0, 1.0);
    gl_FragColor = vec4(mix(uColor, uBlue, vB) * a, a);
}
"""

    /** Orbiting particles around the shield. aP = angle, radius, speed, phase. */
    const val PART_VS = """
attribute vec4 aP;
uniform float uTime;
uniform float uYaw;
uniform float uScale;
uniform vec2 uFit;
uniform float uBreath;
varying float vA;
varying float vB;
void main() {
    float a = aP.x + uTime * aP.z;
    float r = aP.y;
    vec3 p = vec3(cos(a) * r, sin(a * 0.5 + aP.w) * r * 0.55, sin(a) * r);
    float cy = cos(uYaw * 0.4);
    float sy = sin(uYaw * 0.4);
    p = vec3(cy * p.x + sy * p.z, p.y, -sy * p.x + cy * p.z);
    float w = 4.0 - p.z;
    vec2 xy = p.xy * (4.0 / w) * uScale * uBreath;
    gl_Position = vec4(xy * uFit, 0.0, 1.0);
    float depth = (p.z / r) * 0.5 + 0.5;
    gl_PointSize = 1.5 + 3.5 * depth;
    vA = 0.25 + 0.75 * depth;
    vB = step(3.14159, aP.w);
}
"""

    const val PART_FS = """
precision mediump float;
uniform vec3 uColor;
uniform vec3 uBlue;
varying float vA;
varying float vB;
void main() {
    float d = length(gl_PointCoord - 0.5) * 2.0;
    float a = smoothstep(1.0, 0.0, d) * vA;
    gl_FragColor = vec4(mix(uColor, uBlue, vB) * a, a);
}
"""
}

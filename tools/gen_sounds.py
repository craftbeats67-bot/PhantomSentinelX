#!/usr/bin/env python3
"""Synthesizes the ORIGINAL Phantom Sentinel X 2.0 sound effects (no samples, no third-party audio).
Usage: python3 tools/gen_sounds.py   -> writes assets/sounds/*.wav and app/src/main/res/raw/*.wav"""
import numpy as np, wave, os, shutil
SR = 22050
rng = np.random.default_rng(2026)

def T(d): return np.arange(int(SR * d)) / SR
def env(n, a=0.01, r=0.05):
    e = np.ones(n); na = max(1, int(a * SR)); nr = max(1, int(r * SR))
    e[:na] = np.linspace(0, 1, na); e[-nr:] *= np.linspace(1, 0, nr); return e
def sine(f, t): return np.sin(2 * np.pi * np.cumsum(np.broadcast_to(f, t.shape)) / SR)
def saw(f, t):
    ph = np.cumsum(np.broadcast_to(f, t.shape)) / SR; return 2 * (ph % 1) - 1
def sweep(f0, f1, d, kind=sine):
    t = T(d); f = np.linspace(f0, f1, t.size); return kind(f, t)
def lp(x, k):  # simple moving-average low-pass
    k = max(1, int(k)); return np.convolve(x, np.ones(k) / k, mode='same')
def noise(d): return rng.standard_normal(int(SR * d))
def mix(*parts):
    n = max(len(p) for p in parts); o = np.zeros(n)
    for p in parts: o[:len(p)] += p
    return o
def at(x, s, total):
    o = np.zeros(int(SR * total)); i = int(s * SR); j = min(len(o), i + len(x)); o[i:j] += x[:j - i]; return o
def ping(f, d, decay=6.0, harm=(1, 2.01, 3.02), amp=(1, .4, .2)):
    t = T(d); y = sum(a * np.sin(2 * np.pi * f * h * t) for h, a in zip(harm, amp)); return y * np.exp(-decay * t) * env(t.size, .002, .02)

def save(name, x, gain=0.8):
    x = x / (np.max(np.abs(x)) + 1e-9) * gain
    x = x * env(len(x), 0.003, 0.02)
    pcm = (x * 32767).astype('<i2')
    for d in ('assets/sounds', 'app/src/main/res/raw'):
        os.makedirs(d, exist_ok=True)
        with wave.open(f'{d}/{name}.wav', 'wb') as w:
            w.setnchannels(1); w.setsampwidth(2); w.setframerate(SR); w.writeframes(pcm.tobytes())

def zap(seed, f_hi, spark_f):
    d = 0.34; t = T(d); r = np.random.default_rng(seed)
    crackle = lp(r.standard_normal(t.size) * (r.random(t.size) > 0.80) * np.exp(-8 * t), 2) * 3.0
    sw = sine(np.linspace(f_hi, 240, t.size), t) * np.exp(-7 * t)
    buzz = saw(np.linspace(f_hi * 0.45, 110, t.size), t) * np.exp(-11 * t) * 0.35
    spark = ping(spark_f, .2, 20, (1, 1.5), (1, .5)) + at(ping(spark_f * 1.5, .12, 30), 0.05, .2) * 0.6
    thump = sine(95, t) * np.exp(-28 * t) * 0.6
    return mix(crackle * 0.9, sw * 0.75, buzz, at(spark, 0, d) * 0.8, thump)

# --- UI ---
save('snd_click', ping(1800, .07, 40, (1, 2.5), (1, .5)) + .3 * lp(noise(.07), 3) * np.exp(-60 * T(.07)), .6)
save('snd_nav', ping(1100, .11, 28, (1, 1.5, 3), (1, .5, .3)) + ping(1650, .11, 30) * .5, .6)
save('snd_toggle', mix(ping(900, .09, 35), at(ping(1350, .09, 35), .05, .14)), .6)
save('snd_success', mix(ping(880, .3, 9), at(ping(1320, .3, 9), .08, .38)), .7)
save('snd_error', mix(sweep(300, 170, .3, saw) * np.exp(-6 * T(.3)), at(sweep(260, 140, .25, saw) * np.exp(-8 * T(.25)), .12, .4)), .7)
save('snd_settings', mix(ping(1400, .5, 5, (1, 2, 3), (1, .3, .15)), at(ping(2100, .4, 6), .09, .5)) * 0.8, .5)

# --- Big events ---

t = T(1.0)
notes = [at(ping(f, .35, 7, (1, 2, 4), (1, .35, .2)), i * .09, 1.0) for i, f in enumerate([330, 440, 554, 660, 880])]
save('snd_dashboard', mix(*notes, at(sweep(200, 1200, .5, sine) * .15 * env(int(SR * .5)), 0, 1.0)), .8)

t = T(1.8)
beam = sine(600 + 500 * np.sin(2 * np.pi * 1.4 * t), t) * (0.5 + 0.5 * np.sin(2 * np.pi * 9 * t)) * .5
tick = sum(at(ping(2400, .05, 50), k * .22, 1.8) for k in range(8)) * .5
save('snd_scan', mix(beam * env(t.size, .1, .2), tick), .8)

t = T(1.4)
eng = lp(saw(70 + 12 * np.sin(2 * np.pi * 3 * t), t), 12) * (0.6 + 0.4 * np.sin(2 * np.pi * 6 * t)) + sine(35, t) * .5
save('snd_malware', eng * env(t.size, .15, .3) + at(ping(520, .5, 6), .7, 1.4) * .3, .85)

t = T(1.0)
sh = sweep(200, 1400, .55, saw) * np.linspace(.1, 1, int(SR * .55)) ** 1.5
save('snd_firewall', mix(lp(sh, 6) * .6, at(ping(880, .6, 5, (1, 2.76, 5.4), (1, .6, .3)), .5, 1.0), at(sine(60, T(.5)) * np.exp(-6 * T(.5)), .5, 1.0)), .85)

t = T(1.3)
p1 = ping(1250, .7, 5, (1,), (1,)); p2 = at(ping(1250, .6, 6, (1,), (1,)), .55, 1.3) * .45
sw = at(sweep(300, 1250, .25, sine) * env(int(SR * .25)) * .3, 0, 1.3)
save('snd_radar', mix(p1, p2, sw), .8)

t = T(1.2)
blips = sum(at(ping(400 * 2 ** (rng.integers(0, 12) / 12) * (1 + k / 10), .1, 25, (1, 2), (1, .3)), k * .055, 1.2) for k in range(18))
save('snd_ai', mix(blips * .8, sweep(180, 720, 1.0, sine) * env(int(SR)) * .2), .8)

t = T(0.9)
two = np.where(np.sin(2 * np.pi * 4 * t) > 0, 880, 660); al = saw(two, t) * .5 + sine(two / 2, t) * .4
save('snd_alert', lp(al, 3) * env(t.size, .01, .05), .9)

save('snd_complete', mix(*[at(ping(f, .8, 4, (1, 2, 3), (1, .4, .2)), i * .11, 1.3) for i, f in enumerate([392, 494, 587, 784])]), .85)

t = T(1.7)
fall = sweep(900, 40, 1.5, saw) * np.linspace(1, 0, int(SR * 1.5)) ** 1.3
save('snd_shutdown', mix(lp(fall, 5) * .7, at(sine(50, T(1.0)) * np.exp(-3 * T(1.0)), .3, 1.7), at(ping(200, .5, 6) * .3, 1.2, 1.7)), .85)
save('snd_zap1', zap(11, 2600, 3200), .8)
save('snd_zap2', zap(23, 3400, 4300), .8)
print('ok', sorted(f for f in os.listdir('assets/sounds')))

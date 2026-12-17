#version 300 es
precision highp float;
in vec2 v_uv;
out vec4 fragColor;

uniform sampler2D u_atlas_tex;
uniform sampler2D u_ref_tex;
uniform sampler2D u_codebg_tex;
uniform sampler2D u_world_tex;

uniform vec2 u_res;
uniform float u_time;
uniform float u_style;          // 0.0 = Classic Crimson Eye, 1.0 = Gothic World Inside Eye
uniform float u_world_pal;      // 0.0 = Obsidian Violet, 1.0 = Match Accent Color
uniform float u_ref_loaded;
uniform float u_show_codebg;
uniform float u_antiflicker;
uniform float u_ascii_detail;
uniform float u_eye_size;
uniform float u_center_y;
uniform vec3 u_accent;
uniform float u_yaw;
uniform float u_pitch;
uniform float u_pupil_scale;
uniform float u_lid_open;
uniform float u_threat;
uniform float u_glitch_pulse;

float hashNoise(float x, float y, float seed) {
  return 0.5 + 0.5 * (
    sin(x * 2.3 + y * 3.1 + seed) * 0.45 +
    cos(x * 5.7 - y * 4.9 + seed * 1.6) * 0.30 +
    sin(x * 13.1 + y * 11.7 - seed * 2.1) * 0.15 +
    cos(x * 27.3 - y * 23.9 + seed * 0.7) * 0.10
  );
}

float hash21(vec2 p) {
  p = fract(p * vec2(127.1, 311.7));
  p += dot(p, p + 19.19);
  return fract(p.x * p.y);
}

vec3 aces(vec3 x) {
  return clamp((x * (2.51 * x + 0.03)) / (x * (2.43 * x + 0.59) + 0.14), 0.0, 1.0);
}

float sampleRampGlyph(float chIdx, float rowIdx, vec2 cellUV) {
  vec2 uv;
  uv.x = (chIdx + clamp(cellUV.x, 0.03, 0.97)) / 64.0;
  uv.y = (rowIdx + clamp(cellUV.y, 0.03, 0.97)) / 3.0;
  float raw = texture(u_atlas_tex, uv).r;
  return smoothstep(0.18, 0.56, raw);
}

vec3 sampleRefTex(vec2 uv) {
  if (u_ref_loaded < 0.5) return vec3(0.35, 0.08, 0.09);
  return texture(u_ref_tex, clamp(uv, 0.002, 0.998)).rgb;
}

void main() {
  // Exact top-down pixel coordinates matching original Canvas2D layout!
  float pxX = v_uv.x * u_res.x;
  float pxY = (1.0 - v_uv.y) * u_res.y;

  float eyeCols = u_ascii_detail;
  float cellW = u_res.x / eyeCols;
  float cellH = cellW * 1.46;
  float eyeRows = max(40.0, ceil(u_res.y / cellH));
  float offY = floor((u_res.y - eyeRows * cellH) * 0.5);

  float colF = pxX / cellW;
  float rowF = (pxY - offY) / cellH;
  float c = floor(colF);
  float r = floor(rowF);
  vec2 cellUV = vec2(fract(colF), fract(rowF));

  // Optional Subtle Code Backdrop (zero per-frame CPU cost!)
  vec3 bgCol = vec3(0.012, 0.012, 0.016); // #030304
  if (u_show_codebg > 0.5) {
    bgCol = texture(u_codebg_tex, vec2(v_uv.x, 1.0 - v_uv.y)).rgb;
  }

  // Glitch row horizontal slice shift (exact feel of original CPU rowShift)
  float shC = 0.0;
  float rowBoost = 0.0;
  if (u_antiflicker < 0.5 && u_glitch_pulse > 0.05) {
    float tTick = floor(u_time * 48.0);
    float rHash = hash21(vec2(r, tTick));
    float prob = clamp((6.0 + u_glitch_pulse * 18.0) / max(eyeRows, 1.0), 0.0, 0.45);
    if (rHash < prob) {
      shC = floor((hash21(vec2(r + 17.3, tTick)) * 41.0) - 20.0);
      if (mod(r, 3.0) < 0.5) rowBoost = u_glitch_pulse * 0.45;
    }
  }
  float sc = mod(c - shC + eyeCols, eyeCols);

  // Per-cell geometry (EXACT formulas from original index4/index.html!)
  float cellPxX = (sc + 0.5) * cellW;
  float cellPxY = offY + (r + 0.5) * cellH;
  float halfW = u_res.x * 0.5;
  float halfH = u_res.y * u_center_y;
  float unitPx = min(u_res.x * 0.5625, u_res.y) * 0.50 * u_eye_size;
  float invUnit = 1.0 / max(10.0, unitPx);

  float ax = (cellPxX - halfW) * invUnit;
  float ay = (cellPxY - halfH) * invUnit;
  float nxScreen = (cellPxX - halfW) / max(1.0, halfW);
  float nyScreen = (cellPxY - halfH) / max(1.0, halfH);

  // Exact pixel-smooth coordinates (used for razor-sharp eyelid & pupil boundary in Style 1 Gothic World!)
  float pixAx = (pxX - halfW - shC * cellW) * invUnit;
  float pixAy = (pxY - halfH) * invUnit;
  float pixTiltX = pixAx * 0.97 + pixAy * 0.20;
  float pixTiltY = -pixAx * 0.20 + pixAy * 0.97;
  float pixAbsX = abs(pixTiltX);
  float pixArch = (pixAbsX < 1.46) ? pow(max(0.0, 1.0 - (pixTiltX / 1.46) * (pixTiltX / 1.46)), 0.86) : 0.0;

  float rSphere = 1.18;
  float invR = 1.0 / rSphere;
  float nx = ax * invR;
  float ny = ay * invR;
  float r2 = ax * ax + ay * ay;
  float nz = (r2 < rSphere * rSphere) ? sqrt(rSphere * rSphere - r2) * invR : 0.0;

  float tiltX = ax * 0.97 + ay * 0.20;
  float tiltY = -ax * 0.20 + ay * 0.97;
  float absTiltX = abs(tiltX);
  float arch = (absTiltX < 1.46) ? pow(max(0.0, 1.0 - (tiltX / 1.46) * (tiltX / 1.46)), 0.86) : 0.0;

  float pullMask = smoothstep(1.68, 0.95, absTiltX) * smoothstep(1.55, 0.35, abs(tiltY));
  float ed = length(vec2(nxScreen * 0.92, nyScreen * 0.96));
  float vig = 1.0 - smoothstep(0.68, 1.18, ed) * 0.82;
  float skinN = hashNoise(ax * 7.8, ay * 8.8, 2.4);
  float lashU = sin(tiltX * 28.0 + sin(tiltY * 17.0) * 2.2) + 0.62 * cos(tiltX * 53.0 - tiltY * 12.0) + 0.25 * sin(tiltX * 89.0 + tiltY * 7.0);
  float lashL = sin(tiltX * 24.0 - cos(tiltY * 15.0) * 1.9) + 0.55 * cos(tiltX * 47.0 + tiltY * 11.0);
  float grainVal = (hash21(vec2(sc, r) * 0.73 + 3.17) - 0.5) * 0.14;

  float openFactor = min(1.0, u_lid_open / 0.30);
  float gazeLidShift = u_pitch * 0.30;
  float cornerY = gazeLidShift * 0.22;
  float midShift = gazeLidShift * 0.38 * arch * openFactor;
  float upperY = cornerY + midShift - u_lid_open * 0.90 * arch;
  float lowerY = cornerY + midShift + u_lid_open * 0.78 * arch;
  bool insideLids = (u_lid_open > 0.012) && (tiltY > upperY) && (tiltY < lowerY) && (absTiltX < 1.46);

  float pixMidShift = gazeLidShift * 0.38 * pixArch * openFactor;
  float pixUpperY = cornerY + pixMidShift - u_lid_open * 0.90 * pixArch;
  float pixLowerY = cornerY + pixMidShift + u_lid_open * 0.78 * pixArch;
  bool pixInsideLids = (u_lid_open > 0.012) && (pixTiltY > pixUpperY) && (pixTiltY < pixLowerY) && (pixAbsX < 1.46);

  float cy = cos(-u_yaw), sy = sin(-u_yaw);
  float cp = cos(u_pitch), sp = sin(u_pitch);
  float irisOuter = 0.34;
  float pupilR = 0.132 * u_pupil_scale;

  // =========================================================================
  // STYLE 1: GOTHIC WORLD INSIDE EYE (Exact 3rd-screenshot look!)
  // Everything inside the open eyeball EXCEPT the pitch-black pupil is the live 3D Gothic world!
  // =========================================================================
  if (u_style > 0.5 && pixInsideLids) {
    float pNx = pixAx * invR;
    float pNy = pixAy * invR;
    float pR2 = pixAx * pixAx + pixAy * pixAy;
    float pNz = (pR2 < rSphere * rSphere) ? sqrt(rSphere * rSphere - pR2) * invR : 0.0;

    float x1 = pNx * cy + pNz * sy;
    float z1 = -pNx * sy + pNz * cy;
    float y2 = pNy * cp - z1 * sp;
    float z2 = pNy * sp + z1 * cp;
    float proj = 0.54 / max(0.35, z2 + 0.50);
    vec2 dp = vec2(x1 * proj, y2 * proj);
    float rad = length(dp);

    // Subtle spherical corneal refraction on the 3D world inside the eyeball!
    vec2 eyeUV = vec2(pixTiltX / 1.48, -pixTiltY / 0.92) * 0.5 + 0.5;
    vec2 centeredEye = eyeUV - 0.5;
    float rEye2 = dot(centeredEye, centeredEye);
    vec2 worldUV = clamp(0.5 + centeredEye * (0.94 + 0.16 * rEye2) + vec2(shC / eyeCols, 0.0), 0.002, 0.998);

    vec3 wCol = texture(u_world_tex, worldUV).rgb;
    wCol = aces(wCol * 1.15);
    wCol = pow(clamp(wCol, 0.0, 1.0), vec3(0.95));

    // Realistic eyelid cast shadow along the almond rim so world sits deep inside the 3D eyeball!
    float lidSh = smoothstep(0.0, 0.13, pixTiltY - pixUpperY) * smoothstep(0.0, 0.06, pixLowerY - pixTiltY);
    wCol *= (0.34 + 0.66 * lidSh);

    // Smooth razor-clean Pitch-Black Pupil (зрачок) tracking your mouse cursor in 3D!
    float pupilMask = smoothstep(pupilR + 0.010, pupilR - 0.006, rad);
    float pupilRimShadow = exp(-pow((rad - (pupilR + 0.018)) / 0.028, 2.0)) * 0.35;
    wCol *= (1.0 - pupilRimShadow);
    wCol = mix(wCol, vec3(0.006, 0.004, 0.012), pupilMask);

    // Wet Corneal Specular Catchlights gleaming sharply over the glass eyeball & dark pupil
    float s1dx = pixAx + 0.18 - u_yaw * 0.45, s1dy = pixAy + 0.16 - u_pitch * 0.45;
    float s2dx = pixAx - 0.24 - u_yaw * 0.35, s2dy = pixAy - 0.12 - u_pitch * 0.35;
    float glint = clamp(
      exp(-(s1dx * s1dx + s1dy * s1dy) / 0.0018) +
      0.85 * exp(-(s2dx * s2dx + s2dy * s2dy) / 0.0008),
      0.0, 1.0
    );
    wCol += vec3(0.96, 0.94, 1.04) * glint * 0.86 * lidSh;

    // Anti-aliased outer almond eyelid edge blend
    float edgeAA = smoothstep(0.0, 0.016, pixTiltY - pixUpperY) * smoothstep(0.0, 0.016, pixLowerY - pixTiltY) * smoothstep(1.46, 1.43, pixAbsX);
    fragColor = vec4(mix(vec3(0.012, 0.012, 0.016), wCol, edgeAA), 1.0);
    return;
  }

  // =========================================================================
  // STYLE 0: CLASSIC CRIMSON EYE (100% faithful GPU port!)
  // & Outer ASCII Face / Eyelids / Lashes for BOTH styles!
  // =========================================================================
  int toneMode = 0;
  float lum = 0.02;
  float mixWhite = 0.0;

  if (insideLids && u_style < 0.5) {
    float x1 = nx * cy + nz * sy;
    float z1 = -nx * sy + nz * cy;
    float y2 = ny * cp - z1 * sp;
    float z2 = ny * sp + z1 * cp;

    float proj = 0.54 / max(0.35, z2 + 0.50);
    float uIris = 0.50 + x1 * proj;
    float vIris = 0.50 + y2 * proj;
    float du = uIris - 0.50, dv = vIris - 0.50;
    float rad = length(vec2(du, dv));
    float ang = atan(dv, du);
    float invPupilFactor = (1.0 / max(0.48, u_pupil_scale) - 1.0) * 0.52;

    if (rad >= irisOuter) {
      float mainVeins = pow(abs(sin(ang * 15.0 + sin(rad * 24.0) * 2.3)), 10.0);
      float microVeins = 0.55 * pow(abs(sin(ang * 31.0 - cos(rad * 36.0) * 1.9)), 12.0);
      float veins = min(1.0, (mainVeins + microVeins) * smoothstep(irisOuter, irisOuter + 0.18, rad));

      float splat = hashNoise(uIris * 28.0, vIris * 28.0, 3.1);
      bool scratch = (abs(sin(vIris * 120.0 + cos(uIris * 18.0))) > 0.965) && (splat > 0.60);
      if (splat > 0.88 || scratch) {
        lum = 0.02;
      } else {
        float sh = clamp(0.86 - (rad - irisOuter) * 1.18 - 0.22 * (1.0 - nz), 0.18, 0.88);
        if (veins > 0.26) {
          toneMode = 1;
          lum = min(0.85, sh * 0.80 + veins * 0.32);
        } else if (veins > 0.14) {
          toneMode = 2;
          lum = sh * 0.90;
          mixWhite = max(0.0, 1.0 - veins * 2.4);
        } else {
          toneMode = 0;
          lum = sh;
        }
      }
    } else if (rad < pupilR) {
      lum = 0.01;
    } else {
      float warpZ = smoothstep(irisOuter, 0.06, rad);
      float radW = rad * (1.0 + warpZ * invPupilFactor);
      vec3 sCol = sampleRefTex(vec2(0.50 + cos(ang) * radW, 0.50 + sin(ang) * radW));
      float refLum = 0.30 * sCol.r + 0.59 * sCol.g + 0.11 * sCol.b;

      float shard =
        pow(abs(sin(ang * 7.0 + 0.35)), 11.0) * 0.82 +
        pow(abs(cos(ang * 15.0 - 0.8)), 14.0) * 0.68 +
        pow(abs(sin(ang * 29.0 + rad * 24.0)), 7.0) * 0.52 +
        pow(abs(cos(ang * 54.0 - rad * 18.0)), 9.0) * 0.32;

      float dCol = rad - (pupilR + 0.045);
      float collarette = exp(-(dCol * dCol) / 0.00055) * (0.45 + 0.55 * sin(ang * 22.0 + rad * 40.0));
      float dRim = rad - (irisOuter - 0.052);
      float rimF = exp(-(dRim * dRim) / 0.0018) * (0.45 + 0.85 * hashNoise(ang * 6.0, rad * 26.0, 1.7));

      float iWhite = min(1.0, (refLum > 0.39 ? 0.90 : 0.0) + shard * 0.78 + rimF * 0.85 + collarette * 0.40);
      float spokes = pow(abs(sin(ang * 9.0 + 0.25)), 6.0) * 0.72 + pow(abs(cos(ang * 17.0 - 0.6)), 8.0) * 0.45;
      float innerSpokeMask = smoothstep(irisOuter - 0.02, pupilR + 0.03, rad);
      float iFib = 0.36 + 0.64 * abs(sin(ang * 42.0 + sin(rad * 34.0) * 1.8));
      float iAcc = min(0.95, (0.38 + 0.48 * sCol.r + 0.32 * iFib + spokes * innerSpokeMask * 0.55) * (1.0 + 0.28 * u_threat));

      if (iWhite >= 0.62 && (spokes * innerSpokeMask < 0.46)) {
        toneMode = 0;
        lum = min(0.94, 0.55 + iWhite * 0.38);
      } else if (iWhite > 0.36 && (spokes * innerSpokeMask < 0.52)) {
        toneMode = 2;
        lum = max(iAcc, iWhite * 0.88);
        mixWhite = min(1.0, (iWhite - 0.28) * 1.35);
      } else {
        toneMode = 1;
        lum = iAcc * 0.86;
      }

      if (rad >= irisOuter - 0.030) {
        lum *= 0.20;
        toneMode = 1;
      }
    }

    float s1dx = ax + 0.18 - u_yaw * 0.45, s1dy = ay + 0.16 - u_pitch * 0.45;
    float s2dx = ax - 0.24 - u_yaw * 0.35, s2dy = ay - 0.12 - u_pitch * 0.35;
    float glint = min(1.0, exp(-(s1dx * s1dx + s1dy * s1dy) / 0.0040) + 0.88 * exp(-(s2dx * s2dx + s2dy * s2dy) / 0.0016));
    if (glint > 0.28) {
      toneMode = 0;
      lum = min(1.0, max(lum, glint * 1.05));
    }

    float lidSh = smoothstep(0.0, 0.14, tiltY - upperY) * smoothstep(0.0, 0.06, lowerY - tiltY);
    lum *= 0.26 + 0.74 * lidSh;
  } else {
    // Outer Gothic Xerox skin + crisp tangled lashes + unified closed-blink crease
    bool inkBlack = false;
    if (absTiltX < 1.48) {
      float rimScale = 0.65 + 0.35 * arch;
      if (abs(tiltY - upperY) < 0.042 * rimScale || abs(tiltY - lowerY) < 0.032 * rimScale) {
        inkBlack = true;
      } else if (tiltY <= upperY + 0.04 && tiltY > upperY - 0.38 * (0.35 + 0.65 * arch) && absTiltX < 1.42) {
        if (lashU > 0.28 + (upperY - tiltY) * 1.95) inkBlack = true;
      } else if (tiltY >= lowerY - 0.03 && tiltY < lowerY + 0.30 * (0.35 + 0.65 * arch) && absTiltX < 1.40) {
        if (lashL > 0.38 + (tiltY - lowerY) * 2.25) inkBlack = true;
      }
    }
    if (!inkBlack) {
      float blinkPull = (0.72 - u_lid_open) * 0.20;
      float nearEye = smoothstep(2.45, 1.35, abs(ax)) * smoothstep(1.85, 0.95, abs(ay));
      float sLum = 0.0;
      if (nearEye > 0.01) {
        float midLid = (upperY + lowerY) * 0.5;
        float pullSign = tanh((tiltY - midLid) * 8.0);
        float vShift = blinkPull * pullSign * pullMask;
        vec3 sCol = sampleRefTex(vec2(clamp(0.50 + ax * 0.30, 0.02, 0.98), clamp(0.50 + ay * 0.40 + vShift, 0.02, 0.98)));
        float refSkin = 0.35 * sCol.r + 0.50 * sCol.g + 0.35 * skinN;
        float outerSkin = skinN * 0.54;
        sLum = min(1.0, (refSkin * nearEye + outerSkin * (1.0 - nearEye)) * vig);
      } else {
        sLum = min(1.0, skinN * 0.52 * vig);
      }

      if (sLum > 0.63) {
        toneMode = 0;
        lum = 0.86 * vig;
      } else if (sLum > 0.27) {
        toneMode = 1;
        lum = clamp(sLum * 0.76 * (1.0 + 0.16 * u_threat), 0.16, 0.62);
      }
    }
  }

  if (rowBoost > 0.0) {
    lum = min(1.0, lum + rowBoost);
    if (toneMode == 0) { toneMode = 2; mixWhite = 0.55; }
  }

  float grainAmt = (u_antiflicker > 0.5) ? 0.14 : 0.62;
  float density = clamp(lum + grainVal * grainAmt, 0.0, 1.0);
  if (density <= 0.10) {
    fragColor = vec4(bgCol, 1.0);
    return;
  }

  float rampLen = (u_antiflicker > 0.5) ? 11.0 : 57.0;
  float rowIdx = (u_antiflicker > 0.5) ? 1.0 : 0.0;
  float chIdx = floor(density * (rampLen - 1.0));
  if (chIdx < 0.5) {
    fragColor = vec4(bgCol, 1.0);
    return;
  }

  // Exact tonal palette matching original Crimson Eye (or amethyst obsidian when Style 1 is in Amethyst mode!)
  vec3 accCol = (u_style > 0.5 && u_world_pal < 0.5) ? vec3(0.54, 0.36, 0.92) : u_accent;
  float dim = (u_antiflicker > 0.5) ? 0.78 : 1.0;
  vec3 glyphCol;
  if (toneMode == 0) {
    float k = (0.16 + clamp(lum, 0.0, 1.0) * 0.78) * dim;
    glyphCol = vec3(k * 0.95, k * 0.96, k * 0.99);
  } else if (toneMode == 1 || lum < 0.48) {
    float k = (0.14 + clamp(lum, 0.0, 1.0) * 0.88) * ((u_antiflicker > 0.5) ? 0.86 : 1.0);
    glyphCol = clamp(vec3(accCol.r, accCol.g + 0.015, accCol.b + 0.020) * k, 0.0, 1.0);
  } else {
    float m = clamp(mixWhite * clamp((lum - 0.35) / 0.65, 0.0, 1.0), 0.0, 1.0);
    glyphCol = clamp(mix(vec3(accCol.r * 0.94, accCol.g + 0.02, accCol.b + 0.025), vec3(0.88, 0.89, 0.92), m) * dim, 0.0, 1.0);
  }

  float gAlpha = sampleRampGlyph(chIdx, rowIdx, cellUV);
  fragColor = vec4(mix(bgCol, glyphCol, gAlpha), 1.0);
}

#!/usr/bin/env node
/**
 * scripts/security/polinrider-scan.mjs
 * ------------------------------------
 * Dependency-free detector for the "PolinRider" supply-chain malware family and
 * its re-obfuscated variants. Replaces literal-string-only matching with
 * structural heuristics so a renamed variable no longer slips through.
 *
 * Usage:  node scripts/security/polinrider-scan.mjs [staged|all|deep|diff <base-ref>]
 *   staged  staged files only (pre-commit)            [default]
 *   all     every tracked file
 *   deep    every tracked file, build output included in the length/obfuscation checks
 * Rules: POLINRIDER_RULES=<file> (central rules.json) or scripts/security/rules.json; rules can only
 *        add markers/patterns and tighten thresholds, never weaken the built-in baseline.
 *   diff    files changed between <base-ref>...HEAD
 * Env: POLINRIDER_STRICT_LONG=1  also fail on long single lines with no other signal.
 * Exit: 0 clean (warnings allowed) | 1 malware indicators found | 2 usage/internal error.
 *
 * What it looks for (every tracked file is read, no directory exclusions):
 *  MARKER  known literal markers (global['!'], global['i'], var _$_, _0x5983e1, ...)
 *  GLOBAL  short-key global assignments:  global['i']=  global.r=  (loader state)
 *  H1/OBF  very long lines in js/ts that carry obfuscator fingerprints (_0x1a2b names,
 *          hex string arrays) or are hidden behind a wall of whitespace/tabs
 *  HIDDEN  code smuggled after `export default x;` + hundreds of blanks on the same line
 *  H2      spawn( + detached + quoted -e      (detached `node -e` payload launcher)
 *  H3      eval( + base64 + Buffer
 *  H4      package.json scripts: `node api.js &&`, `node dist/setup.js`, eval(, base64,
 *          curl|wget piped to a shell, `node -e` that touches child_process/http/eval
 *  H5      font-like files (woff/woff2/ttf/otf/eot/lkf and anything under a fonts/ dir):
 *          readable spawn( / detached / eval( / child_process / require( / '-e',
 *          text disguised as a font, and ASCII appended after the real font data
 *  VSCODE  .vscode/tasks.json that auto-runs downloads / node -e / base64
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'module';

const require = createRequire(import.meta.url);

const MODE = process.argv[2] || 'staged';
const STRICT_LONG = process.env.POLINRIDER_STRICT_LONG === '1';

// The scanner itself and its docs legitimately contain the strings below.
// Exact paths only -- a directory-wide exclusion would be a free hiding place.
const SELF = new Set([
  'scripts/security/polinrider-scan.mjs',
  'scripts/security/scan-malware.sh',
  'scripts/security/rules.json', // bundled rules snapshot: it lists the marker strings
  'SECURITY.md',
  // only the central rules repo sets this, to scan itself without flagging its own marker list
  ...(process.env.POLINRIDER_SELF_EXTRA || '').split(',').filter(Boolean),
]);

// Optional reviewed allow-list: "<check> <path-or-prefix/>" per line, '#' comments.
const ALLOW = [];
try {
  for (const l of fs.readFileSync('scripts/security/polinrider-allowlist.txt', 'utf8').split('\n')) {
    const t = l.trim();
    if (!t || t.startsWith('#')) continue;
    const [check, p] = t.split(/\s+/);
    if (check && p) ALLOW.push({ check, p });
  }
} catch { /* no allow-list */ }
const allowed = (check, file) =>
  ALLOW.some((a) => (a.check === check || a.check === '*') && (a.p.endsWith('/') ? file.startsWith(a.p) : a.p === file));

// Built-in allow: well-known vendored tool bundles that legitimately use eval+Buffer.
const BUILTIN_H3_OK = [/(^|\/)\.yarn\/(releases|plugins)\//];
const H3_MAX_BYTES = 200 * 1024; // bigger files are bundles; payloads are small and also trip HIDDEN/OBF/H2

// ---- rules: built-in baseline + optional central rules file -------------------------
// Rules can only ADD markers / needles / patterns and TIGHTEN thresholds. A rules file that
// is missing entries or loosens a threshold cannot make the scanner weaker than this baseline.
const BASE = {
  markers: [
    'global.i =', 'global.i=', "global['i']", "global['r']", "global['!']", "global['_V']", "global['_t_t']",
    "global['_t_c']", "global['_t_0']", "global['_R']", "global['___dirname']", "global['___filename']",
    'global[_$_', 'var _$_', '=_$_', '_0x5983e1', 'rmcej%otb%', 'Cot%3t=shtP', 'eth.blockscout.com/api',
    'x-payload-b64', 'run_loader(url,key,isBoot)', 'String.fromCharCode(127)',
  ],
  fontNeedles: ['spawn(', 'detached', 'eval(', 'child_process', 'require(', "'-e'", '"-e"', "global['", 'global.i'],
  globalAssign: [
    'global\\[\\s*[\'"][^\'"\\n]{1,3}[\'"]\\s*\\]\\s*=(?!=)',
    '\\bglobal\\.[A-Za-z_]{1,2}\\s*=\\s*[\'"]',
  ],
  loaderScriptRegex: [
    '(^|[\\s&;|(])node\\s+(--?\\S+\\s+)*(\\./)?(api|setup)(\\.c?js|\\.mjs)?(\\s|$|&|;)',
    'node\\s+(\\./)?dist/setup\\.js',
  ],
  thresholds: { longLine: 2000, hiddenMinLine: 500, hideGap: 40, hideLeadTabs: 15, hideLeadSpaces: 80, obfIdentifiers: 20, unicodeEscapes: 40 },
};

function loadRules() {
  const explicit = process.env.POLINRIDER_RULES;
  const candidates = explicit ? [explicit] : ['scripts/security/rules.json'];
  for (const p of candidates) {
    let raw;
    try { raw = fs.readFileSync(p, 'utf8'); } catch (e) {
      if (explicit) { console.error(`polinrider-scan: cannot read rules file ${p}: ${e.message}`); process.exit(2); }
      continue;
    }
    let r;
    try { r = JSON.parse(raw); } catch (e) { console.error(`polinrider-scan: rules file ${p} is not valid JSON: ${e.message}`); process.exit(2); }
    if (r.schema !== 1) { console.error(`polinrider-scan: rules file ${p} has unsupported schema ${r.schema}`); process.exit(2); }
    if (Array.isArray(r.markers) && r.markers.length < (r.minMarkers || 0)) { console.error(`polinrider-scan: rules file ${p} lists fewer markers than minMarkers (truncated?)`); process.exit(2); }
    return { r, source: p };
  }
  return { r: {}, source: 'built-in baseline' };
}
const { r: RULES, source: RULES_SOURCE } = loadRules();
const uniq = (a, b) => [...new Set([...(a || []), ...(Array.isArray(b) ? b : [])])];
const rx = (list, flags = '') => list.map((x) => { try { return new RegExp(x, flags); } catch (e) { console.error(`polinrider-scan: bad regex in rules: ${x}: ${e.message}`); process.exit(2); } });

const MARKERS = uniq(BASE.markers, RULES.markers);
const H5_NEEDLES = uniq(BASE.fontNeedles, RULES.fontNeedles);
const GLOBAL_ASSIGN = rx(uniq(BASE.globalAssign, RULES.globalAssign));
const LOADER_RX = rx(uniq(BASE.loaderScriptRegex, RULES.loaderScriptRegex));
const T = {};
for (const k of Object.keys(BASE.thresholds)) {
  const v = RULES.thresholds && Number(RULES.thresholds[k]);
  T[k] = Number.isFinite(v) && v > 0 ? Math.min(BASE.thresholds[k], v) : BASE.thresholds[k]; // tighten only
}
const OBF_IDENT = /_0x[0-9a-f]{3,6}/g;
const HEX_ARRAY = /\[\s*'[0-9a-f]{6,}'\s*(,\s*'[0-9a-f]{6,}'\s*){5,}/;
// whitespace wall in the middle of a line after a finished statement, or a tab wall at line start
const HIDE_GAP = new RegExp(`[;}\\)][ \\t]{${T.hideGap},}\\S`);
const HIDE_LEAD = new RegExp(`^(\\t{${T.hideLeadTabs},}| {${T.hideLeadSpaces},})\\S`);

const CODE_EXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.mts', '.cts']);
const FONT_EXT = new Set(['.woff', '.woff2', '.ttf', '.otf', '.eot', '.lkf']);
const NON_FONT_IN_FONTDIR = new Set(['.css', '.scss', '.md', '.txt', '.json', '.svg', '.html', '.map', '.yml', '.yaml',
  '.xml', '.php', '.ts', '.tsx', '.js', '.mjs', '.cjs', '.jsx', '.py', '.java', '.kt', '.swift', '.plist', '.license', '.lock']);
const DOC_NAMES = /^(license|licence|copying|notice|readme|authors|ofl)(\..*)?$/i;
const BUILD_DIR = /(^|\/)(dist|build|out|\.next|\.nuxt|\.svelte-kit)\//;

const findings = []; // {sev:'BLOCK'|'WARN', check, file, detail}
const add = (sev, check, file, detail) => {
  if (allowed(check, file)) return;
  findings.push({ sev, check, file, detail: String(detail).replace(/\s+/g, ' ').slice(0, 300) });
};

const git = (...args) => execFileSync('git', args, { encoding: 'buffer', maxBuffer: 1 << 28 }).toString('utf8');
const z = (s) => s.split('\0').filter(Boolean);

let files;
try {
  if (MODE === 'staged') files = z(git('diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z'));
  else if (MODE === 'all' || MODE === 'deep') files = z(git('ls-files', '-z'));
  else if (MODE === 'diff') files = z(git('diff', '--name-only', '--diff-filter=ACMR', '-z', `${process.argv[3] || 'origin/HEAD'}...HEAD`));
  else { console.error('usage: polinrider-scan.mjs [staged|all|deep|diff <base>]'); process.exit(2); }
} catch (e) { console.error('polinrider-scan: git failed:', e.message); process.exit(2); }

const lineAt = (text, idx) => { let n = 1; for (let i = text.indexOf('\n'); i !== -1 && i < idx; i = text.indexOf('\n', i + 1)) n++; return n; };

const printable = (buf) => {
  if (!buf.length) return 1;
  let n = 0;
  for (const b of buf) if ((b >= 32 && b < 127) || b === 9 || b === 10 || b === 13) n++;
  return n / buf.length;
};

function fontStructuralEnd(buf) {
  const m = buf.subarray(0, 4).toString('latin1');
  if (m === 'wOFF' || m === 'wOF2') return buf.readUInt32BE(8);
  if (m === '\0\x01\0\0' || m === 'OTTO' || m === 'true') {
    const n = buf.readUInt16BE(4);
    let end = 12 + 16 * n;
    for (let i = 0; i < n; i++) {
      const o = 12 + 16 * i;
      end = Math.max(end, buf.readUInt32BE(o + 8) + ((buf.readUInt32BE(o + 12) + 3) & ~3));
    }
    return end;
  }
  return null;
}
const FONT_MAGIC = ['wOFF', 'wOF2', '\0\x01\0\0', 'OTTO', 'true', 'ttcf'];

function scanPackageJson(file, text) {
  let j;
  try { j = JSON.parse(text); } catch { add('WARN', 'H4', file, 'package.json is not valid JSON'); return; }
  for (const [k, v] of Object.entries(j.scripts || {})) {
    if (typeof v !== 'string') continue;
    if (LOADER_RX.some((r) => r.test(v)))
      add('BLOCK', 'H4', file, `scripts.${k} runs a known PolinRider loader: ${v}`);
    else if (/eval\s*\(|base64\s+(-d|--decode)|atob\(/.test(v)) add('BLOCK', 'H4', file, `scripts.${k}: ${v}`);
    else if (/(curl|wget)[^|&;]*\|\s*(sudo\s+)?(ba|z)?sh\b/.test(v)) add('BLOCK', 'H4', file, `scripts.${k} pipes a download to a shell: ${v}`);
    else if (/\bnode\s+(-\w+\s+)*(-e|-p|--eval|--print)\b/.test(v)) {
      if (/child_process|spawn|exec\(|https?:|Buffer|eval|base64|require\(['"](net|http|https|dgram)/.test(v)) add('BLOCK', 'H4', file, `scripts.${k}: inline node -e with process/network access: ${v}`);
      else add('WARN', 'H4', file, `scripts.${k} uses inline node -e (review): ${v}`);
    }
  }
}

for (const file of files) {
  if (SELF.has(file) || file.includes('/.git/')) continue;
  let st;
  try { st = fs.lstatSync(file); } catch { continue; }
  if (!st.isFile()) continue;
  if (st.size > 64 * 1024 * 1024) { add('WARN', 'SIZE', file, `skipped, ${st.size} bytes`); continue; }
  const buf = fs.readFileSync(file);
  const text = buf.toString('latin1'); // 1:1 bytes -> chars, like grep -a
  const ext = path.extname(file).toLowerCase();
  const base = path.basename(file);
  const isCode = CODE_EXT.has(ext);
  const inFontDir = /(^|\/)fonts?\//i.test(file);
  const fontish = FONT_EXT.has(ext) || (inFontDir && !NON_FONT_IN_FONTDIR.has(ext) && !DOC_NAMES.test(base));

  // --- MARKER (every file) ---
  for (const m of MARKERS) {
    const at = text.indexOf(m);
    if (at !== -1) { add('BLOCK', 'MARKER', file, `line ${lineAt(text, at)}: marker ${m} -> ${text.slice(Math.max(0, at - 60), at + 120)}`); break; }
  }

  // --- H2 / H3 (every file) ---
  if (text.includes('spawn(') && text.includes('detached') && /['"]-e['"]/.test(text)) add('BLOCK', 'H2', file, 'spawn( + detached + quoted -e');
  if (/(^|[^\w$.])eval\s*\(/.test(text) && text.includes('base64') && text.includes('Buffer') && !BUILTIN_H3_OK.some((r) => r.test(file))) // bare eval(), not page.$$eval(
    add(buf.length <= H3_MAX_BYTES && !/\.min\.|(^|\/)(vendor|node_modules)\//.test(file) ? 'BLOCK' : 'WARN', 'H3', file, `eval( + base64 + Buffer${buf.length > H3_MAX_BYTES ? ' (large bundle, review)' : ''}`);

  // --- package.json ---
  if (base === 'package.json') scanPackageJson(file, text);

  // --- .vscode/tasks.json ---
  if (/(^|\/)\.vscode\/tasks\.json$/.test(file)) {
    if (/(curl|wget|node\s+-e|base64|powershell|Invoke-WebRequest)/i.test(text)) add('BLOCK', 'VSCODE', file, 'tasks.json runs download/inline code');
    else if (/"runOn"\s*:\s*"folderOpen"/.test(text)) add('WARN', 'VSCODE', file, 'task auto-runs when the folder is opened');
  }

  // --- code files: global loader state, long / hidden lines ---
  if (isCode) {
    for (const rx of GLOBAL_ASSIGN) {
      const mm = rx.exec(text);
      if (mm) { add('BLOCK', 'GLOBAL', file, `line ${lineAt(text, mm.index)}: ${text.slice(Math.max(0, mm.index - 40), mm.index + 120)}`); break; }
    }
    const skipLong = !(MODE === 'deep') && (BUILD_DIR.test(file) || /\.min\.(c|m)?js$/.test(file));
    let worst = null;
    let hidden = null;
    let ln = 0;
    for (const line of text.split('\n')) {
      ln++;
      if (line.length < T.hiddenMinLine) continue;
      if (!hidden && (HIDE_GAP.test(line) || HIDE_LEAD.test(line)) && line.replace(/^\s+/, '').length > T.hiddenMinLine) {
        hidden = { ln, len: line.length, head: line.replace(/^[\s\S]*?[;}\)]?[ \t]{40,}/, '') };
      }
      if (line.length > T.longLine && (!worst || line.length > worst.len)) worst = { ln, len: line.length, line };
    }
    if (hidden) add('BLOCK', 'HIDDEN', file, `line ${hidden.ln} (${hidden.len} chars): code hidden behind whitespace -> ${hidden.head.slice(0, 160)}`);
    if (worst) {
      const obf = (worst.line.match(OBF_IDENT) || []).length;
      const hex = HEX_ARRAY.test(worst.line);
      const uni = (worst.line.match(/\\u00[0-9a-fA-F]{2}/g) || []).length; // 'l\u0065ngth' style property-name escapes
      if (obf >= T.obfIdentifiers || hex || uni >= T.unicodeEscapes) add('BLOCK', 'H1/OBF', file, `line ${worst.ln} len ${worst.len}, ${obf} _0x identifiers${hex ? ', hex string array' : ''}${uni >= T.unicodeEscapes ? `, ${uni} \\u00xx escapes` : ''}`);
      else if (!skipLong) add(STRICT_LONG ? 'BLOCK' : 'WARN', 'H1', file, `line ${worst.ln} is ${worst.len} chars (no obfuscation fingerprint - minified/SVG/generated?)`);
    }
  }

  // --- H5: font-like files ---
  if (fontish) {
    const hit = H5_NEEDLES.filter((n) => text.includes(n));
    if (text.includes('base64') && text.includes('Buffer')) hit.push('base64+Buffer');
    if (hit.length) add('BLOCK', 'H5', file, `readable code inside font file: ${hit.join(', ')}`);
    const magicOk = FONT_MAGIC.includes(buf.subarray(0, 4).toString('latin1'));
    const head = buf.subarray(0, 4096);
    if (!magicOk && ext !== '.eot' && printable(head) > 0.9) {
      const sample = text.slice(0, 4096);
      const looksLikeCode = /\b(function|var|const|let)\s+[\w$]+\s*[=(]|=>\s*[{(]|\brequire\s*\(|\bglobal\b/.test(sample) && !/^\s*<(!doctype|html|\?xml)/i.test(sample);
      add(looksLikeCode ? 'BLOCK' : 'WARN', 'H5', file, `text content disguised as ${ext || 'font'} file (not a font): ${text.replace(/\s+/g, ' ').trim().slice(0, 120)}`);
    }
    else if (!magicOk && ext !== '.eot' && FONT_EXT.has(ext) && ext !== '.lkf') add('WARN', 'H5', file, `bad font magic bytes ${JSON.stringify(buf.subarray(0, 4).toString('latin1'))}`);
    try {
      const end = magicOk ? fontStructuralEnd(buf) : null;
      if (end && buf.length > end + 3) {
        const tail = buf.subarray(end);
        if (tail.length >= 16 && printable(tail) > 0.8) add('BLOCK', 'H5', file, `${tail.length} bytes of readable text appended after font data: ${tail.toString('latin1').replace(/\s+/g, ' ').slice(0, 160)}`);
        else if (tail.length > 3) add('WARN', 'H5', file, `${tail.length} unexplained bytes after font data`);
      }
    } catch { /* truncated header */ }
  }
}

// ---- report ----
const blocks = findings.filter((f) => f.sev === 'BLOCK');
const warns = findings.filter((f) => f.sev === 'WARN');
const gh = process.env.GITHUB_ACTIONS === 'true';
const esc = (s) => s.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const lineOf = (f) => { const m = /\bline (\d+)/.exec(f.detail); return m ? Number(m[1]) : null; };
const where = (f) => (lineOf(f) ? `${f.file}:${lineOf(f)}` : f.file); // clickable "path:line"
const MAX_WARN = 25;
let shownWarn = 0;
for (const f of [...blocks, ...warns]) {
  if (f.sev === 'WARN' && ++shownWarn > MAX_WARN) continue;
  const tag = f.sev === 'BLOCK' ? 'BLOCKED' : 'warning';
  const short = f.detail.slice(0, 200);
  if (gh) {
    // The file path is repeated inside the message: GitHub only shows the file= property
    // in the annotations panel, the raw log would otherwise show just the excerpt.
    const ln = lineOf(f) ? `,line=${lineOf(f)}` : '';
    console.log(`::${f.sev === 'BLOCK' ? 'error' : 'warning'} file=${f.file}${ln},title=PolinRider ${f.check}::${esc(`${where(f)} [${f.check}] ${short}`)}`);
  } else console.log(`${tag} [${f.check}] ${where(f)}\n    ${short}`);
}
if (process.env.GITHUB_STEP_SUMMARY && (blocks.length || warns.length)) {
  const rows = [...blocks, ...warns].map((f) => `| ${f.sev} | ${f.check} | \`${where(f)}\` | ${f.detail.replace(/\|/g, '\\|').slice(0, 140)} |`);
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### PolinRider scan\n| Severity | Check | File (path:line) | Detail |\n|---|---|---|---|\n${rows.join('\n')}\n`);
}
if (warns.length > MAX_WARN) console.log(`... ${warns.length - MAX_WARN} more warning(s) not shown`);
if (blocks.length) {
  const byFile = new Map();
  for (const f of blocks) byFile.set(f.file, [...(byFile.get(f.file) || []), f.check]);
  console.log('\nFLAGGED FILES (path - checks):');
  for (const [file, checks] of byFile) console.log(`  ${file}  - ${[...new Set(checks)].join(', ')}`);
}
if (blocks.length) {
  console.log(`
==========================================================
  BLOCKED - PolinRider / obfuscated-JS malware indicators
  scope: ${MODE}   rules: ${RULES_SOURCE}${RULES.version ? ` v${RULES.version}` : ''}   files scanned: ${files.length}   blocking: ${blocks.length}   warnings: ${warns.length}
==========================================================
What to do:
  1. Open each flagged file and scroll to the END of the line/file: the payload is appended
     after legitimate code, often after hundreds of spaces or tabs, or hidden in a "font".
  2. Remove it, and remove any "node api.js &&" / "node dist/setup.js" script prefix.
  3. Do NOT bypass with --no-verify; CI runs the same scan on every branch.
  4. If you did not write it, your machine may be compromised: rotate GitHub/npm/SSH
     credentials and .env secrets, and tell the security owner.`);
  process.exit(1);
}
if (MODE !== 'staged') console.log(`polinrider-scan: ${files.length} files (${MODE}, rules ${RULES_SOURCE}${RULES.version ? ` v${RULES.version}` : ''}) clean${warns.length ? `, ${warns.length} warning(s)` : ''}`);
process.exit(0);

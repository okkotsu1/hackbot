#!/usr/bin/env node
/*
 * hackbot JS AST analyzer
 * -----------------------
 * Deterministic structural checks for saved JavaScript (including JS dressed as
 * .html and inline <script> blocks). It reports observations and coverage gaps,
 * not vulnerability verdicts. Babel parses; nothing here is regex-first except
 * secret scanning on raw lines.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const parser = require('@babel/parser');
const traverse = require('@babel/traverse').default;
const t = require('@babel/types');

const VERSION = '1.0.0';
const JS_EXTS = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.html', '.htm']);
const SKIP_DIRS = new Set(['node_modules', '.git', '.svn', 'dist', 'build', '__pycache__']);

const GLOBALS = new Set([
  'window', 'document', 'console', 'fetch', 'require', 'module', 'exports', 'process', 'global', 'globalThis',
  'setTimeout', 'setInterval', 'clearTimeout', 'clearInterval', 'setImmediate', 'queueMicrotask', 'requestAnimationFrame',
  'cancelAnimationFrame', 'requestIdleCallback', 'JSON', 'Object', 'Array', 'String', 'Number', 'Boolean', 'Math', 'Date',
  'RegExp', 'Error', 'TypeError', 'RangeError', 'SyntaxError', 'Promise', 'Symbol', 'Map', 'Set', 'WeakMap', 'WeakSet',
  'Proxy', 'Reflect', 'BigInt', 'Intl', 'URL', 'URLSearchParams', 'TextEncoder', 'TextDecoder', 'atob', 'btoa',
  'decodeURIComponent', 'encodeURIComponent', 'decodeURI', 'encodeURI', 'parseInt', 'parseFloat', 'isNaN', 'isFinite',
  'alert', 'confirm', 'prompt', 'localStorage', 'sessionStorage', 'navigator', 'location', 'history', 'screen',
  'XMLHttpRequest', 'Image', 'Audio', 'WebSocket', 'EventSource', 'FormData', 'Blob', 'File', 'FileReader',
  'CustomEvent', 'Event', 'Worker', 'SharedWorker', 'ServiceWorker', 'crypto', 'performance', 'structuredClone',
  'self', 'top', 'parent', 'opener', 'frames', 'postMessage', 'addEventListener', 'removeEventListener', 'dispatchEvent',
  'getComputedStyle', 'matchMedia', 'customElements', 'Uint8Array', 'Int8Array', 'Uint16Array', 'Int16Array',
  'Uint32Array', 'Int32Array', 'Float32Array', 'Float64Array', 'ArrayBuffer', 'DataView', 'eval', 'Function', 'arguments',
  'undefined', 'NaN', 'Infinity', 'escape', 'unescape', 'Components', 'ChromeUtils', 'SpecialPowers', 'reportError',
]);

const HTML_SINKS = new Set(['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'write', 'writeln', 'html', 'append', 'prepend', 'after', 'before', 'replaceWith', 'replaceAll']);
const HTML_CALLS = new Set(['insertAdjacentHTML', 'write', 'writeln', 'html', 'append', 'prepend', 'replaceWith']);
const LOCATION_PROPS = new Set(['href', 'assign', 'replace']);
const WRAPPERS = new Set(['decodeURIComponent', 'decodeURI', 'atob', 'escape', 'unescape', 'String', 'JSON.stringify']);
const NET_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request']);
const SENSITIVE_ATTRS = /^(on[a-z]+|href|src|action|formaction|xlink:href|srcdoc|style)$/i;

const SECRET_PATTERNS = [
  ['google_api_key', /\bAIza[0-9A-Za-z_\-]{30,45}\b/g],
  ['aws_access_key_id', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ['github_token', /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g],
  ['github_pat', /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g],
  ['slack_token', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g],
  ['stripe_secret', /\bsk_(?:live|test)_[0-9A-Za-z]{10,}\b/g],
  ['jwt', /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g],
  ['private_key', /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g],
  ['firebase_api_key', /apiKey\s*[:=]\s*['"](AIza[0-9A-Za-z_\-]{20,})['"]/g],
];

function parseArgs(argv) {
  const args = { inputs: [], out: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--out' || a === '-o') { args.out = argv[++i]; }
    else if (a === '--help' || a === '-h') { console.log('Usage: node analyzer.js <file-or-dir>... [--out report.json]'); process.exit(0); }
    else { args.inputs.push(a); }
  }
  if (!args.inputs.length) {
    console.error('Usage: node analyzer.js <file-or-dir>... [--out report.json]');
    process.exit(2);
  }
  return args;
}

function walk(inputs) {
  const out = [];
  for (const input of inputs) {
    const abs = path.resolve(input);
    if (!fs.existsSync(abs)) { out.push({ path: abs, missing: true }); continue; }
    const st = fs.statSync(abs);
    if (st.isDirectory()) {
      for (const name of fs.readdirSync(abs).sort()) {
        if (SKIP_DIRS.has(name)) continue;
        out.push(...walk([path.join(abs, name)]));
      }
    } else if (st.isFile()) {
      out.push({ path: abs });
    }
  }
  return out;
}

function maskSecret(value) {
  if (!value) return '';
  if (value.length <= 10) return value.slice(0, 2) + '...';
  return value.slice(0, 6) + '...' + value.slice(-4) + ` (len=${value.length})`;
}

function sha(value) {
  return crypto.createHash('sha256').update(value).digest('hex').slice(0, 12);
}

function looksHtml(text) {
  const s = text.replace(/^\uFEFF/, '').trimStart().slice(0, 400);
  if (!s.startsWith('<')) return false;
  return /^<(!doctype|html|head|body|script|div|meta|link|title|style|template|section|main|nav|form|table|iframe|svg|noscript|h1|p)\b/i.test(s);
}

function detectKind(filePath, text) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.json') return 'json';
  if (ext === '.html' || ext === '.htm') return looksHtml(text) ? 'html' : 'js-in-html';
  if (['.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx'].includes(ext)) return 'js';
  const trimmed = text.trimStart();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try { JSON.parse(text); return 'json'; } catch (_) { /* not json */ }
  }
  if (looksHtml(text)) return 'html';
  return 'js-sniffed';
}

function babelPlugins(filePath, isTsx) {
  const ext = path.extname(filePath).toLowerCase();
  const plugins = [
    'jsx',
    ['typescript', { isTSX: isTsx || ext === '.tsx', disallowAmbiguousJSXLike: false }],
    'classProperties', 'classPrivateProperties', 'classPrivateMethods', 'dynamicImport', 'topLevelAwait',
    'optionalChaining', 'nullishCoalescingOperator', 'objectRestSpread', 'decorators-legacy', 'importMeta',
    'exportDefaultFrom', 'exportNamespaceFrom', 'logicalAssignment', 'numericSeparator', 'optionalCatchBinding',
    'bigInt', 'importAssertions', 'classStaticBlock', 'privateIn', 'topLevelAwait',
  ];
  return plugins;
}

function parseJs(code, filePath, isTsx = false) {
  return parser.parse(code, {
    sourceType: 'unambiguous',
    allowAwaitOutsideFunction: true,
    allowReturnOutsideFunction: true,
    allowImportExportEverywhere: true,
    allowSuperOutsideMethod: true,
    allowUndeclaredExports: true,
    errorRecovery: false,
    ranges: false,
    tokens: false,
    plugins: babelPlugins(filePath, isTsx),
  });
}

function propName(node) {
  if (!node) return null;
  if (t.isIdentifier(node)) return node.name;
  if (t.isStringLiteral(node)) return node.value;
  if (t.isNumericLiteral(node)) return String(node.value);
  if (t.isPrivateName(node)) return '#' + node.id.name;
  return null;
}

function memberPath(node) {
  if (t.isIdentifier(node)) return node.name;
  if (t.isMemberExpression(node) || t.isOptionalMemberExpression(node)) {
    const obj = memberPath(node.object);
    const p = propName(node.property);
    if (obj && p) return obj + (node.computed ? '[' + p + ']' : '.' + p);
  }
  return null;
}

function isLocationObject(node) {
  if (!node) return false;
  if (t.isIdentifier(node) && node.name === 'location') return true;
  if (t.isMemberExpression(node) || t.isOptionalMemberExpression(node)) {
    const mp = memberPath(node);
    return mp === 'window.location' || mp === 'document.location' || mp === 'top.location' || mp === 'parent.location';
  }
  return false;
}

function resolveConstInit(nodePath) {
  const visited = new Set();
  let current = nodePath;
  while (current && t.isIdentifier(current.node) && !visited.has(current.node.name)) {
    visited.add(current.node.name);
    const binding = current.scope.getBinding(current.node.name);
    if (!binding || !binding.path.isVariableDeclarator()) return null;
    const initPath = binding.path.get('init');
    if (!initPath || !initPath.node) return null;
    current = initPath;
  }
  return current && current.node ? current : null;
}

function extractString(node, nodePath, depth = 0) {
  if (!node || depth > 6) return null;
  if (t.isStringLiteral(node)) return node.value;
  if (t.isNumericLiteral(node)) return String(node.value);
  if (t.isTemplateLiteral(node)) {
    let s = '';
    for (let i = 0; i < node.quasis.length; i++) {
      s += node.quasis[i].value.cooked != null ? node.quasis[i].value.cooked : node.quasis[i].value.raw;
      if (i < node.expressions.length) s += '${expr}';
    }
    return s;
  }
  if (t.isBinaryExpression(node) && node.operator === '+') {
    const a = extractString(node.left, nodePath, depth + 1);
    const b = extractString(node.right, nodePath, depth + 1);
    if (a !== null && b !== null) return a + b;
    if (a !== null) return a + '{expr}';
    return null;
  }
  if (t.isConditionalExpression(node)) {
    return extractString(node.consequent, nodePath, depth + 1) || extractString(node.alternate, nodePath, depth + 1);
  }
  if (t.isIdentifier(node)) {
    const binding = nodePath.scope.getBinding(node.name);
    if (binding && binding.path.isVariableDeclarator() && binding.constant) {
      const initPath = binding.path.get('init');
      if (initPath && initPath.node) return extractString(initPath.node, initPath, depth + 1);
    }
    return null;
  }
  if (t.isCallExpression(node)) {
    const callee = node.callee;
    if (t.isIdentifier(callee) && ['String', 'decodeURIComponent', 'atob', 'encodeURIComponent'].includes(callee.name) && node.arguments[0]) {
      const inner = extractString(node.arguments[0], nodePath, depth + 1);
      if (inner !== null) return callee.name === 'atob' ? `<atob:${inner.slice(0, 40)}>` : inner;
    }
    if (t.isMemberExpression(callee)) {
      const prop = propName(callee.property);
      if (prop === 'join' && t.isArrayExpression(callee.object) && callee.object.elements.length) {
        const parts = callee.object.elements.map((el) => extractString(el, nodePath, depth + 1));
        if (parts.every((p) => p !== null)) return parts.join('');
      }
    }
  }
  return null;
}

function lineSnippet(lines, line, max = 220) {
  if (!line || line < 1 || line > lines.length) return '';
  const s = lines[line - 1].trim();
  return s.length > max ? s.slice(0, max) + '...' : s;
}

function analyzeUnit(code, filePath, lines, relFile, ctx, unitInfo) {
  let ast;
  try {
    ast = parseJs(code, filePath, unitInfo.isTsx);
  } catch (err) {
    return { ok: false, error: String(err && err.message ? err.message : err), loc: err && err.loc ? err.loc : null };
  }
  const absLine = (node) => {
    const loc = (node && node.loc && node.loc.start) || { line: 1 };
    return (unitInfo.startLine ? unitInfo.startLine - 1 : 0) + loc.line;
  };
  const addObs = (type, node, detail, severity = 'info', extra = {}) => {
    const loc = (node && node.loc && node.loc.start) || { line: unitInfo.startLine || 1, column: 0 };
    const line = absLine(node);
    const dedupeKey = [type, relFile, line, detail.key || JSON.stringify(extra) || ''].join('|');
    if (ctx.seenObs.has(dedupeKey)) return;
    ctx.seenObs.add(dedupeKey);
    const obs = {
      id: null,
      type,
      file: relFile,
      line,
      column: loc.column,
      severity,
      detail,
      code: ctx.lines[line - 1] ? ctx.lines[line - 1].trim().slice(0, 240) : '',
      unit: unitInfo.name || null,
    };
    Object.assign(obs, extra);
    ctx.observations.push(obs);
  };
  const addUnresolved = (node, name, reason) => {
    if (ctx.unresolved.length >= 300) return;
    const loc = (node && node.loc && node.loc.start) || { line: 1, column: 0 };
    const line = (unitInfo.startLine ? unitInfo.startLine - 1 : 0) + loc.line;
    const key = [relFile, line, name, reason].join('|');
    if (ctx.seenUnresolved.has(key)) return;
    ctx.seenUnresolved.add(key);
    ctx.unresolved.push({ file: relFile, line, name, reason });
  };

  // ---------- taint helpers (only used inside message handlers) ----------
  function tainted(node, nodePath, params, depth = 0, visiting = new Set()) {
    if (!node || depth > 30) return false;
    if (t.isIdentifier(node)) {
      if (params.has(node.name)) return false;
      const binding = nodePath.scope.getBinding(node.name);
      if (!binding) return false;
      if (binding.path.isVariableDeclarator() && binding.constant !== false) {
        const id = binding.identifier && binding.identifier.start;
        if (visiting.has(id)) return false;
        visiting.add(id);
        const initPath = binding.path.get('init');
        const r = initPath && initPath.node ? tainted(initPath.node, initPath, params, depth + 1, visiting) : false;
        visiting.delete(id);
        return r;
      }
      return false;
    }
    if (t.isMemberExpression(node) || t.isOptionalMemberExpression(node)) {
      const obj = node.object;
      const prop = propName(node.property);
      if (t.isIdentifier(obj) && params.has(obj.name)) {
        const origin = obj.name + '.' + prop;
        if (prop === 'data') return origin;
        return false;
      }
      if (isLocationObject(obj)) {
        if (['search', 'hash', 'href', 'pathname'].includes(prop)) return 'location.' + prop;
        return false;
      }
      if (t.isIdentifier(obj) && obj.name === 'document') {
        if (['URL', 'referrer', 'cookie', 'documentURI'].includes(prop)) return 'document.' + prop;
        return false;
      }
      // e.g. foo.bar where foo is tainted? property read on tainted object isn't necessarily tainted; skip
      return false;
    }
    if (t.isCallExpression(node)) {
      const callee = node.callee;
      if (t.isIdentifier(callee) && WRAPPERS.has(callee.name) && node.arguments[0]) {
        const inner = tainted(node.arguments[0], nodePath, params, depth + 1, visiting);
        if (inner) return inner + ' -> ' + callee.name + '()';
      }
      if (t.isMemberExpression(callee) || t.isOptionalMemberExpression(callee)) {
        const prop = propName(callee.property);
        const obj = callee.object;
        if (t.isIdentifier(obj) && ['localStorage', 'sessionStorage'].includes(obj.name) && prop === 'getItem') {
          return obj.name + '.getItem()';
        }
        if (prop === 'get' && t.isMemberExpression(obj) && propName(obj.property) === 'searchParams') {
          return 'URL.searchParams.get()';
        }
        if (prop === 'get') {
          const resolved = resolveConstInit(obj);
          if (resolved && t.isNewExpression(resolved.node) && t.isIdentifier(resolved.node.callee) && resolved.node.callee.name === 'URLSearchParams') {
            return 'URLSearchParams.get()';
          }
        }
        if (prop === 'get' && t.isIdentifier(obj) && obj.name === 'params') return 'route params.get()';
        if (['toString', 'slice', 'substring', 'substr', 'trim', 'replace', 'replaceAll', 'toLowerCase', 'toUpperCase', 'concat'].includes(prop)) {
          const inner = tainted(obj, nodePath, params, depth + 1, visiting);
          if (inner) return inner;
        }
      }
      return false;
    }
    if (t.isTemplateLiteral(node)) {
      for (const e of node.expressions) { const r = tainted(e, nodePath, params, depth + 1, visiting); if (r) return r; }
      return false;
    }
    if (t.isBinaryExpression(node)) {
      return tainted(node.left, nodePath, params, depth + 1, visiting) || tainted(node.right, nodePath, params, depth + 1, visiting);
    }
    if (t.isLogicalExpression(node)) {
      return tainted(node.left, nodePath, params, depth + 1, visiting) || tainted(node.right, nodePath, params, depth + 1, visiting);
    }
    if (t.isConditionalExpression(node)) {
      return tainted(node.consequent, nodePath, params, depth + 1, visiting) || tainted(node.alternate, nodePath, params, depth + 1, visiting);
    }
    if (t.isSequenceExpression(node)) {
      for (const e of node.expressions) { const r = tainted(e, nodePath, params, depth + 1, visiting); if (r) return r; }
      return false;
    }
    if (t.isAwaitExpression(node)) return tainted(node.argument, nodePath, params, depth + 1, visiting);
    if (t.isParenthesizedExpression(node) || t.isTSAsExpression(node) || t.isTypeCastExpression(node) || t.isTSNonNullExpression(node)) {
      return tainted(node.expression, nodePath, params, depth + 1, visiting);
    }
    if (t.isAssignmentExpression(node) && node.operator === '=') return tainted(node.right, nodePath, params, depth + 1, visiting);
    return false;
  }

  function analyzeHandler(handlerPath, listenerNode, listenerLine) {
    if (!handlerPath || !handlerPath.node || !(handlerPath.isFunction() || handlerPath.isArrowFunctionExpression())) {
      addUnresolved(listenerNode, 'message-handler', 'handler could not be resolved to a function in this file');
      addObs('postmessage_listener', listenerNode, {
        key: 'unresolved-handler',
        handler_resolved: false,
        note: 'Message listener handler is not locally resolvable; origin/source checks and taint were NOT evaluated.',
      }, 'lead');
      return;
    }
    const params = new Set();
    for (const p of handlerPath.node.params || []) {
      if (t.isIdentifier(p)) params.add(p.name);
      else if (t.isAssignmentPattern(p) && t.isIdentifier(p.left)) params.add(p.left.name);
      else if (t.isObjectPattern(p)) {
        for (const prop of p.properties) if (t.isObjectProperty(prop) && t.isIdentifier(prop.value)) params.add(prop.value.name);
      }
    }
    const checks = [];
    const weakChecks = [];
    const taintLeads = [];
    let sinkObserved = 0;
    const addCheck = (check, node) => {
      const loc = node.loc && node.loc.start ? node.loc.start : { line: 1, column: 0 };
      checks.push({ ...check, line: (unitInfo.startLine ? unitInfo.startLine - 1 : 0) + loc.line });
      if (check.weak) weakChecks.push(check.kind + ':' + check.pattern);
    };
    handlerPath.traverse({
      MemberExpression(p) {
        const node = p.node;
        if (!t.isIdentifier(node.object) || !params.has(node.object.name)) return;
        const prop = propName(node.property);
        if (prop !== 'origin' && prop !== 'source') return;
        const parent = p.parentPath;
        let check = { kind: prop, pattern: 'reference', weak: false };
        if (parent && parent.isBinaryExpression()) {
          const op = parent.node.operator;
          const other = parent.node.left === node ? parent.node.right : parent.node.left;
          const val = extractString(other, parent, 0);
          check = { kind: prop, operator: op, value: val, pattern: op === '===' || op === '==' ? 'exact-compare' : 'loose-compare', weak: false };
        } else if (parent && parent.isCallExpression() && parent.node.callee === node) {
          check = { kind: prop, pattern: 'used-as-value', weak: true };
        } else if (parent && parent.isMemberExpression() && parent.node.object === node) {
          const method = propName(parent.node.property);
          const gparent = parent.parentPath;
          if (['indexOf', 'startsWith', 'endsWith', 'includes', 'match', 'search'].includes(method)) {
            let value = null;
            if (gparent && gparent.isCallExpression() && gparent.node.arguments.length) {
              value = extractString(gparent.node.arguments[0], gparent, 0);
            }
            const weak = ['indexOf', 'startsWith', 'endsWith', 'includes'].includes(method);
            check = { kind: prop, pattern: method, value, weak };
            if (method === 'indexOf' && gparent && gparent.parentPath) {
              const gp = gparent.parentPath;
              if (gp.isBinaryExpression() && ['===', '!==', '>', '>=', '<', '<=', '==', '!='].includes(gp.node.operator)) {
                check.pattern = 'indexOf-compare(' + gp.node.operator + ')';
                check.weak = false;
              }
            }
          } else {
            check = { kind: prop, pattern: 'member-call:' + method, weak: true };
          }
        } else if (parent && parent.isUnaryExpression() && parent.node.operator === '!') {
          check = { kind: prop, pattern: 'truthy-check', weak: true };
        }
        addCheck(check, node);
      },
      AssignmentExpression(p) {
        const node = p.node;
        const left = node.left;
        if (t.isMemberExpression(left) || t.isOptionalMemberExpression(left)) {
          const prop = propName(left.property);
          if (prop && HTML_SINKS.has(prop)) {
            const source = tainted(node.right, p, params, 0, new Set());
            sinkObserved++;
            if (source) {
              taintLeads.push({ sink: prop, source, line: absLine(node) });
              addObs('tainted_html_sink', node, {
                key: prop + ':' + source,
                sink: prop,
                taint_source: source,
                sink_code: (ctx.lines[absLine(node) - 1] || '').trim().slice(0, 240),
                message_data_reaches_sink: true,
              }, 'high-lead');
            } else if (prop === 'innerHTML' || prop === 'outerHTML' || prop === 'insertAdjacentHTML') {
              const val = extractString(node.right, p, 0);
              addObs('html_sink', node, {
                key: prop + ':' + (val || 'dynamic'),
                sink: prop,
                static_value: val === null ? null : val,
                taint: 'not-tracked-or-not-from-message',
              }, val === null ? 'lead' : 'info');
            }
          }
          if (isLocationObject(left.object) && LOCATION_PROPS.has(prop)) {
            const source = tainted(node.right, p, params, 0, new Set());
            if (source) {
              taintLeads.push({ sink: 'location.' + prop, source, line: (unitInfo.startLine || 1) + (node.loc ? node.loc.start.line - 1 : 0) });
              addObs('tainted_navigation_sink', node, { key: prop + ':' + source, sink: 'location.' + prop, taint_source: source }, 'high-lead');
            }
          }
        }
        if (t.isIdentifier(left) && left.name === 'location' && params.size) {
          const source = tainted(node.right, p, params, 0, new Set());
          if (source) taintLeads.push({ sink: 'location', source, line: 0 });
        }
      },
      CallExpression(p) {
        const node = p.node;
        const callee = node.callee;
        if (t.isMemberExpression(callee) || t.isOptionalMemberExpression(callee)) {
          const prop = propName(callee.property);
          const obj = callee.object;
          if (prop && HTML_CALLS.has(prop)) {
            const argIndex = ['insertAdjacentHTML'].includes(prop) ? 1 : 0;
            const arg = node.arguments[argIndex];
            const source = arg ? tainted(arg, p, params, 0, new Set()) : false;
            sinkObserved++;
            if (source) {
              taintLeads.push({ sink: prop, source, line: 0 });
              addObs('tainted_html_sink', node, { key: prop + ':' + source, sink: prop, taint_source: source, message_data_reaches_sink: true }, 'high-lead');
            } else if (prop === 'html' || prop === 'write' || prop === 'writeln') {
              const val = arg ? extractString(arg, p, 0) : null;
              addObs('html_sink', node, { key: prop + ':' + (val || 'dynamic'), sink: prop, static_value: val === null ? null : val }, val === null ? 'lead' : 'info');
            }
          }
          if (prop === 'setAttribute' && node.arguments.length >= 2) {
            const attr = extractString(node.arguments[0], p, 0);
            const source = tainted(node.arguments[1], p, params, 0, new Set());
            if (attr && SENSITIVE_ATTRS.test(attr) && source) {
              taintLeads.push({ sink: 'setAttribute(' + attr + ')', source, line: 0 });
              addObs('tainted_attribute_sink', node, { key: attr + ':' + source, sink: 'setAttribute', attribute: attr, taint_source: source }, 'high-lead');
            }
          }
          if (isLocationObject(obj) && ['assign', 'replace'].includes(prop)) {
            const source = node.arguments[0] ? tainted(node.arguments[0], p, params, 0, new Set()) : false;
            if (source) {
              taintLeads.push({ sink: 'location.' + prop, source, line: 0 });
              addObs('tainted_navigation_sink', node, { key: prop + ':' + source, sink: 'location.' + prop, taint_source: source }, 'high-lead');
            }
          }
          if (prop === 'open') {
            const mp = memberPath(obj);
            if (mp === 'window' || mp === null) {
              const src = node.arguments[0] ? tainted(node.arguments[0], p, params, 0, new Set()) : false;
              if (src) {
                taintLeads.push({ sink: 'window.open', source: src, line: 0 });
                addObs('tainted_navigation_sink', node, { key: 'open:' + src, sink: 'window.open', taint_source: src }, 'high-lead');
              }
            }
          }
        } else if (t.isIdentifier(callee)) {
          if (callee.name === 'eval') {
            const src = node.arguments[0] ? tainted(node.arguments[0], p, params, 0, new Set()) : false;
            if (src) {
              taintLeads.push({ sink: 'eval', source: src, line: 0 });
              addObs('tainted_code_exec_sink', node, { key: 'eval:' + src, sink: 'eval', taint_source: src }, 'high-lead');
            }
          }
          if (callee.name === 'setTimeout' || callee.name === 'setInterval') {
            const arg = node.arguments[0];
            const src = arg ? tainted(arg, p, params, 0, new Set()) : false;
            if (src) {
              taintLeads.push({ sink: callee.name, source: src, line: 0 });
              addObs('tainted_code_exec_sink', node, { key: callee.name + ':' + src, sink: callee.name, taint_source: src }, 'high-lead');
            }
          }
        }
      },
      NewExpression(p) {
        const node = p.node;
        if (t.isIdentifier(node.callee) && node.callee.name === 'Function') {
          const sources = node.arguments.map((a) => tainted(a, p, params, 0, new Set())).filter(Boolean);
          if (sources.length) {
            taintLeads.push({ sink: 'new Function', source: sources[0], line: 0 });
            addObs('tainted_code_exec_sink', node, { key: 'Function:' + sources[0], sink: 'new Function', taint_source: sources[0] }, 'high-lead');
          }
        }
      },
    });
    // de-duplicate origin/source checks by kind+pattern+value while keeping exact values
    const uniqChecks = [];
    const seen = new Set();
    for (const c of checks) {
      const k = JSON.stringify(c);
      if (!seen.has(k)) { seen.add(k); uniqChecks.push(c); }
    }
    const originChecks = uniqChecks.filter((c) => c.kind === 'origin');
    const sourceChecks = uniqChecks.filter((c) => c.kind === 'source');
    addObs('postmessage_listener', listenerNode, {
      key: 'listener',
      origin_checked: originChecks.length > 0,
      source_checked: sourceChecks.length > 0,
      origin_checks: originChecks,
      source_checks: sourceChecks,
      weak_checks: weakChecks,
      handler_line: handlerPath.node.loc && handlerPath.node.loc.start ? (unitInfo.startLine ? unitInfo.startLine - 1 : 0) + handlerPath.node.loc.start.line : null,
      taint_leads: taintLeads,
      sinks_seen_in_handler: sinkObserved,
      note: originChecks.length === 0 ? 'No e.origin check observed in handler. Verify manually; message handlers without origin checks are a lead, not a finding.' : (weakChecks.length ? 'Weak-looking origin check pattern present; review exact values.' : 'Origin check pattern present; verify exact comparison against attacker-controlled values.'),
    }, originChecks.length === 0 ? 'high-lead' : (weakChecks.length ? 'lead' : 'info'));
  }

  traverse(ast, {
    // -------- message listener registrations --------
    CallExpression(p) {
      const node = p.node;
      const callee = node.callee;
      let listenerNode = null;
      if (t.isMemberExpression(callee) || t.isOptionalMemberExpression(callee)) {
        const prop = propName(callee.property);
        const objName = memberPath(callee.object) || '';
        if ((prop === 'addEventListener' || prop === 'addListener') && node.arguments.length >= 2) {
          const evt = extractString(node.arguments[0], p, 0);
          if (evt === 'message' || evt === 'messageerror') listenerNode = node;
        }
        if ((prop === 'on' || prop === 'bind' || prop === 'addEventListener') && node.arguments.length >= 2 && /(^|\$|jQuery)\(?window\)?/.test(objName)) {
          const evt = extractString(node.arguments[0], p, 0);
          if (evt === 'message') listenerNode = node;
        }
        if (listenerNode) {
          const argPath = p.get('arguments')[1];
          if (argPath) {
            let handlerPath = null;
            if (argPath.isFunction() || argPath.isArrowFunctionExpression()) handlerPath = argPath;
            else if (argPath.isIdentifier()) {
              const binding = argPath.scope.getBinding(argPath.node.name);
              if (binding) {
                if (binding.path.isFunction()) handlerPath = binding.path;
                else if (binding.path.isVariableDeclarator()) {
                  const ip = binding.path.get('init');
                  if (ip && (ip.isFunction() || ip.isArrowFunctionExpression())) handlerPath = ip;
                }
              }
            }
            analyzeHandler(handlerPath, node, 0);
          }
          return;
        }
        // postMessage send
        if (prop === 'postMessage' && node.arguments.length >= 2) {
          const target = extractString(node.arguments[1], p, 0);
          const dataPreview = extractString(node.arguments[0], p, 0);
          const receiver = memberPath(callee.object) || '?';
          addObs('postmessage_send', node, {
            key: receiver + ':' + (target || 'dynamic'),
            receiver,
            target_origin: target,
            wildcard: target === '*',
            data_static: dataPreview,
          }, target === '*' ? 'lead' : 'info');
          return;
        }
        // network: xmlhttprequest .open(method,url)
        if (prop === 'open' && node.arguments.length >= 2) {
          const m = extractString(node.arguments[0], p, 0);
          const u = extractString(node.arguments[1], p, 0);
          if (m && ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].includes(m.toUpperCase()) && u !== null) {
            addObs('network_url', node, { key: 'xhr:' + m.toUpperCase() + ':' + u, url: u, method: m.toUpperCase(), via: 'XMLHttpRequest.open' }, isApiLike(u) ? 'lead' : 'info');
            return;
          }
        }
        // axios / $ / jQuery
        if (NET_METHODS.has(prop)) {
          const targetStr = extractString(node.arguments[0], p, 0);
          if (targetStr !== null) {
            const baseObj = memberPath(callee.object) || '';
            const isAxios = /(^|\.)axios$/.test(baseObj) || baseObj === '$' || baseObj === 'jQuery' || /\$http$|\.http$|api$|client$/.test(baseObj);
            if (isAxios && targetStr.length > 1) {
              addObs('network_url', node, { key: baseObj + ':' + prop + ':' + targetStr, url: targetStr, method: prop.toUpperCase(), via: baseObj + '.' + prop }, isApiLike(targetStr) ? 'lead' : 'info');
              return;
            }
          }
          if (receiverIsAxios(callee.object)) {
            const u = extractString(node.arguments[0], p, 0);
            if (u !== null) addObs('network_url', node, { key: 'axios:' + prop + ':' + u, url: u, method: prop.toUpperCase(), via: 'axios.' + prop }, 'lead');
          }
        }
        // sink calls (non-handler context)
        if (HTML_CALLS.has(prop)) {
          const argIndex = prop === 'insertAdjacentHTML' ? 1 : 0;
          const val = node.arguments[argIndex] ? extractString(node.arguments[argIndex], p, 0) : null;
          if (prop === 'html' || prop === 'write' || prop === 'writeln' || prop === 'insertAdjacentHTML') {
            addObs('html_sink', node, { key: 'call:' + prop + ':' + (val || 'dynamic'), sink: prop, static_value: val, call: true }, val === null ? 'lead' : 'info');
          }
        }
        if (prop === 'setAttribute' && node.arguments.length >= 2) {
          const attr = extractString(node.arguments[0], p, 0);
          const val = extractString(node.arguments[1], p, 0);
          if (attr && /^(href|src|action|formaction|xlink:href|srcdoc)$/i.test(attr) && val && /^javascript:/i.test(val.trim())) {
            addObs('dangerous_url', node, { key: 'setAttribute:' + attr, attribute: attr, value: val }, 'lead');
          }
        }
        if (prop === 'join' || prop === 'replace') { /* noop */ }
      } else if (t.isIdentifier(callee)) {
        // fetch(...)
        if (callee.name === 'fetch' && node.arguments.length >= 1) {
          const u = extractString(node.arguments[0], p, 0);
          if (u !== null) {
            let method = 'GET';
            const opts = node.arguments[1];
            if (opts && t.isObjectExpression(opts)) {
              for (const prop of opts.properties) {
                if (t.isObjectProperty(prop) && propName(prop.key) === 'method') {
                  const m = extractString(prop.value, p, 0);
                  if (m) method = m.toUpperCase();
                }
              }
            }
            addObs('network_url', node, { key: 'fetch:' + method + ':' + u, url: u, method, via: 'fetch' }, isApiLike(u) ? 'lead' : 'info');
          }
        }
        // eval / Function
        if (callee.name === 'eval') {
          const val = node.arguments[0] ? extractString(node.arguments[0], p, 0) : null;
          addObs('code_exec_sink', node, { key: 'eval:' + (val || 'dynamic'), sink: 'eval', static_value: val }, 'lead');
        }
        if (callee.name === 'setTimeout' || callee.name === 'setInterval') {
          const a = node.arguments[0];
          if (a && (t.isStringLiteral(a) || t.isTemplateLiteral(a) || (t.isBinaryExpression(a) && a.operator === '+'))) {
            addObs('code_exec_sink', node, { key: callee.name + ':' + (extractString(a, p, 0) || 'dynamic'), sink: callee.name, static_value: extractString(a, p, 0) }, 'lead');
          }
        }
        // unresolved bare calls
        if (!GLOBALS.has(callee.name) && !p.scope.getBinding(callee.name)) {
          addUnresolved(node, callee.name, 'call to identifier with no local binding');
        }
      }
    },
    NewExpression(p) {
      const node = p.node;
      const c = node.callee;
      if (t.isIdentifier(c)) {
        if (c.name === 'WebSocket' || c.name === 'EventSource') {
          const u = node.arguments[0] ? extractString(node.arguments[0], p, 0) : null;
          if (u !== null) addObs('network_url', node, { key: c.name + ':' + u, url: u, method: c.name.toUpperCase(), via: 'new ' + c.name }, 'lead');
        }
        if (c.name === 'Function') {
          addObs('code_exec_sink', node, { key: 'new Function', sink: 'new Function' }, 'lead');
        }
      }
    },
    AssignmentExpression(p) {
      const node = p.node;
      // window.onmessage = fn / onmessage = fn
      const left = node.left;
      let isOnMessage = false;
      if (t.isIdentifier(left) && left.name === 'onmessage') isOnMessage = true;
      if ((t.isMemberExpression(left) || t.isOptionalMemberExpression(left)) && propName(left.property) === 'onmessage') isOnMessage = true;
      if (isOnMessage) {
        const rp = p.get('right');
        let hp = null;
        if (rp.isFunction() || rp.isArrowFunctionExpression()) hp = rp;
        else if (rp.isIdentifier()) {
          const b = rp.scope.getBinding(rp.node.name);
          if (b && b.path.isFunction()) hp = b.path;
          else if (b && b.path.isVariableDeclarator()) {
            const ip = b.path.get('init');
            if (ip && (ip.isFunction() || ip.isArrowFunctionExpression())) hp = ip;
          }
        }
        analyzeHandler(hp, node, 0);
      }
      // sinks
      if (t.isMemberExpression(left) || t.isOptionalMemberExpression(left)) {
        const prop = propName(left.property);
        if (prop && HTML_SINKS.has(prop)) {
          const val = extractString(node.right, p, 0);
          if (prop === 'innerHTML' || prop === 'outerHTML') {
            addObs('html_sink', node, { key: prop + ':' + (val || 'dynamic'), sink: prop, static_value: val, taint: 'unknown-outside-message-handler' }, val === null ? 'lead' : 'info');
          }
        }
        if (isLocationObject(left.object) && LOCATION_PROPS.has(prop)) {
          const val = extractString(node.right, p, 0);
          addObs('redirect_sink', node, { key: prop + ':' + (val || 'dynamic'), sink: 'location.' + prop, static_value: val }, 'info');
        }
        if (prop && SENSITIVE_ATTRS.test(prop) && t.isIdentifier(left.object) && left.object.name === 'document' && prop === 'location') {
          const val = extractString(node.right, p, 0);
          addObs('redirect_sink', node, { key: 'document.location:' + (val || 'dynamic'), sink: 'document.location', static_value: val }, 'info');
        }
      }
      if (t.isMemberExpression(left) && propName(left.property) === 'innerHTML') { /* covered */ }
    },
    // React dangerouslySetInnerHTML
    JSXAttribute(p) {
      const node = p.node;
      if (t.isJSXIdentifier(node.name) && node.name === 'dangerouslySetInnerHTML') {
        addObs('html_sink', node, { key: 'dangerouslySetInnerHTML', sink: 'dangerouslySetInnerHTML', taint: 'unknown' }, 'lead');
      }
      if (t.isJSXIdentifier(node.name) && /^(on[A-Z]|href$|src$|srcDoc$)/.test(node.name.name)) {
        const val = node.value;
        let s = null;
        if (val && t.isStringLiteral(val)) s = val.value;
        else if (val && t.isJSXExpressionContainer(val) && val.expression && (t.isStringLiteral(val.expression) || t.isTemplateLiteral(val.expression))) s = extractString(val.expression, p, 0);
        if (s && /^\s*javascript:/i.test(s)) {
          addObs('dangerous_url', node, { key: 'jsx:' + node.name.name, attribute: node.name.name, value: s }, 'lead');
        }
      }
    },
    StringLiteral(p) {
      const node = p.node;
      const val = node.value;
      if (!val || val.length < 2 || val.length > 500) return;
      // Skip JSX attribute string literals already handled separately? still scan API-like strings.
      if (/^https?:\/\//i.test(val)) {
        if (val.length > 8) addObs('url_literal', node, { key: val.slice(0, 200), url: val }, 'info');
      } else if (isApiLike(val)) {
        addObs('api_path', node, { key: val, path: val }, 'lead');
      }
      if (/feature.?flag|experiment.?flag|toggle.?flag|beta.?flag/i.test(val) || /^[a-z0-9_-]*(feature|flag|experiment|beta)[a-z0-9_-]*$/i.test(val) && val.length >= 5) {
        addObs('feature_flag', node, { key: val, flag: val }, 'info');
      }
    },
    TemplateLiteral(p) {
      const node = p.node;
      const val = extractString(node, p, 0);
      if (!val) return;
      if (/^https?:\/\//i.test(val)) addObs('url_literal', node, { key: val.slice(0, 200), url: val }, 'info');
      else if (isApiLike(val)) addObs('api_path', node, { key: val, path: val }, 'lead');
    },
    Identifier(p) {
      // feature flag identifiers such as FEATURE_X / featureFlags / isBetaEnabled
      const name = p.node.name;
      if (p.parentPath && p.parentPath.isMemberExpression() && p.parentPath.node.property === p.node) return;
      if (/^(FEATURE_[A-Z0-9_]+|ENABLE_[A-Z0-9_]+|[a-z]+FeatureFlags?)$/.test(name)) {
        addObs('feature_flag', p.node, { key: 'ident:' + name, flag: name, identifier: true }, 'info');
      }
    },
  });

  function isApiLike(u) {
    if (!u || typeof u !== 'string') return false;
    if (/^https?:\/\//i.test(u)) return true;
    return /^\/(?:api|api-|v\d|graphql|gql|rest|internal|admin|auth|oauth|login|logout|register|signup|upload|uploads|files|user|users|account|accounts|profile|settings|search|query|webhook|callback|sso|session|token|me|health|debug|metrics|export|import)(?:[/?#$.{:]|$)/i.test(u);
  }
  function receiverIsAxios(node) {
    const mp = memberPath(node);
    return mp === 'axios' || mp === 'this.axios';
  }

  return { ok: true, observations: null };
}

function scanSecrets(text, relFile, lines, ctx) {
  for (const [kind, regex] of SECRET_PATTERNS) {
    regex.lastIndex = 0;
    let m;
    while ((m = regex.exec(text)) !== null) {
      const value = m[1] || m[0];
      if (/(example|placeholder|changeme|your[_-]?|xxx+|undefined|null|dummy|sample|test_key)/i.test(value)) continue;
      const before = text.slice(0, m.index);
      const line = before.split('\n').length;
      const key = ['secret', relFile, line, kind, sha(value)].join('|');
      if (ctx.seenObs.has(key)) continue;
      ctx.seenObs.add(key);
      ctx.observations.push({
        id: null,
        type: 'secret',
        file: relFile,
        line,
        column: 0,
        severity: 'high-lead',
        detail: { key: 'secret:' + kind + ':' + sha(value), kind, masked: maskSecret(value), sha256_prefix: sha(value), length: value.length, note: 'Candidate secret literal; verify validity and scope before use.' },
        code: lines[line - 1] ? lines[line - 1].trim().slice(0, 240) : '',
        unit: null,
      });
    }
  }
  // generic assignment-style secret tokens
  const generic = /\b(api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|private[_-]?key)\b\s*[:=]\s*['"]([^'"]{6,120})['"]/gi;
  let m;
  while ((m = generic.exec(text)) !== null) {
    const name = m[1];
    const value = m[2];
    if (/^(process\.env|import\.meta|undefined|null|true|false|\$\{|%|<|YOUR_|example|changeme|password|passwd|test|dummy|xxx)/i.test(value)) continue;
    if (value.length < 6 || /\s/.test(value)) continue;
    const before = text.slice(0, m.index);
    const line = before.split('\n').length;
    const key = ['secret', relFile, line, 'generic', sha(value)].join('|');
    if (ctx.seenObs.has(key)) continue;
    ctx.seenObs.add(key);
    ctx.observations.push({
      id: null,
      type: 'secret',
      file: relFile,
      line,
      column: 0,
      severity: 'lead',
      detail: { key: 'secret:generic:' + sha(value), kind: 'generic_assignment', name, masked: maskSecret(value), sha256_prefix: sha(value), length: value.length, note: 'Keyword-matched string; review manually for false positives.' },
      code: lines[line - 1] ? lines[line - 1].trim().slice(0, 240) : '',
      unit: null,
    });
  }
}

function analyzeFile(filePath, ctx) {
  const relFile = ctx.rel(filePath);
  let text;
  let st;
  try {
    st = fs.statSync(filePath);
    if (st.size > 20 * 1024 * 1024) {
      return { path: relFile, kind: 'unknown', status: 'skipped', reason: `file too large (${st.size} bytes > 20MB)`, bytes: st.size, parsed_units: 0, parse_errors: [], external_scripts: [], unresolved_calls: [] };
    }
    text = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    return { path: relFile, kind: 'unknown', status: 'failed', reason: 'read error: ' + err.message, bytes: 0, parsed_units: 0, parse_errors: [String(err.message)], external_scripts: [], unresolved_calls: [] };
  }
  const kind = detectKind(filePath, text);
  const lines = text.split(/\r?\n/);
  ctx.lines = lines;
  const base = { path: relFile, kind, bytes: Buffer.byteLength(text, 'utf8'), parsed_units: 0, parse_errors: [], external_scripts: [], unresolved_calls: [], skipped_scripts: [] };
  if (kind === 'json') return { ...base, status: 'skipped', reason: 'recognized as JSON data' };
  if (kind === 'js' || kind === 'js-in-html' || kind === 'js-sniffed') {
    const beforeObs = ctx.observations.length;
    const res = analyzeUnit(text, filePath, lines, relFile, ctx, { isTsx: path.extname(filePath).toLowerCase() === '.tsx', name: null });
    if (res.ok) {
      scanSecrets(text, relFile, lines, ctx);
      const fileUnresolved = ctx.unresolved.filter((u) => u.file === relFile);
      return {
        ...base,
        status: 'checked',
        reason: kind === 'js-in-html' ? 'parsed as JavaScript despite .html extension' : (kind === 'js-sniffed' ? 'parsed as JavaScript by content sniffing' : undefined),
        parsed_units: 1,
        unresolved_calls: fileUnresolved.slice(0, 50),
      };
    }
    return { ...base, status: 'failed', reason: 'parser could not read syntax', parse_errors: [{ message: res.error, line: res.loc ? res.loc.line : null, column: res.loc ? res.loc.column : null }] };
  }
  // HTML: parse inline scripts via regex extraction, then Babel
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  const ext = [];
  const skippedScripts = [];
  const inlineUnits = [];
  let m;
  stackLoop: while ((m = scriptRe.exec(text)) !== null) {
    const attrs = m[1] || '';
    const body = m[2] || '';
    const srcMatch = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    const typeMatch = /\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    const src = srcMatch ? (srcMatch[1] || srcMatch[2] || srcMatch[3]) : null;
    const type = typeMatch ? (typeMatch[1] || typeMatch[2] || typeMatch[3] || '').toLowerCase().trim() : '';
    if (src) {
      ext.push(src);
      if (!body.trim()) continue;
    }
    if (type && !['text/javascript', 'application/javascript', 'module', 'application/x-javascript', 'text/ecmascript', 'application/ecmascript', 'text/jsx'].includes(type)) {
      if (body.trim()) skippedScripts.push({ type, reason: 'non-JavaScript script type' });
      continue;
    }
    if (!body.trim()) continue;
    const before = text.slice(0, m.index + m[0].indexOf('>') + 1);
    const startLine = before.split('\n').length;
    inlineUnits.push({ code: body, startLine, name: src ? 'inline+src' : 'inline' });
    if (inlineUnits.length >= 80) break stackLoop;
  }
  let parsed = 0;
  let failed = 0;
  const errors = [];
  for (const unit of inlineUnits) {
    const res = analyzeUnit(unit.code, filePath, lines, relFile, ctx, { isTsx: false, name: 'inline', startLine: unit.startLine });
    if (res.ok) parsed++;
    else {
      failed++;
      errors.push({ message: res.error, line: unit.startLine + (res.loc ? res.loc.line - 1 : 0), column: res.loc ? res.loc.column : null, unit: 'inline' });
    }
    // scan inline script chunk for secrets too
    scanSecrets(unit.code, relFile, lines, ctx);
  }
  // Also scan raw HTML for inline event handler javascript: URLs? Keep as observations from string search with AST not applicable; just report skip.
  const fileUnresolved = ctx.unresolved.filter((u) => u.file === relFile);
  let status, reason;
  if (inlineUnits.length === 0 && ext.length === 0) {
    status = 'checked'; reason = 'HTML contains no JavaScript (no inline scripts; no external scripts referenced)';
  } else if (parsed === 0 && failed > 0) {
    status = 'failed'; reason = 'parser could not read inline JavaScript syntax';
  } else if (ext.length > 0 || failed > 0) {
    status = 'partial';
    const bits = [];
    if (ext.length) bits.push(`${ext.length} external script(s) not loaded: ${ext.slice(0, 5).join(', ')}${ext.length > 5 ? ', ...' : ''}`);
    if (failed) bits.push(`${failed} inline script unit(s) failed to parse`);
    reason = `inline JavaScript parsed (${parsed} unit(s)); ` + bits.join('; ');
  } else {
    status = 'checked'; reason = `inline JavaScript parsed (${parsed} unit(s)); 0 external scripts referenced`;
  }
  return { ...base, status, reason, parsed_units: parsed, parse_errors: errors, external_scripts: ext, skipped_scripts: skippedScripts, unresolved_calls: fileUnresolved.slice(0, 50) };
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const files = walk(args.inputs);
  const cwd = process.cwd();
  const ctx = {
    observations: [],
    unresolved: [],
    seenObs: new Set(),
    seenUnresolved: new Set(),
    lines: [],
    rel: (p) => {
      const r = path.relative(cwd, p);
      return r && !r.startsWith('..') ? r.replace(/\\/g, '/') : p.replace(/\\/g, '/');
    },
  };
  const fileReports = [];
  let anyFailed = false;
  for (const f of files) {
    if (f.missing) {
      fileReports.push({ path: ctx.rel(f.path), kind: 'unknown', status: 'failed', reason: 'file not found', bytes: 0, parsed_units: 0, parse_errors: ['file not found'], external_scripts: [], unresolved_calls: [] });
      anyFailed = true;
      continue;
    }
    // unit analysis uses full file lines via ctx.lines for snippets
    const rep = analyzeFile(f.path, ctx);
    fileReports.push(rep);
    if (rep.status === 'failed') anyFailed = true;
  }
  // assign ids sequentially grouped by file order then line
  const fileOrder = new Map(fileReports.map((f, i) => [f.path, i]));
  ctx.observations.sort((a, b) => (fileOrder.get(a.file) ?? 9999) - (fileOrder.get(b.file) ?? 9999) || a.line - b.line || a.type.localeCompare(b.type));
  ctx.observations.forEach((o, i) => { o.id = 'obs_' + String(i + 1).padStart(3, '0'); });
  const summary = {
    files_total: fileReports.length,
    checked: fileReports.filter((f) => f.status === 'checked').length,
    partial: fileReports.filter((f) => f.status === 'partial').length,
    failed: fileReports.filter((f) => f.status === 'failed').length,
    skipped: fileReports.filter((f) => f.status === 'skipped').length,
    observations: ctx.observations.length,
    unresolved: ctx.unresolved.length,
    by_type: ctx.observations.reduce((acc, o) => { acc[o.type] = (acc[o.type] || 0) + 1; return acc; }, {}),
  };
  let status;
  if (fileReports.length === 0) status = 'failed';
  else if (summary.checked === 0 && summary.partial === 0) status = 'failed';
  else if (summary.failed > 0 || summary.partial > 0 || summary.skipped > 0 || summary.unresolved > 0) status = 'partial';
  else status = 'complete';
  const report = {
    tool: 'js_ast_analyzer',
    version: VERSION,
    generated_at: new Date().toISOString(),
    roots: args.inputs.map((p) => path.resolve(p).replace(/\\/g, '/')),
    status,
    summary,
    files: fileReports,
    observations: ctx.observations,
    unresolved: ctx.unresolved,
  };
  const json = JSON.stringify(report, null, 2);
  if (args.out) {
    fs.mkdirSync(path.dirname(path.resolve(args.out)), { recursive: true });
    fs.writeFileSync(args.out, json + '\n', 'utf8');
  } else {
    process.stdout.write(json + '\n');
  }
  console.error(`js_ast_analyzer: ${status} — files=${summary.files_total} checked=${summary.checked} partial=${summary.partial} failed=${summary.failed} skipped=${summary.skipped} observations=${summary.observations} unresolved=${summary.unresolved}`);
}

if (require.main === module) main();

module.exports = { parseJs, detectKind, looksHtml, VERSION };

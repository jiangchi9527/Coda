import Foundation

/// The JavaScript shim that wraps one MusicFree single-file plugin as a Coda
/// plugin (fusion phase 2). `MusicFreePackage` synthesises a package whose
/// entry is this script plus `__mfDefine(config, factory)`, where `factory`
/// is the MusicFree source verbatim inside a CommonJS-shaped function. The
/// shim therefore runs inside the ordinary per-plugin JavaScriptCore context
/// (`PluginRuntime`): same isolation, same `coda.net.fetch` host allowlist
/// (the synthesised manifest lists only the hosts statically extracted from
/// the source), same install confirmation and digest binding. Nothing here
/// executes before the user approves the package.
///
/// Only the host surface the sampled plugins actually use is provided
/// (axios / cheerio / crypto-js / dayjs / he, plus a no-op cookies module).
/// `qs`, `webdav`, `big-integer` and every Node builtin throw an explicit
/// "not supported" error instead of failing obscurely. The node harness in
/// `fusion-research/phase2-harness/` extracts this exact string and runs the
/// official Bilibili plugin through it; keep the raw-string delimiters and
/// avoid the closing delimiter sequence inside the script.
enum MusicFreeShim {
    static let script = #"""
(function () {
  'use strict';

  // ---------- small helpers ----------
  function isObject(value) { return value !== null && typeof value === 'object'; }
  function text(value, limit) {
    if (value === null || value === undefined) return '';
    const out = String(value);
    return limit && out.length > limit ? out.slice(0, limit) : out;
  }
  function finiteNumber(value) {
    const n = typeof value === 'number' ? value : Number(value);
    return isFinite(n) ? n : null;
  }
  // Plugin output is untrusted: only JSON-shaped data may be stored with a
  // song and handed back later. Functions, cycles and oversized strings go.
  const CREDENTIAL_KEY = /(token|cookie|password|passwd|pwd|secret|authorization|credential|api[-_]?key|session|bearer|signature|private[-_]?key|access[-_]?key|freesign)|^(auth|sign|sid)$|^(auth|sign)[-_]|[-_](auth|sign)$/i;
  function sanitize(value, depth, budget, seen) {
    budget = budget || { nodes: 2000 };
    seen = seen || new WeakMap();
    if (budget.nodes-- <= 0) return undefined;
    if (value === null || value === undefined) return undefined;
    if (typeof value === 'string') {
      const text = value.length > 2000 ? value.slice(0, 2000) : value;
      // A stored item must not carry a private address back to the
      // host later (cover/stream SSRF, audit B-07).
      if (/^https?:\/\//i.test(text.trim()) && !publicHTTPURL(text)) return undefined;
      return text;
    }
    if (typeof value === 'number') return isFinite(value) ? value : undefined;
    if (typeof value === 'boolean') return value;
    if (depth > 4) return undefined;
    if (Array.isArray(value)) {
      if (seen.has(value)) return seen.get(value);
      const out = [];
      seen.set(value, out);
      for (let i = 0; i < value.length && i < 100; i++) {
        const item = sanitize(value[i], depth + 1, budget, seen);
        if (item !== undefined) out.push(item);
      }
      return out;
    }
    if (isObject(value)) {
      if (seen.has(value)) return seen.get(value);
      const keys = Object.keys(value);
      if (keys.length > 512) return undefined;
      const out = {};
      seen.set(value, out);
      let count = 0;
      for (const key of keys) {
        if (count >= 64 || key.charAt(0) === '$') continue;
        if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
        // Credential-shaped fields never ride along in stored items
        // (audit B-13): they would be persisted and handed to other
        // plugins during foreign matching / lyric lookup.
        if (CREDENTIAL_KEY.test(key)) continue;
        const item = sanitize(value[key], depth + 1, budget, seen);
        if (item !== undefined) { out[key] = item; count++; }
      }
      return out;
    }
    return undefined;
  }
  // Private/loopback/link-local hosts a plugin may not point the host at
  // (cover art and stream addresses; audit B-07). The host re-checks.
  function isPrivateHost(host) {
    host = String(host || '').toLowerCase().replace(/\.$/, '');
    if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.localhost')
        || host.endsWith('.internal') || host.endsWith('.home.arpa')) return true;
    if (host.indexOf(':') >= 0) {
      return host === '::' || host === '::1' || /^(fc|fd|ff|fe[89a-f])/.test(host)
        || host.indexOf('::ffff:') === 0;
    }
    const parts = host.split('.');
    if (parts.length === 4 && parts.every(function (x) { return /^\d+$/.test(x); })) {
      const a = +parts[0], b = +parts[1];
      return a === 0 || a === 10 || a === 127 || a >= 224
        || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254)
        || (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 168 || b === 0 || b === 88))
        || (a === 198 && (b === 18 || b === 19 || b === 51)) || (a === 203 && b === 0);
    }
    return false;
  }
  function publicHTTPURL(value) {
    const url = text(value).trim();
    const match = /^(https?):\/\/([^\/@:?#]+)(?::(\d+))?/i.exec(url);
    if (!match) return undefined;
    if (isPrivateHost(match[2])) return undefined;
    return url;
  }
  function upgradeURL(value) {
    let url = text(value).trim();
    if (!url) return undefined;
    if (url.indexOf('//') === 0) url = 'https:' + url;
    // Cover hosts serve https; plain http is blocked by ATS on iOS.
    if (url.indexOf('http://') === 0) url = 'https://' + url.slice(7);
    return publicHTTPURL(url);
  }
  function withTimeout(promise, ms, label) {
    return new Promise(function (resolve, reject) {
      let done = false;
      const timer = setTimeout(function () {
        if (!done) { done = true; reject(new Error(label + ' timed out')); }
      }, ms);
      Promise.resolve(promise).then(function (value) {
        if (!done) { done = true; clearTimeout(timer); resolve(value); }
      }, function (error) {
        if (!done) { done = true; clearTimeout(timer); reject(error); }
      });
    });
  }

  // ---------- he (entity decode/encode subset) ----------
  const NAMED_ENTITIES = {
    amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0',
    copy: '\u00a9', reg: '\u00ae', trade: '\u2122', hellip: '\u2026',
    mdash: '\u2014', ndash: '\u2013', lsquo: '\u2018', rsquo: '\u2019',
    ldquo: '\u201c', rdquo: '\u201d', laquo: '\u00ab', raquo: '\u00bb',
    middot: '\u00b7', bull: '\u2022', deg: '\u00b0', plusmn: '\u00b1',
    times: '\u00d7', divide: '\u00f7', frac12: '\u00bd', iexcl: '\u00a1',
    iquest: '\u00bf', szlig: '\u00df', agrave: '\u00e0', aacute: '\u00e1',
    acirc: '\u00e2', atilde: '\u00e3', auml: '\u00e4', aring: '\u00e5',
    aelig: '\u00e6', ccedil: '\u00e7', egrave: '\u00e8', eacute: '\u00e9',
    ecirc: '\u00ea', euml: '\u00eb', igrave: '\u00ec', iacute: '\u00ed',
    icirc: '\u00ee', iuml: '\u00ef', ntilde: '\u00f1', ograve: '\u00f2',
    oacute: '\u00f3', ocirc: '\u00f4', otilde: '\u00f5', ouml: '\u00f6',
    ugrave: '\u00f9', uacute: '\u00fa', ucirc: '\u00fb', uuml: '\u00fc',
    yacute: '\u00fd', yuml: '\u00ff', Agrave: '\u00c0', Aacute: '\u00c1',
    Acirc: '\u00c2', Atilde: '\u00c3', Auml: '\u00c4', Aring: '\u00c5',
    AElig: '\u00c6', Ccedil: '\u00c7', Egrave: '\u00c8', Eacute: '\u00c9',
    Ecirc: '\u00ca', Euml: '\u00cb', Igrave: '\u00cc', Iacute: '\u00cd',
    Icirc: '\u00ce', Iuml: '\u00cf', Ntilde: '\u00d1', Ograve: '\u00d2',
    Oacute: '\u00d3', Ocirc: '\u00d4', Otilde: '\u00d5', Ouml: '\u00d6',
    Ugrave: '\u00d9', Uacute: '\u00da', Ucirc: '\u00db', Uuml: '\u00dc',
    Yacute: '\u00dd', euro: '\u20ac', pound: '\u00a3', yen: '\u00a5',
    cent: '\u00a2', curren: '\u00a4', sect: '\u00a7', para: '\u00b6',
    micro: '\u00b5', sup1: '\u00b9', sup2: '\u00b2', sup3: '\u00b3',
    frac14: '\u00bc', frac34: '\u00be', ordf: '\u00aa', ordm: '\u00ba',
    not: '\u00ac', shy: '\u00ad', macr: '\u00af', acute: '\u00b4',
    cedil: '\u00b8', uml: '\u00a8', brvbar: '\u00a6', dagger: '\u2020',
    Dagger: '\u2021', permil: '\u2030', lsaquo: '\u2039', rsaquo: '\u203a',
    oelig: '\u0153', OElig: '\u0152', scaron: '\u0161', Scaron: '\u0160',
    fnof: '\u0192', circ: '\u02c6', tilde: '\u02dc', ensp: '\u2002',
    emsp: '\u2003', thinsp: '\u2009', zwnj: '\u200c', zwj: '\u200d',
    lrm: '\u200e', rlm: '\u200f', sbquo: '\u201a', bdquo: '\u201e',
    alpha: '\u03b1', beta: '\u03b2', gamma: '\u03b3', delta: '\u03b4',
    epsilon: '\u03b5', theta: '\u03b8', lambda: '\u03bb', mu: '\u03bc',
    pi: '\u03c0', sigma: '\u03c3', tau: '\u03c4', phi: '\u03c6',
    omega: '\u03c9', Alpha: '\u0391', Beta: '\u0392', Gamma: '\u0393',
    Delta: '\u0394', Theta: '\u0398', Lambda: '\u039b', Pi: '\u03a0',
    Sigma: '\u03a3', Phi: '\u03a6', Omega: '\u03a9', infin: '\u221e',
    ne: '\u2260', le: '\u2264', ge: '\u2265', minus: '\u2212',
    lowast: '\u2217', radic: '\u221a', prop: '\u221d', part: '\u2202',
    int: '\u222b', asymp: '\u2248', equiv: '\u2261', oplus: '\u2295',
    otimes: '\u2297', perp: '\u22a5', sdot: '\u22c5', lceil: '\u2308',
    rceil: '\u2309', lfloor: '\u230a', rfloor: '\u230b', lang: '\u27e8',
    rang: '\u27e9', loz: '\u25ca', spades: '\u2660', clubs: '\u2663',
    hearts: '\u2665', diams: '\u2666',larr: '\u2190', uarr: '\u2191',
    rarr: '\u2192', darr: '\u2193', harr: '\u2194', crarr: '\u21b5'
  };
  function heDecode(input) {
    return String(input === null || input === undefined ? '' : input).replace(
      /&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z][a-zA-Z0-9]+);/g,
      function (whole, body) {
        if (body.charAt(0) === '#') {
          const code = body.charAt(1) === 'x' || body.charAt(1) === 'X'
            ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
          if (!isFinite(code) || code < 0 || code > 0x10ffff) return whole;
          try { return String.fromCodePoint(code); } catch (_) { return whole; }
        }
        return Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, body)
          ? NAMED_ENTITIES[body] : whole;
      });
  }
  function heEncode(input) {
    return String(input === null || input === undefined ? '' : input)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  const he = { decode: heDecode, encode: heEncode, escape: heEncode, unescape: heDecode };

  // ---------- dayjs (format/arithmetic subset) ----------
  function pad2(n) { return (n < 10 ? '0' : '') + n; }
  function dayjsFactory() {
    function Dayjs(date) { this._date = date; }
    Dayjs.prototype.isValid = function () { return !isNaN(this._date.getTime()); };
    Dayjs.prototype.valueOf = function () { return this._date.getTime(); };
    Dayjs.prototype.unix = function () { return Math.floor(this._date.getTime() / 1000); };
    Dayjs.prototype.toDate = function () { return new Date(this._date.getTime()); };
    Dayjs.prototype.toISOString = function () { return this.isValid() ? this._date.toISOString() : null; };
    Dayjs.prototype.format = function (pattern) {
      if (!this.isValid()) return 'Invalid Date';
      const d = this._date;
      const tokens = {
        YYYY: String(d.getFullYear()), YY: pad2(d.getFullYear() % 100),
        MM: pad2(d.getMonth() + 1), M: String(d.getMonth() + 1),
        DD: pad2(d.getDate()), D: String(d.getDate()),
        HH: pad2(d.getHours()), H: String(d.getHours()),
        hh: pad2(d.getHours() % 12 || 12), h: String(d.getHours() % 12 || 12),
        mm: pad2(d.getMinutes()), m: String(d.getMinutes()),
        ss: pad2(d.getSeconds()), s: String(d.getSeconds()),
        SSS: ('00' + d.getMilliseconds()).slice(-3),
        A: d.getHours() < 12 ? 'AM' : 'PM', a: d.getHours() < 12 ? 'am' : 'pm'
      };
      const literals = [];
      const masked = String(pattern || 'YYYY-MM-DDTHH:mm:ss').replace(/\[([^\]]*)\]/g,
        function (_, literal) { literals.push(literal); return '\u0001' + (literals.length - 1) + '\u0002'; });
      return masked.replace(/YYYY|YY|MM|M|DD|D|HH|H|hh|h|mm|m|ss|s|SSS|A|a/g,
        function (token) { return tokens[token]; })
        .replace(/\u0001([0-9]+)\u0002/g, function (_, index) { return literals[Number(index)]; });
    };
    function shifted(date, amount, unit) {
      const d = new Date(date.getTime());
      const n = Number(amount) || 0;
      switch (String(unit || 'millisecond').replace(/s$/, '')) {
        case 'millisecond': d.setMilliseconds(d.getMilliseconds() + n); break;
        case 'second': d.setSeconds(d.getSeconds() + n); break;
        case 'minute': d.setMinutes(d.getMinutes() + n); break;
        case 'hour': d.setHours(d.getHours() + n); break;
        case 'day': d.setDate(d.getDate() + n); break;
        case 'week': d.setDate(d.getDate() + n * 7); break;
        case 'month': d.setMonth(d.getMonth() + n); break;
        case 'year': d.setFullYear(d.getFullYear() + n); break;
        default: throw new Error('dayjs: unsupported unit ' + unit);
      }
      return d;
    }
    Dayjs.prototype.add = function (amount, unit) { return new Dayjs(shifted(this._date, amount, unit)); };
    Dayjs.prototype.subtract = function (amount, unit) { return new Dayjs(shifted(this._date, -amount, unit)); };
    Dayjs.prototype.diff = function (other, unit) {
      const ms = this._date.getTime() - dayjs(other)._date.getTime();
      const sizes = { millisecond: 1, second: 1000, minute: 60000, hour: 3600000, day: 86400000, week: 604800000 };
      const size = sizes[String(unit || 'millisecond').replace(/s$/, '')];
      if (!size) throw new Error('dayjs: unsupported diff unit ' + unit);
      return Math.trunc(ms / size);
    };
    Dayjs.prototype.isBefore = function (other) { return this._date < dayjs(other)._date; };
    Dayjs.prototype.isAfter = function (other) { return this._date > dayjs(other)._date; };
    Dayjs.prototype.isSame = function (other) { return this._date.getTime() === dayjs(other)._date.getTime(); };
    function dayjs(input) {
      if (input instanceof Dayjs) return new Dayjs(new Date(input._date.getTime()));
      if (input === undefined || input === null) return new Dayjs(new Date());
      if (input instanceof Date) return new Dayjs(new Date(input.getTime()));
      if (typeof input === 'number') return new Dayjs(new Date(input));
      return new Dayjs(new Date(String(input)));
    }
    dayjs.unix = function (seconds) { return new Dayjs(new Date(Number(seconds) * 1000)); };
    dayjs.isDayjs = function (value) { return value instanceof Dayjs; };
    dayjs.extend = function () { return dayjs; };
    dayjs.locale = function () { return 'zh-cn'; };
    return dayjs;
  }


  // ---------- crypto-js (shape over coda.crypto) ----------
  function cryptoFactory(coda) {
    function bytesOf(input) {
      if (input === null || input === undefined) return new Uint8Array(0);
      if (typeof input === 'string') return coda.codec.utf8.encode(input);
      if (input instanceof WordArray) return input._bytes();
      if (input instanceof Uint8Array) return input;
      if (input instanceof ArrayBuffer) return new Uint8Array(input);
      if (Array.isArray(input)) return new Uint8Array(input);
      throw new Error('crypto-js shim: unsupported input type');
    }
    function WordArray(words, sigBytes) {
      this.words = words || [];
      this.sigBytes = sigBytes === undefined ? this.words.length * 4 : sigBytes;
    }
    WordArray.prototype._bytes = function () {
      const out = new Uint8Array(this.sigBytes);
      for (let i = 0; i < this.sigBytes; i++) {
        out[i] = (this.words[i >>> 2] >>> (24 - (i % 4) * 8)) & 0xff;
      }
      return out;
    };
    WordArray.create = function (words, sigBytes) { return new WordArray(words, sigBytes); };
    WordArray.random = function (count) { return wordArrayOf(coda.crypto.randomBytes(count)); };
    WordArray.prototype.clone = function () { return new WordArray(this.words.slice(), this.sigBytes); };
    WordArray.prototype.concat = function (other) {
      const joined = new Uint8Array(this.sigBytes + other.sigBytes);
      joined.set(this._bytes(), 0);
      joined.set(other._bytes(), this.sigBytes);
      const result = wordArrayOf(joined);
      this.words = result.words; this.sigBytes = result.sigBytes;
      return this;
    };
    WordArray.prototype.toString = function (encoder) {
      return (encoder || enc.Hex).stringify(this);
    };
    function wordArrayOf(bytes) {
      const words = [];
      for (let i = 0; i < bytes.length; i++) {
        words[i >>> 2] = (words[i >>> 2] || 0) | (bytes[i] << (24 - (i % 4) * 8));
      }
      return new WordArray(words, bytes.length);
    }
    const enc = {
      Hex: {
        parse: function (input) { return wordArrayOf(coda.codec.hex.decode(String(input))); },
        stringify: function (wordArray) { return coda.codec.hex.encode(wordArray._bytes()); }
      },
      Utf8: {
        parse: function (input) { return wordArrayOf(coda.codec.utf8.encode(String(input))); },
        stringify: function (wordArray) { return coda.codec.utf8.decode(wordArray._bytes()); }
      },
      Base64: {
        parse: function (input) { return wordArrayOf(coda.codec.base64.decode(String(input))); },
        stringify: function (wordArray) { return coda.codec.base64.encode(wordArray._bytes()); }
      },
      Latin1: {
        parse: function (input) { return wordArrayOf(coda.codec.latin1.encode(String(input))); },
        stringify: function (wordArray) { return coda.codec.latin1.decode(wordArray._bytes()); }
      }
    };
    enc.Base64url = enc.Base64;
    function hash(algorithm) {
      return function (message) {
        return wordArrayOf(coda.crypto.hash(algorithm, bytesOf(message), 'bytes'));
      };
    }
    function hmac(algorithm) {
      return function (message, key) {
        return wordArrayOf(coda.crypto.hmac(algorithm, bytesOf(key), bytesOf(message), 'bytes'));
      };
    }
    const modeNames = new Map();
    function modeMarker(name) {
      const marker = { _mfMode: name };
      modeNames.set(marker, name);
      return marker;
    }
    const padNames = new Map();
    function padMarker(name) {
      const marker = { _mfPad: name };
      padNames.set(marker, name);
      return marker;
    }
    function cipher(algorithm, encrypting) {
      return function (message, key, config) {
        config = config || {};
        if (typeof key === 'string') {
          throw new Error('crypto-js shim: passphrase keys are not supported; pass a WordArray key');
        }
        const mode = modeNames.get(config.mode) || 'cbc';
        if (mode !== 'cbc' && mode !== 'ecb' && mode !== 'ctr') {
          throw new Error('crypto-js shim: mode ' + mode.toUpperCase() + ' is not supported');
        }
        const pad = padNames.get(config.padding) || 'pkcs7';
        if (pad !== 'pkcs7' && pad !== 'none' && pad !== 'zero') {
          throw new Error('crypto-js shim: padding ' + pad + ' is not supported');
        }
        const blockSize = algorithm === 'aes' ? 16 : 8;
        let data;
        if (encrypting) {
          data = bytesOf(message);
          if (pad === 'zero') {
            const padded = new Uint8Array(Math.ceil((data.length + 1) / blockSize) * blockSize);
            padded.set(data);
            data = padded;
          }
        } else {
          if (typeof message === 'string') {
            data = coda.codec.base64.decode(message);
            // OpenSSL "Salted__" framing belongs to passphrase keys.
            if (data.length > 16 && coda.codec.latin1.decode(data.slice(0, 8)) === 'Salted__') {
              throw new Error('crypto-js shim: salted passphrase ciphertext is not supported');
            }
          } else if (message && message.ciphertext instanceof WordArray) {
            data = message.ciphertext._bytes();
          } else {
            data = bytesOf(message);
          }
        }
        const options = {
          mode: mode,
          iv: config.iv === undefined ? undefined : bytesOf(config.iv),
          padding: pad === 'pkcs7',
          output: 'bytes'
        };
        const engine = algorithm === 'aes' ? coda.crypto.aes
          : algorithm === 'des' ? coda.crypto.des : coda.crypto.tripleDes;
        let out = encrypting
          ? engine.encrypt(data, bytesOf(key), options)
          : engine.decrypt(data, bytesOf(key), options);
        if (!encrypting && pad === 'zero') {
          let end = out.length;
          while (end > 0 && out[end - 1] === 0) end--;
          out = out.slice(0, end);
        }
        if (encrypting) {
          const params = {
            ciphertext: wordArrayOf(out),
            key: key, iv: config.iv, algorithm: algorithm,
            mode: config.mode, padding: config.padding,
            toString: function (encoder) {
              return encoder ? encoder.stringify(this.ciphertext)
                : enc.Base64.stringify(this.ciphertext);
            }
          };
          return params;
        }
        return wordArrayOf(out);
      };
    }
    function unsupported(name) {
      return function () { throw new Error('crypto-js shim: ' + name + ' is not supported'); };
    }
    return {
      enc: enc,
      lib: { WordArray: WordArray },
      mode: { CBC: modeMarker('cbc'), ECB: modeMarker('ecb'), CTR: modeMarker('ctr'),
              CFB: modeMarker('cfb'), OFB: modeMarker('ofb') },
      pad: { Pkcs7: padMarker('pkcs7'), NoPadding: padMarker('none'),
             ZeroPadding: padMarker('zero'), Iso10126: padMarker('iso10126'),
             AnsiX923: padMarker('ansix923'), Iso97971: padMarker('iso97971') },
      format: { OpenSSL: {}, Hex: {} },
      MD5: hash('md5'), SHA1: hash('sha1'), SHA256: hash('sha256'),
      SHA384: hash('sha384'), SHA512: hash('sha512'),
      SHA224: unsupported('SHA224'), SHA3: unsupported('SHA3'),
      RIPEMD160: unsupported('RIPEMD160'),
      HmacMD5: hmac('md5'), HmacSHA1: hmac('sha1'), HmacSHA256: hmac('sha256'),
      HmacSHA384: hmac('sha384'), HmacSHA512: hmac('sha512'),
      AES: { encrypt: cipher('aes', true), decrypt: cipher('aes', false) },
      DES: { encrypt: cipher('des', true), decrypt: cipher('des', false) },
      TripleDES: { encrypt: cipher('3des', true), decrypt: cipher('3des', false) },
      RC4: { encrypt: unsupported('RC4'), decrypt: unsupported('RC4') },
      PBKDF2: unsupported('PBKDF2'), EvpKDF: unsupported('EvpKDF')
    };
  }

  // ---------- cheerio (selector subset, no DOM in JavaScriptCore) ----------
  const VOID_TAGS = { area: 1, base: 1, br: 1, col: 1, embed: 1, hr: 1, img: 1,
    input: 1, link: 1, meta: 1, param: 1, source: 1, track: 1, wbr: 1 };
  const RAW_TAGS = { script: 1, style: 1, textarea: 1, title: 1 };
  function parseHTML(html) {
    const root = { tag: '#root', attrs: {}, children: [], parent: null };
    let current = root;
    const pattern = /<!--[\s\S]*?-->|<![^>]*>|<\/?[a-zA-Z][^>]*>|[^<]+/g;
    let match;
    while ((match = pattern.exec(html)) !== null) {
      const token = match[0];
      if (token.charAt(0) !== '<') {
        current.children.push({ tag: '#text', text: heDecode(token), children: [], parent: current });
        continue;
      }
      if (token.indexOf('<!--') === 0 || token.indexOf('<!') === 0) continue;
      const closing = token.charAt(1) === '/';
      const nameMatch = /^<\/?\s*([a-zA-Z][a-zA-Z0-9-]*)/.exec(token);
      if (!nameMatch) continue;
      const tag = nameMatch[1].toLowerCase();
      if (closing) {
        let node = current;
        while (node !== root && node.tag !== tag) node = node.parent;
        if (node !== root) current = node.parent;
        continue;
      }
      const attrs = {};
      const attrPattern = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'`=<>]+)))?/g;
      const attrText = token.slice(nameMatch[0].length, -1);
      let attrMatch;
      while ((attrMatch = attrPattern.exec(attrText)) !== null) {
        const value = attrMatch[2] !== undefined ? attrMatch[2]
          : attrMatch[3] !== undefined ? attrMatch[3]
          : attrMatch[4] !== undefined ? attrMatch[4] : '';
        attrs[attrMatch[1].toLowerCase()] = heDecode(value);
      }
      const element = { tag: tag, attrs: attrs, children: [], parent: current };
      current.children.push(element);
      const selfClosing = /\/\s*>$/.test(token) || VOID_TAGS[tag];
      if (selfClosing) continue;
      if (RAW_TAGS[tag]) {
        const closeAt = html.toLowerCase().indexOf('</' + tag, pattern.lastIndex);
        const raw = closeAt < 0 ? html.slice(pattern.lastIndex) : html.slice(pattern.lastIndex, closeAt);
        element.children.push({ tag: '#text', text: tag === 'script' || tag === 'style' ? raw : heDecode(raw),
                                children: [], parent: element });
        if (closeAt < 0) { pattern.lastIndex = html.length; }
        else {
          const closeEnd = html.indexOf('>', closeAt);
          pattern.lastIndex = closeEnd < 0 ? html.length : closeEnd + 1;
        }
        continue;
      }
      current = element;
    }
    return root;
  }
  function nodeText(node) {
    if (node.tag === '#text') return node.text;
    return node.children.map(nodeText).join('');
  }
  function nodeHTML(node) {
    return node.children.map(function (child) {
      if (child.tag === '#text') return heEncode(child.text);
      const attrs = Object.keys(child.attrs).map(function (key) {
        return ' ' + key + '="' + heEncode(child.attrs[key]) + '"';
      }).join('');
      return '<' + child.tag + attrs + '>' + nodeHTML(child) + '</' + child.tag + '>';
    }).join('');
  }
  function parseSimpleSelector(source) {
    const match = /^([a-zA-Z][a-zA-Z0-9-]*)?((?:[.#][a-zA-Z0-9_-]+|\[[^\]]+\])*)$/.exec(source);
    if (!match || (!match[1] && !match[2])) {
      throw new Error('cheerio shim: unsupported selector "' + source + '"');
    }
    const simple = { tag: match[1] ? match[1].toLowerCase() : null, id: null, classes: [], attrs: [] };
    const rest = match[2] || '';
    const partPattern = /([.#])([a-zA-Z0-9_-]+)|\[\s*([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*(?:([~|^$*]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\]]+?))\s*)?\]/g;
    let part;
    while ((part = partPattern.exec(rest)) !== null) {
      if (part[1] === '#') simple.id = part[2];
      else if (part[1] === '.') simple.classes.push(part[2]);
      else {
        simple.attrs.push({ name: part[3].toLowerCase(), op: part[4] || null,
          value: part[5] !== undefined ? part[5] : part[6] !== undefined ? part[6]
            : part[7] !== undefined ? part[7].trim() : null });
      }
    }
    return simple;
  }
  function matchesSimple(element, simple) {
    if (element.tag === '#text' || element.tag === '#root') return false;
    if (simple.tag && element.tag !== simple.tag) return false;
    if (simple.id !== null && element.attrs.id !== simple.id) return false;
    const classes = (element.attrs.class || '').split(/\s+/);
    for (const name of simple.classes) if (classes.indexOf(name) < 0) return false;
    for (const attr of simple.attrs) {
      const value = element.attrs[attr.name];
      if (value === undefined) return false;
      if (!attr.op) continue;
      if (attr.op === '=' && value !== attr.value) return false;
      if (attr.op === '*=' && value.indexOf(attr.value) < 0) return false;
      if (attr.op === '^=' && value.indexOf(attr.value) !== 0) return false;
      if (attr.op === '$=' && value.slice(-attr.value.length) !== attr.value) return false;
      if (attr.op === '~=' && value.split(/\s+/).indexOf(attr.value) < 0) return false;
      if (attr.op === '|=' && value !== attr.value && value.indexOf(attr.value + '-') !== 0) return false;
    }
    return true;
  }
  function splitSelector(source) {
    const groups = [];
    let depth = 0, quote = null, start = 0;
    for (let i = 0; i < source.length; i++) {
      const ch = source.charAt(i);
      if (quote) { if (ch === quote) quote = null; continue; }
      if (ch === '"' || ch === "'") quote = ch;
      else if (ch === '[') depth++;
      else if (ch === ']') depth--;
      else if (ch === ',' && depth === 0) { groups.push(source.slice(start, i)); start = i + 1; }
    }
    groups.push(source.slice(start));
    return groups.map(function (group) {
      const parts = [];
      let inner = 0, innerQuote = null, partStart = 0;
      const trimmed = group.trim();
      for (let i = 0; i <= trimmed.length; i++) {
        const ch = trimmed.charAt(i);
        if (innerQuote) { if (ch === innerQuote) innerQuote = null; continue; }
        if (ch === '"' || ch === "'") innerQuote = ch;
        else if (ch === '[') inner++;
        else if (ch === ']') inner--;
        else if ((ch === ' ' || ch === '\t' || i === trimmed.length) && inner === 0) {
          const piece = trimmed.slice(partStart, i).trim();
          if (piece) parts.push(parseSimpleSelector(piece));
          partStart = i + 1;
        }
      }
      if (!parts.length) throw new Error('cheerio shim: empty selector');
      return parts;
    });
  }
  function matchesChain(element, chain) {
    if (!matchesSimple(element, chain[chain.length - 1])) return false;
    let ancestor = element.parent;
    for (let i = chain.length - 2; i >= 0; i--) {
      while (ancestor && !matchesSimple(ancestor, chain[i])) ancestor = ancestor.parent;
      if (!ancestor) return false;
      ancestor = ancestor.parent;
    }
    return true;
  }
  function collect(root, selector, includeRoot) {
    const chains = splitSelector(String(selector));
    const out = [];
    (function walk(node) {
      if ((includeRoot || node !== root) && node.tag !== '#text'
          && chains.some(function (chain) { return matchesChain(node, chain); })) out.push(node);
      for (const child of node.children) walk(child);
    })(root);
    return out;
  }
  function cheerioLoad(html) {
    const root = parseHTML(String(html === null || html === undefined ? '' : html));
    function wrap(elements) {
      const collection = { length: elements.length };
      elements.forEach(function (element, index) { collection[index] = element; });
      collection.text = function () { return elements.map(nodeText).join(''); };
      collection.html = function () { return elements.length ? nodeHTML(elements[0]) : null; };
      collection.attr = function (name) {
        return elements.length ? elements[0].attrs[String(name).toLowerCase()] : undefined;
      };
      collection.each = function (fn) {
        elements.forEach(function (element, index) { fn.call(element, index, element); });
        return collection;
      };
      collection.map = function (fn) {
        return wrap(elements.map(function (element, index) { return fn.call(element, index, element); })
          .filter(function (element) { return element && element.tag; }));
      };
      collection.get = function (index) { return elements[index < 0 ? elements.length + index : index]; };
      collection.eq = function (index) {
        const element = collection.get(index);
        return wrap(element ? [element] : []);
      };
      collection.first = function () { return collection.eq(0); };
      collection.last = function () { return collection.eq(-1); };
      collection.find = function (selector) {
        let found = [];
        for (const element of elements) found = found.concat(collect(element, selector, false));
        return wrap(found);
      };
      collection.parent = function () {
        const parents = [];
        for (const element of elements) {
          if (element.parent && element.parent.tag !== '#root' && parents.indexOf(element.parent) < 0) {
            parents.push(element.parent);
          }
        }
        return wrap(parents);
      };
      collection.children = function (selector) {
        let kids = [];
        for (const element of elements) {
          kids = kids.concat(element.children.filter(function (child) { return child.tag !== '#text'; }));
        }
        if (selector) {
          const chains = splitSelector(String(selector));
          kids = kids.filter(function (kid) {
            return chains.some(function (chain) { return matchesChain(kid, chain); });
          });
        }
        return wrap(kids);
      };
      collection.filter = function (selector) {
        if (typeof selector === 'function') {
          return wrap(elements.filter(function (element, index) { return selector.call(element, index, element); }));
        }
        const chains = splitSelector(String(selector));
        return wrap(elements.filter(function (element) {
          return chains.some(function (chain) { return matchesChain(element, chain); });
        }));
      };
      return collection;
    }
    function $(selector) {
      if (typeof selector === 'string') return wrap(collect(root, selector, false));
      if (selector && selector.tag) return wrap([selector]);
      throw new Error('cheerio shim: unsupported argument');
    }
    $.html = function () { return nodeHTML(root); };
    $.text = function () { return nodeText(root); };
    $.load = cheerioLoad;
    $.root = function () { return wrap([root]); };
    return $;
  }
  const cheerio = { load: cheerioLoad };


  // ---------- axios (thin shim over coda.net.fetch) ----------
  // Cookie semantics come from the host jar (phase 1): an explicit Cookie
  // header is learned and merged, later calls to the same host carry it
  // automatically. That is what the Bilibili plugin relies on (buvid).
  function axiosFactory(coda) {
    function flattenHeaders(headers) {
      const out = {};
      if (!isObject(headers)) return out;
      for (const key of Object.keys(headers)) {
        const value = headers[key];
        if (isObject(value) && !Array.isArray(value)) {
          // axios defaults shape: { common: {...}, get: {...} }
          if (key === 'common') Object.assign(out, flattenHeaders(value));
        } else if (value !== undefined && value !== null) {
          out[key] = String(value);
        }
      }
      return out;
    }
    function mergeHeaders(base, extra) {
      const out = {};
      const seen = {};
      for (const source of [base, extra]) {
        for (const key of Object.keys(source || {})) {
          const lower = key.toLowerCase();
          if (seen[lower]) delete out[seen[lower]];
          seen[lower] = key;
          out[key] = source[key];
        }
      }
      return out;
    }
    function serializeParams(params) {
      if (!params) return '';
      if (typeof params === 'string') return params;
      if (params instanceof URLSearchParams) return params.toString();
      const parts = [];
      for (const key of Object.keys(params)) {
        const value = params[key];
        if (value === undefined || value === null) continue;
        const values = Array.isArray(value) ? value : [value];
        for (const item of values) {
          const rendered = item instanceof Date ? item.toISOString()
            : isObject(item) ? JSON.stringify(item) : String(item);
          parts.push(encodeURIComponent(key) + '=' + encodeURIComponent(rendered));
        }
      }
      return parts.join('&');
    }
    function joinURL(base, url) {
      if (!base || /^https?:\/\//i.test(url)) return url;
      return base.replace(/\/+$/, '') + '/' + url.replace(/^\/+/, '');
    }
    function interceptorManager() {
      const handlers = [];
      return {
        use: function (onFulfilled, onRejected) {
          handlers.push({ fulfilled: onFulfilled, rejected: onRejected });
          return handlers.length - 1;
        },
        eject: function (id) { if (handlers[id]) handlers[id] = null; },
        _handlers: handlers
      };
    }
    function create(defaults) {
      defaults = defaults || {};
      const instanceDefaults = {
        baseURL: defaults.baseURL || '',
        timeout: defaults.timeout || 0,
        headers: flattenHeaders(defaults.headers),
        params: defaults.params,
        responseType: defaults.responseType,
        validateStatus: defaults.validateStatus,
        maxRedirects: defaults.maxRedirects,
        auth: defaults.auth,
        transformRequest: defaults.transformRequest,
        transformResponse: defaults.transformResponse,
        paramsSerializer: defaults.paramsSerializer
      };
      const interceptors = { request: interceptorManager(), response: interceptorManager() };

      function dispatch(config) {
        const method = String(config.method || 'get').toUpperCase();
        let url = joinURL(config.baseURL, String(config.url || ''));
        const query = typeof config.paramsSerializer === 'function'
          ? config.paramsSerializer(config.params) : serializeParams(config.params);
        if (query) url += (url.indexOf('?') < 0 ? '?' : '&') + query;
        let headers = mergeHeaders(instanceDefaults.headers, flattenHeaders(config.headers));
        // Hop-by-hop / framing headers belong to the host stack; an explicit
        // accept-encoding can also defeat its decompression. Cookie stays:
        // the host jar learns and merges it.
        for (const key of Object.keys(headers)) {
          const lower = key.toLowerCase();
          if (lower === 'host' || lower === 'connection' || lower === 'content-length'
              || lower === 'transfer-encoding' || lower === 'accept-encoding') {
            delete headers[key];
          }
        }
        const auth = config.auth || instanceDefaults.auth;
        if (auth && auth.username !== undefined
            && !Object.keys(headers).some(function (k) { return k.toLowerCase() === 'authorization'; })) {
          headers.Authorization = 'Basic ' + btoa(auth.username + ':' + (auth.password || ''));
        }
        let data = config.data;
        const transforms = config.transformRequest || instanceDefaults.transformRequest;
        if (Array.isArray(transforms)) {
          for (const transform of transforms) {
            if (typeof transform === 'function') data = transform(data, headers);
          }
        }
        let body = null;
        if (data !== undefined && data !== null && method !== 'GET' && method !== 'HEAD') {
          const contentType = Object.keys(headers)
            .filter(function (k) { return k.toLowerCase() === 'content-type'; })
            .map(function (k) { return headers[k]; })[0] || '';
          if (typeof data === 'string' || data instanceof Uint8Array || data instanceof ArrayBuffer) {
            body = data;
          } else if (data instanceof URLSearchParams) {
            body = data.toString();
            if (!contentType) headers['Content-Type'] = 'application/x-www-form-urlencoded;charset=UTF-8';
          } else if (contentType.indexOf('application/x-www-form-urlencoded') >= 0) {
            body = serializeParams(data);
          } else {
            body = JSON.stringify(data);
            if (!contentType) headers['Content-Type'] = 'application/json;charset=UTF-8';
          }
        }
        const timeout = config.timeout || instanceDefaults.timeout || 15000;
        const maxRedirects = config.maxRedirects !== undefined ? config.maxRedirects
          : instanceDefaults.maxRedirects;
        const init = {
          method: method,
          headers: headers,
          timeout: Math.min(Math.max(timeout, 0), 60000),
          redirect: maxRedirects === 0 ? 'manual' : 'follow'
        };
        if (body !== null) init.body = body;
        if (config.signal && config.signal.aborted) {
          const cancelled = new Error('canceled');
          cancelled.code = 'ERR_CANCELED';
          cancelled.config = config;
          return Promise.reject(cancelled);
        }
        return coda.net.fetch(url, init).then(function (response) {
          const responseHeaders = {};
          response.headers.forEach(function (value, key) { responseHeaders[key] = value; });
          const setCookie = response.headers.getSetCookie
            ? response.headers.getSetCookie() : [];
          if (setCookie.length) responseHeaders['set-cookie'] = setCookie;
          const responseType = config.responseType || instanceDefaults.responseType;
          const read = responseType === 'arraybuffer' ? response.arrayBuffer()
            : responseType === 'blob'
              ? Promise.reject(new Error('axios shim: responseType blob is not supported'))
              : response.text();
          return read.then(function (raw) {
            let data = raw;
            if (typeof raw === 'string' && responseType !== 'text') {
              const type = responseHeaders['content-type'] || '';
              if (type.indexOf('json') >= 0 || /^\s*[[{]/.test(raw)) {
                try { data = JSON.parse(raw); } catch (_) { data = raw; }
              }
            }
            const responseTransforms = config.transformResponse || instanceDefaults.transformResponse;
            if (Array.isArray(responseTransforms)) {
              for (const transform of responseTransforms) {
                if (typeof transform === 'function') data = transform(data, responseHeaders, response.status);
              }
            }
            const result = {
              data: data, status: response.status, statusText: response.statusText,
              headers: responseHeaders, config: config, request: {}
            };
            const validate = config.validateStatus || instanceDefaults.validateStatus
              || function (status) { return status >= 200 && status < 300; };
            if (!validate(response.status)) {
              const error = new Error('Request failed with status code ' + response.status);
              error.code = response.status >= 500 ? 'ERR_BAD_RESPONSE' : 'ERR_BAD_REQUEST';
              error.config = config;
              error.response = result;
              error.isAxiosError = true;
              throw error;
            }
            return result;
          });
        }, function (cause) {
          const error = new Error(cause && cause.message ? cause.message : 'Network Error');
          error.code = cause && cause.code === 'timeout' ? 'ECONNABORTED' : 'ERR_NETWORK';
          error.config = config;
          error.cause = cause;
          error.isAxiosError = true;
          throw error;
        });
      }

      function request(configOrURL, maybeConfig) {
        let config = typeof configOrURL === 'string'
          ? Object.assign({}, maybeConfig || {}, { url: configOrURL })
          : Object.assign({}, configOrURL || {});
        config.baseURL = config.baseURL || instanceDefaults.baseURL;
        if (!isObject(config.headers)) config.headers = {};
        if (instanceDefaults.params && !config.params) config.params = instanceDefaults.params;
        let chain = Promise.resolve(config);
        // Request interceptors run last-registered first (axios order).
        const requestHandlers = interceptors.request._handlers.slice().reverse();
        for (const handler of requestHandlers) {
          if (handler) chain = chain.then(handler.fulfilled, handler.rejected);
        }
        chain = chain.then(dispatch);
        for (const handler of interceptors.response._handlers) {
          if (handler) chain = chain.then(handler.fulfilled, handler.rejected);
        }
        return chain;
      }
      function instance(configOrURL, maybeConfig) { return request(configOrURL, maybeConfig); }
      instance.request = request;
      instance.get = function (url, config) { return request(Object.assign({}, config, { method: 'get', url: url })); };
      instance.delete = function (url, config) { return request(Object.assign({}, config, { method: 'delete', url: url })); };
      instance.head = function (url, config) { return request(Object.assign({}, config, { method: 'head', url: url })); };
      instance.options = function (url, config) { return request(Object.assign({}, config, { method: 'options', url: url })); };
      instance.post = function (url, data, config) {
        return request(Object.assign({}, config, { method: 'post', url: url, data: data }));
      };
      instance.put = function (url, data, config) {
        return request(Object.assign({}, config, { method: 'put', url: url, data: data }));
      };
      instance.patch = function (url, data, config) {
        return request(Object.assign({}, config, { method: 'patch', url: url, data: data }));
      };
      instance.defaults = instanceDefaults;
      instance.interceptors = interceptors;
      instance.create = create;
      instance.isAxiosError = function (error) { return !!(error && error.isAxiosError); };
      instance.all = function (promises) { return Promise.all(promises); };
      instance.spread = function (fn) {
        return function (results) { return fn.apply(null, results); };
      };
      instance.getUri = function (config) {
        config = config || {};
        const query = serializeParams(config.params);
        const url = joinURL(config.baseURL || instanceDefaults.baseURL, String(config.url || ''));
        return query ? url + (url.indexOf('?') < 0 ? '?' : '&') + query : url;
      };
      return instance;
    }
    const axios = create({});
    axios.create = create;
    axios.AxiosError = Error;
    axios.CancelToken = {
      source: function () {
        return { token: {}, cancel: function () {} };
      }
    };
    return axios;
  }


  // ---------- MusicFree item -> Coda shape ----------
  function itemID(item) {
    if (!isObject(item) || item.id === null || item.id === undefined) return null;
    const id = String(item.id).trim();
    return id && id.length <= 200 ? id : null;
  }
  function storedItem(item, platform) {
    const copy = sanitize(item, 0) || {};
    copy.platform = platform;
    return copy;
  }
  function songOf(item, platform) {
    const id = itemID(item);
    if (!id) return null;
    const title = text(item.title || item.name, 500).trim();
    if (!title) return null;
    const artist = text(item.artist, 200).trim();
    let album = text(item.album, 200).trim();
    // Bilibili puts the bvid in `album`; that is an id, not an album name.
    if (album === id || album === text(item.bvid)) album = '';
    const duration = finiteNumber(item.duration);
    const song = {
      id: id,
      title: heDecode(title),
      artists: artist ? [{ name: heDecode(artist) }] : [],
      data: { _mfItem: storedItem(item, platform) }
    };
    if (album) song.album = { name: heDecode(album) };
    if (duration !== null && duration > 0) song.durationMs = Math.round(duration * 1000);
    const cover = upgradeURL(item.artwork || item.coverImg || item.cover);
    if (cover) song.coverUrl = cover;
    if (item.fee !== undefined) song.fee = finiteNumber(item.fee) || 0;
    else if (item.vip === true) song.fee = 1;
    return song;
  }
  function albumOf(item, platform) {
    const id = itemID(item);
    if (!id) return null;
    const album = {
      id: id,
      title: heDecode(text(item.title || item.name, 500).trim()),
      artists: text(item.artist, 200).trim(),
      data: { _mfItem: storedItem(item, platform) }
    };
    const cover = upgradeURL(item.artwork || item.coverImg || item.cover);
    if (cover) album.coverUrl = cover;
    const count = finiteNumber(item.worksNum);
    if (count !== null) album.trackCount = Math.round(count);
    return album.title ? album : null;
  }
  function artistOf(item, platform) {
    const id = itemID(item);
    if (!id) return null;
    const artist = {
      id: id,
      name: heDecode(text(item.name || item.title, 200).trim()),
      data: { _mfItem: storedItem(item, platform) }
    };
    const cover = upgradeURL(item.avatar || item.artwork || item.coverImg);
    if (cover) artist.coverUrl = cover;
    if (item.description) artist.description = text(item.description, 1000);
    const fans = finiteNumber(item.fans);
    if (fans !== null) artist.fans = Math.round(fans);
    const works = finiteNumber(item.worksNum);
    if (works !== null) artist.songCount = Math.round(works);
    return artist.name ? artist : null;
  }
  function playlistOf(item, platform) {
    const id = itemID(item);
    if (!id) return null;
    const playlist = {
      id: id,
      title: heDecode(text(item.title || item.name, 500).trim()),
      data: { _mfItem: storedItem(item, platform) }
    };
    const cover = upgradeURL(item.artwork || item.coverImg || item.cover);
    if (cover) playlist.coverUrl = cover;
    const count = finiteNumber(item.worksNum);
    if (count !== null) playlist.trackCount = Math.round(count);
    const plays = finiteNumber(item.playCount);
    if (plays !== null) playlist.playCount = Math.round(plays);
    if (item.artist) playlist.creatorName = text(item.artist, 200);
    if (item.description) playlist.description = text(item.description, 1000);
    return playlist.title ? playlist : null;
  }
  // The song as the plugin first returned it (primaryKey fields such as
  // aid/bvid/cid ride along in data._mfItem), rebuilt from the Coda shape
  // when a song arrives without one.
  function musicItemOf(song, platform) {
    const data = isObject(song) && isObject(song.data) ? song.data : {};
    if (isObject(data._mfItem)) {
      const item = Object.assign({}, data._mfItem);
      item.platform = platform;
      if (item.id === undefined && song.id !== undefined) item.id = song.id;
      return item;
    }
    const artists = Array.isArray(song.artists)
      ? song.artists.map(function (a) { return isObject(a) ? a.name : a; }).filter(Boolean).join(' / ')
      : text(song.artists);
    return {
      platform: platform,
      id: song.id,
      title: song.title,
      artist: artists,
      album: isObject(song.album) ? song.album.name : text(song.album),
      artwork: song.coverUrl,
      duration: song.durationMs ? song.durationMs / 1000 : undefined
    };
  }

  const MF_TIERS = ['low', 'standard', 'high', 'super'];
  const CODA_TIERS = ['standard', 'higher', 'exhigh', 'lossless'];
  function tierIndex(quality) {
    const index = CODA_TIERS.indexOf(quality);
    if (index >= 0) return index;
    // hires / spatial tiers have no MusicFree counterpart: ask for its best.
    return MF_TIERS.length - 1;
  }

  // ---------- entry ----------
  // One-shot: after the synthesised package registers itself, the entry
  // point deletes itself so the MusicFree factory (which runs later,
  // inside activate) cannot re-define the plugin or reach the shim's
  // closure again (audit B-01).
  let mfDefined = false;
  Object.defineProperty(globalThis, '__mfDefine', {
    configurable: true, writable: false, enumerable: false,
    value: function (config, factory) {
    if (mfDefined) throw new Error('MusicFree plugin already defined');
    mfDefined = true;
    delete globalThis.__mfDefine;
    module.exports = {
      activate: function (coda) {
        const platform = String(config.platform);
        const userVariableKeys = Array.isArray(config.userVariables) ? config.userVariables : [];
        function userVariables() {
          if (!userVariableKeys.length) return {};
          let stored = {};
          try { stored = coda.storage.get('mfUserVariables', {}) || {}; } catch (_) { stored = {}; }
          const out = {};
          for (const key of userVariableKeys) {
            if (stored[key] !== undefined && stored[key] !== null) out[key] = String(stored[key]);
          }
          return out;
        }
        const env = {
          getUserVariables: userVariables,
          appVersion: '0.6.3',
          os: 'ios',
          lang: 'zh-CN',
          capabilities: Object.freeze({ structuredLyric: true })
        };
        Object.defineProperty(env, 'userVariables', { get: userVariables, enumerable: true });
        const processShim = { platform: 'ios', version: '0.6.3', env: env };
        const modules = {
          'axios': axiosFactory(coda),
          'cheerio': cheerio,
          'crypto-js': cryptoFactory(coda),
          'dayjs': dayjsFactory(),
          'he': he,
          // MusicFree on iOS ships a no-op for this module; the host cookie
          // jar already persists cookies per plugin.
          '@react-native-cookies/cookies': {
            get: function () { return Promise.resolve({}); },
            set: function () { return Promise.resolve(true); },
            clearAll: function () { return Promise.resolve(true); },
            clearByName: function () { return Promise.resolve(true); }
          }
        };
        function requireShim(name) {
          const key = String(name);
          if (Object.prototype.hasOwnProperty.call(modules, key)) {
            const loaded = modules[key];
            if (loaded && loaded.default === undefined) {
              try { loaded.default = loaded; } catch (_) {}
            }
            return loaded;
          }
          throw new Error('MusicFree shim: module "' + key + '" is not supported'
            + ' (available: axios, cheerio, crypto-js, dayjs, he)');
        }
        const pluginModule = { exports: {} };
        factory(requireShim, requireShim, pluginModule, pluginModule.exports,
                console, env, URL, processShim);
        const definition = pluginModule.exports && pluginModule.exports.default
          ? pluginModule.exports.default : pluginModule.exports;
        if (!isObject(definition) || typeof definition.platform !== 'string' || !definition.platform) {
          throw coda.sources.error('invalid-source', 'MusicFree plugin did not export a platform');
        }
        if (definition.platform !== platform) {
          throw coda.sources.error('invalid-source',
            'MusicFree platform mismatch: package declares "' + platform
            + '" but the script reports "' + definition.platform + '"');
        }

        const capabilities = {};

        if (typeof definition.search === 'function') {
          const declared = Array.isArray(definition.supportedSearchType)
            ? definition.supportedSearchType.map(function (t) {
                return t === 'sheet' ? 'playlist' : String(t);
              })
            : null;
          const supports = function (type) { return !declared || declared.indexOf(type) >= 0; };
          // MusicFree pages are plugin-sized (often 20); Coda asks by
          // limit/offset. Accumulate pages per query and slice, so paging
          // neither repeats nor skips whatever sizes each side picked.
          const cache = new Map();
          async function searchPage(type, keyword, limit, offset, convert) {
            const key = type + '\n' + keyword;
            let entry = cache.get(key);
            if (!entry) {
              entry = { items: [], seen: new Set(), nextPage: 1, ended: false };
              cache.set(key, entry);
              if (cache.size > 16) cache.delete(cache.keys().next().value);
            }
            let fetched = 0;
            while (!entry.ended && entry.items.length < offset + limit && fetched < 5) {
              const result = await withTimeout(
                definition.search(keyword, entry.nextPage, type === 'playlist' && declared
                  && definition.supportedSearchType.indexOf('sheet') >= 0
                  && definition.supportedSearchType.indexOf('playlist') < 0 ? 'sheet' : type),
                20000, 'MusicFree search');
              fetched++;
              entry.nextPage++;
              const data = (result && Array.isArray(result.data) ? result.data : []).slice(0, 200);
              let added = 0;
              for (const raw of data) {
                if (entry.items.length >= 1000) { entry.ended = true; break; }
                const converted = convert(raw, platform);
                if (converted && !entry.seen.has(converted.id)) {
                  entry.seen.add(converted.id);
                  entry.items.push(converted);
                  added++;
                }
              }
              // MusicFree semantics: only an explicit isEnd:false means
              // there is another page.
              if (!result || result.isEnd !== false || data.length === 0 || added === 0) {
                entry.ended = true;
              }
            }
            const items = entry.items.slice(offset, offset + limit);
            return {
              items: items,
              total: entry.ended ? entry.items.length : undefined,
              hasMore: !entry.ended || offset + items.length < entry.items.length
            };
          }
          const search = {};
          if (supports('music')) {
            search.searchSongs = function (keyword, limit, offset) {
              return searchPage('music', keyword, limit, offset, songOf);
            };
          }
          if (supports('album')) {
            search.searchAlbums = function (keyword, limit, offset) {
              return searchPage('album', keyword, limit, offset, albumOf);
            };
          }
          if (supports('artist')) {
            search.searchArtists = function (keyword, limit, offset) {
              return searchPage('artist', keyword, limit, offset, artistOf);
            };
          }
          if (supports('playlist')) {
            search.searchPlaylists = function (keyword, limit, offset) {
              return searchPage('playlist', keyword, limit, offset, playlistOf);
            };
          }
          if (Object.keys(search).length) capabilities['search@1'] = search;
        }

        if (typeof definition.getMediaSource === 'function') {
          capabilities['playback.audio@1'] = {
            qualities: CODA_TIERS.slice(),
            timeoutMs: 30000,
            getAudioSource: async function (song, quality) {
              const item = musicItemOf(song, platform);
              const target = tierIndex(quality);
              // Target tier first, then lower tiers (a plugin may throw for
              // a tier the track does not have, e.g. Bilibili "super" on a
              // 3-tier DASH manifest), then higher ones as a last resort.
              const order = [target];
              for (let i = target - 1; i >= 0; i--) order.push(i);
              for (let i = target + 1; i < MF_TIERS.length; i++) order.push(i);
              let lastError = null;
              for (const index of order) {
                let result;
                try {
                  result = await withTimeout(
                    definition.getMediaSource(item, MF_TIERS[index]),
                    12000, 'MusicFree getMediaSource');
                } catch (error) {
                  lastError = error;
                  continue;
                }
                const url = result && typeof result.url === 'string' ? result.url.trim() : '';
                if (!url) { lastError = new Error('plugin returned no stream address'); continue; }
                if (!publicHTTPURL(url)) {
                  throw coda.sources.error('no-stream',
                    'MusicFree plugin returned a non-public stream address');
                }
                const headers = {};
                if (isObject(result.headers)) {
                  for (const key of Object.keys(result.headers)) {
                    const lower = key.toLowerCase();
                    if (lower === 'host' || lower === 'cookie' || lower === 'authorization'
                        || lower === 'connection' || lower === 'content-length'
                        || lower === 'transfer-encoding') continue;
                    if (result.headers[key] !== undefined && result.headers[key] !== null) {
                      headers[key] = String(result.headers[key]);
                    }
                  }
                }
                const out = { url: url, quality: CODA_TIERS[index] };
                if (Object.keys(headers).length) out.headers = headers;
                if (result.userAgent) out.userAgent = String(result.userAgent);
                const size = finiteNumber(result.size);
                if (size !== null && size > 0) out.size = Math.round(size);
                const format = /\.([a-zA-Z0-9]{2,5})(?:\?|#|$)/.exec(url);
                if (format) out.format = format[1].toLowerCase();
                return out;
              }
              throw coda.sources.error('no-stream',
                'MusicFree plugin could not provide a stream'
                + (lastError ? ': ' + (lastError.message || lastError) : ''));
            }
          };
        }

        if (typeof definition.getLyric === 'function') {
          capabilities['lyrics@1'] = {
            getLyrics: async function (song) {
              const item = musicItemOf(song, platform);
              let result;
              try {
                result = await withTimeout(definition.getLyric(item), 15000, 'MusicFree getLyric');
              } catch (_) {
                return {};
              }
              if (!isObject(result)) return {};
              let lrc = typeof result.rawLrc === 'string' && result.rawLrc
                ? result.rawLrc.slice(0, 1048576) : null;
              if (!lrc && Array.isArray(result.lines) && result.lines.length) {
                lrc = result.lines.slice(0, 5000).map(function (line) {
                  const ms = Math.max(0, Math.round(finiteNumber(line && line.time) || 0));
                  const stamp = '[' + pad2(Math.floor(ms / 60000)) + ':'
                    + pad2(Math.floor(ms / 1000) % 60) + '.'
                    + ('00' + (ms % 1000)).slice(-3) + ']';
                  return stamp + text(line && line.text, 500);
                }).join('\n');
              }
              if (!lrc && typeof result.lrc === 'string' && /^https?:\/\//i.test(result.lrc)) {
                try {
                  const response = await coda.net.fetch(result.lrc, { timeout: 10000 });
                  if (response.ok) {
                    const fetched = await response.text();
                    if (fetched && fetched.length <= 1048576) lrc = fetched;
                  }
                } catch (_) { /* host allowlist or network: no lyrics */ }
              }
              if (!lrc) return {};
              const out = { lrc: String(lrc).slice(0, 1048576) };
              if (typeof result.translation === 'string' && result.translation) {
                out.translation = result.translation.slice(0, 1048576);
              }
              if (typeof result.romanization === 'string' && result.romanization) {
                out.romanization = result.romanization.slice(0, 1048576);
              }
              return out;
            }
          };
        }

        if (!Object.keys(capabilities).length) {
          throw coda.sources.error('invalid-source',
            'MusicFree plugin offers no search, playback or lyrics');
        }
        coda.sources.register({ id: String(config.sourceId), capabilities: capabilities });
      }
    };
    }
  });
})();
"""#
}

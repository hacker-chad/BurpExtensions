# -*- coding: utf-8 -*-
"""
Burp Suite eklentisi: HTTP Masker (Jython 2.7)

Ne yapar:
  * Proxy History, Intercept, Repeater, Logger vb. her yerde istek/yanıtın yanına
    "Masked" sekmesi ekler. Sekme salt okunurdur; gerçek isteği asla değiştirmez.
  * Sağ tık menüsü: maskeli isteği / yanıtı / ikisini birden panoya kopyala
    (History'de birden fazla satır seçiliyse hepsini art arda kopyalar).
  * "Masker" sekmesi: seçenekler, kelime listeleri, eşleştirme tablosu,
    JSON dışa/içe aktarma ve elle metin maskeleme / geri açma.

Eşleştirme JSON formatı, HTML sürümü (http-maskeleyici.html) ile aynıdır;
biri ile indirdiğin dosyayı diğerine yükleyebilirsin.
"""

import re
import json
import threading
import io

try:
    unicode
except NameError:  # yalnızca CPython 3 ile test için
    unicode = str

try:
    from urllib import quote as _quote, unquote as _unquote

    def unquote_utf8(s):
        return _unquote(s.encode('utf-8')).decode('utf-8')

    def quote_utf8(s):
        return unicode(_quote(s.encode('utf-8'), safe="!~*'()"))
except ImportError:
    from urllib.parse import quote as _quote, unquote_to_bytes as _unquote_b

    def unquote_utf8(s):
        return _unquote_b(s).decode('utf-8')

    def quote_utf8(s):
        return _quote(s, safe="!~*'()")

A = getattr(re, 'ASCII', 0)  # Python 3'te \w'yi ASCII'ye sabitler (Jython'da zaten öyle)


def rx(p, flags=0):
    return re.compile(p, flags | A)


# ---------------------------------------------------------------- sabitler
SLD = set((
    'co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk net.uk com.tr net.tr org.tr gov.tr edu.tr k12.tr bel.tr gen.tr biz.tr '
    'info.tr web.tr av.tr dr.tr tsk.tr pol.tr name.tr tv.tr com.au net.au org.au edu.au gov.au co.jp ne.jp or.jp ac.jp go.jp '
    'com.br net.br org.br gov.br co.in net.in org.in gov.in ac.in co.nz org.nz co.za org.za com.cn net.cn org.cn gov.cn com.mx '
    'com.ar co.kr or.kr com.sg com.hk co.il com.ua com.pl co.id com.my com.ph com.vn com.sa com.eg com.pk com.ng com.cy com.az '
    'co.at or.at').split())
GTLD = set((
    'com net org edu gov mil int info biz name pro aero coop museum io co ai app dev xyz online site tech cloud store shop blog '
    'me tv cc us eu asia mobi travel jobs page live news email link club website space digital agency group company network '
    'systems solutions services software games global world media studio design host server local internal lan corp intranet '
    'home localdomain test invalid istanbul ankara izmir bank finance capital insurance health academy education').split())
PATH_EXT = set((
    'php html htm js mjs cjs css json xml png jpg jpeg gif svg webp ico avif asp aspx ashx asmx jsp jspx do action txt pdf csv '
    'tsv xls xlsx doc docx ppt pptx woff woff2 ttf eot otf map ts tsx jsx md py rb go java cgi pl sh zip gz tgz tar rar 7z mp3 '
    'mp4 avi mov webm wasm bin exe dll so jar war yml yaml ini cfg conf log bak sql db env lock tmp graphql wsdl svc').split())
STD_HEADERS = set((
    'host user-agent accept connection cookie authorization proxy-authorization referer origin pragma cache-control '
    'upgrade-insecure-requests dnt te range priority purpose expect via forwarded upgrade keep-alive transfer-encoding trailer '
    'date etag location server vary age warning link set-cookie x-requested-with x-forwarded-for x-forwarded-host '
    'x-forwarded-proto x-forwarded-port x-forwarded-server x-real-ip x-original-url x-rewrite-url x-original-host '
    'true-client-ip cf-connecting-ip cf-ipcountry cf-ray x-client-ip x-cluster-client-ip x-csrf-token x-xsrf-token '
    'x-csrftoken x-api-key x-auth-token x-access-token x-amz-date x-amz-security-token x-amz-content-sha256 x-goog-api-key '
    'api-key apikey x-http-method-override x-frame-options x-content-type-options x-powered-by x-request-id '
    'x-correlation-id x-forwarded-scheme x-scheme front-end-https x-wap-profile x-att-deviceid x-do-not-track sec-gpc '
    'strict-transport-security referrer-policy permissions-policy x-xss-protection p3p alt-svc '
    ':authority :method :path :scheme :status authority method path scheme').split())
TOKEN_HEADERS = set(['x-csrf-token', 'x-xsrf-token', 'x-csrftoken', 'x-api-key', 'x-auth-token', 'x-access-token',
                     'x-amz-security-token', 'x-goog-api-key', 'api-key', 'apikey', 'x-amz-content-sha256'])
URL_HEADERS = set(['referer', 'origin', 'location', 'content-location', ':path', 'path', 'x-original-url', 'x-rewrite-url'])
HOST_HEADERS = set(['host', ':authority', 'authority', 'x-forwarded-host', 'x-original-host', 'x-forwarded-server'])
LOWER_KINDS = set(['domain', 'label', 'email', 'ip', 'uuid', 'custom'])
KIND_LABEL = {
    'domain': u'Alan adı', 'ip': u'IP adresi', 'email': u'E-posta', 'param': u'Parametre adı', 'value': u'Değer',
    'num': u'Sayı', 'path': u'Yol parçası', 'header': u'Header adı', 'token': u'Token', 'cookie': u'Çerez değeri',
    'uuid': u'UUID', 'file': u'Dosya içeriği', 'custom': u'Özel kelime', 'label': u'Alt alan'}

UUID_FULL = rx(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z', re.I)
EMAIL_FULL = rx(r'[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,24}\Z', re.I)

RE_URL = rx(r'''\b[a-z][a-z0-9+.-]{1,15}://[^\s"'<>`\\]+''', re.I)
RE_EMAIL = rx(r'(?<![\w.%+-])[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,24}(?![\w-])', re.I)
RE_JWT = rx(r'\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*')
RE_UUID = rx(r'(?<![0-9a-f-])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f-])', re.I)
RE_IPV4 = rx(r'(?<![\w./-])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')
RE_IPV6 = rx(r'(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])', re.I)
RE_DOMAIN = rx(r'(?<![\w.@-])(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-]|\.[a-z0-9])', re.I)
RE_LONGTOKEN = rx(r'(?<![\w+-])(?=[A-Za-z0-9_+-]*\d)(?=[A-Za-z0-9_+-]*[A-Za-z])[A-Za-z0-9_+-]{24,}={0,2}(?![\w+=-])')
RE_PH = re.compile(u'\ue000(\\d+)\ue001')
RE_JSON_TOKEN = rx(r'"(?:[^"\\]|\\.)*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null')
RE_JSON_KEY = rx(r'\s*:')
RE_FORM = rx(r'[^\s=&]+=[^\s&]*(?:&[^\s=&]+(?:=[^\s&]*)?)*\Z')
METHODS = 'GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE|PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK|REPORT|SEARCH'
RE_REQLINE = rx(r'(' + METHODS + r')(\s+)(\S+)(\s+HTTP/[\d.]+)?(\s*)\Z', re.I)
RE_STATUSLINE = rx(r'HTTP/[\d.]+\s+\d{3}', re.I)
RE_HEADERLIKE = rx(r':?[A-Za-z0-9-]+[ \t]*:[ \t]')
RE_HEADERLINE = rx(r'''(:?[A-Za-z0-9!#$%&'*+.^_`|~-]+)([ \t]*:[ \t]*)(.*)\Z''', re.S)
RE_BINARY_CT = rx(r'(image|audio|video|font)/|application/(octet-stream|zip|gzip|pdf|x-protobuf|grpc|vnd\.ms-|vnd\.openxml)', re.I)


def is_ipv4(s):
    m = rx(r'(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\Z').match(s)
    return bool(m) and all(int(x) <= 255 for x in m.groups())


def is_ipv6(s):
    if not rx(r'[0-9a-fA-F:]+\Z').match(s) or not rx(r'[0-9a-fA-F]').search(s):
        return False
    c = s.count(':')
    return ('::' in s and c >= 2) or c == 7


def is_likely_tld(t):
    t = t.lower()
    if t in ('example', 'localhost'):
        return False
    if t in GTLD:
        return True
    if len(t) == 2:
        return t not in ('js', 'ts')
    return False


def safe_decode(s):
    try:
        return unquote_utf8(s)
    except Exception:
        return s


# ---------------------------------------------------------------- motor
class Masker(object):
    def __init__(self):
        self.lock = threading.RLock()
        self.opts = dict(domains=True, params=True, values=True, paths=True, headers=True, tokens=True, fixLength=True)
        self.allow = set()
        self.custom = []
        self.reset()

    def reset(self):
        with self.lock:
            self.entries = {}
            self.order = []
            self.counters = {}
            self.used = set()

    # ---- eşleştirme
    def _key(self, kind, orig):
        return kind + u'\x01' + (orig.lower() if kind in LOWER_KINDS else orig)

    def get_mask(self, kind, orig, make, hidden=False):
        if orig is None or orig == u'':
            return orig
        if orig.lower() in self.allow:
            return orig
        k = self._key(kind, orig)
        e = self.entries.get(k)
        if e is None:
            n = self.counters.get(kind, 0) + 1
            self.counters[kind] = n
            e = {'kind': kind, 'orig': orig, 'mask': make(n), 'hidden': hidden}
            self.entries[k] = e
            self.order.append(k)
        self.used.add(k)
        return e['mask']

    def register_fixed(self, kind, orig, mask):
        k = self._key(kind, orig)
        if k not in self.entries:
            self.entries[k] = {'kind': kind, 'orig': orig, 'mask': mask, 'hidden': False}
            self.order.append(k)
        self.used.add(k)

    # ---- temel maskeler
    def mask_ipv4(self, ip):
        if not self.opts['domains'] or ip.startswith('127.') or ip == '0.0.0.0':
            return ip
        return self.get_mask('ip', ip, lambda n: u'198.18.%d.%d' % ((n - 1) // 254, (n - 1) % 254 + 1))

    def mask_ipv6(self, ip):
        if not self.opts['domains'] or ip in ('::1', '::'):
            return ip
        return self.get_mask('ip', ip, lambda n: u'2001:db8::%x' % n)

    def mask_host(self, h):
        if not self.opts['domains'] or not h:
            return h
        if h.startswith('[') and h.endswith(']'):
            return u'[' + self.mask_ipv6(h[1:-1]) + u']'
        if is_ipv4(h):
            return self.mask_ipv4(h)
        if is_ipv6(h):
            return self.mask_ipv6(h)
        trailing = u'.' if h.endswith('.') else u''
        lower = h.lower()[:-1] if trailing else h.lower()
        if not rx(r'[a-z0-9_.-]+\Z').match(lower):
            return self.mask_free(h)
        if lower == 'localhost' or lower in self.allow:
            return h
        labels = [l for l in lower.split('.') if l]
        if len(labels) == 1:
            return self.get_mask('domain', lower, lambda n: u'host%d' % n) + trailing
        base_len = 3 if (len(labels) >= 3 and '.'.join(labels[-2:]) in SLD) else 2
        base = '.'.join(labels[-base_len:])
        if base in self.allow:
            return h
        base_mask = self.get_mask('domain', base, lambda n: u'site%d.example' % n)
        subs = labels[:-base_len]
        if not subs:
            return base_mask + trailing
        sub_mask = u'.'.join(
            l if l == 'www' else self.get_mask('label', l, lambda n: u'sub%d' % n, True) for l in subs)
        full = sub_mask + u'.' + base_mask
        self.register_fixed('domain', lower, full)
        return full + trailing

    def mask_email(self, e):
        if not self.opts['domains']:
            return self.get_mask('value', e, lambda n: u'value_%d' % n) if self.opts['values'] else e
        dom = e[e.rfind('@') + 1:]
        return self.get_mask('email', e, lambda n: u'user%d@' % n + self.mask_host(dom))

    def mask_token(self, t):
        if not t:
            return t
        if not self.opts['tokens']:
            return self.mask_free(t)
        return self.get_mask('token', t, lambda n: u'TOKEN_%d' % n)

    def mask_uuid(self, u):
        if not self.opts['tokens']:
            return u
        return self.get_mask('uuid', u, lambda n: u'00000000-0000-4000-8000-%012d' % n)

    def mask_number(self, s):
        return self.get_mask('num', s, lambda n: unicode(900000 + n))

    # ---- serbest metin
    def mask_free(self, s):
        if not s:
            return s
        store = []
        o = self.opts

        def ph(v):
            store.append(v)
            return u'\ue000%d\ue001' % (len(store) - 1)

        def rep(text, regex, fn):
            def f(m):
                r = fn(m.group(0))
                return m.group(0) if r is None else ph(r)
            return regex.sub(f, text)

        def url_fn(m):
            tm = rx(r'[).,;:!?\]}]+\Z').search(m)
            trail = tm.group(0) if tm else u''
            return self.mask_url(m[:len(m) - len(trail)]) + trail

        def dom_fn(m):
            return self.mask_host(m) if is_likely_tld(m[m.rfind('.') + 1:]) else None

        s = rep(s, RE_URL, url_fn)
        if o['domains']:
            s = rep(s, RE_EMAIL, self.mask_email)
        if o['tokens']:
            s = rep(s, RE_JWT, self.mask_token)
            s = rep(s, RE_UUID, self.mask_uuid)
        if o['domains']:
            s = rep(s, RE_IPV4, lambda m: self.mask_ipv4(m) if is_ipv4(m) else None)
            s = rep(s, RE_IPV6, lambda m: self.mask_ipv6(m) if is_ipv6(m) else None)
            s = rep(s, RE_DOMAIN, dom_fn)
        if o['tokens']:
            s = rep(s, RE_LONGTOKEN, self.mask_token)
        return RE_PH.sub(lambda m: store[int(m.group(1))], s)

    # ---- URL
    def mask_authority(self, a):
        user, host, port = u'', a, u''
        at = a.rfind('@')
        if at >= 0:
            ui, host = a[:at], a[at + 1:]
            c = ui.find(':')
            u = ui[:c] if c >= 0 else ui
            mu = self.get_mask('value', u, lambda n: u'value_%d' % n) if self.opts['values'] else u
            user = (mu + u':' + self.mask_token(ui[c + 1:]) if c >= 0 else mu) + u'@'
        pm = rx(r'(\[[^\]]*\]|[^:]*)(:\d*)?\Z').match(host)
        if pm:
            host, port = pm.group(1), pm.group(2) or u''
        return user + self.mask_host(host) + port

    def mask_path_segment(self, seg):
        if not seg or seg in ('.', '..'):
            return seg
        matrix = u''
        semi = seg.find(';')
        if semi > 0:
            matrix = u';' + self.mask_query_string(seg[semi + 1:], u';')
            seg = seg[:semi]
        if not self.opts['paths']:
            return self.mask_free(seg) + matrix
        mk = lambda n: u'path%d' % n
        if seg.isdigit():
            out = self.mask_number(seg)
        elif UUID_FULL.match(seg):
            out = self.mask_uuid(seg) if self.opts['tokens'] else self.get_mask('path', seg, mk)
        else:
            m = rx(r'(.+)\.([A-Za-z0-9]{1,6})\Z', re.S).match(seg)
            if m and m.group(2).lower() in PATH_EXT:
                out = self.get_mask('path', m.group(1), mk) + u'.' + m.group(2)
            else:
                out = self.get_mask('path', seg, mk)
        return out + matrix

    def mask_path(self, p):
        if not p:
            return p
        return u'/'.join(self.mask_path_segment(x) for x in p.split('/'))

    def mask_path_query(self, s):
        m = rx(r'([^?#]*)(\?[^#]*)?(#.*)?\Z', re.S).match(s)
        if not m:
            return self.mask_free(s)
        out = self.mask_path(m.group(1))
        if m.group(2) is not None:
            out += u'?' + self.mask_query_string(m.group(2)[1:])
        if m.group(3) is not None:
            f = m.group(3)[1:]
            if '=' in f:
                out += u'#' + self.mask_query_string(f)
            elif self.opts['paths'] and f:
                out += u'#' + self.mask_path(f)
            else:
                out += u'#' + self.mask_free(f)
        return out

    def looks_like_host(self, h):
        hp = rx(r':\d+\Z').sub(u'', h)
        if hp.lower() == 'localhost' or is_ipv4(hp) or (hp.startswith('[') and hp.endswith(']')):
            return True
        m = rx(r'(?:[a-z0-9_-]+\.)+([a-z]{2,24})\Z', re.I).match(hp)
        return bool(m) and is_likely_tld(m.group(1))

    def mask_url(self, u):
        if not u:
            return u
        m = rx(r'([a-zA-Z][a-zA-Z0-9+.\-]*:)?//([^/?#]*)(.*)\Z', re.S).match(u)
        if m:
            return (m.group(1) or u'') + u'//' + self.mask_authority(m.group(2)) + self.mask_path_query(m.group(3))
        if u.startswith('/') or u.startswith('?'):
            return self.mask_path_query(u)
        m = rx(r'([^/?#\s]+)(.*)\Z', re.S).match(u)
        if m and self.looks_like_host(m.group(1)):
            return self.mask_authority(m.group(1)) + self.mask_path_query(m.group(2))
        return self.mask_free(u)

    # ---- parametreler
    def mask_param_name(self, n):
        if not n:
            return n
        if not self.opts['params']:
            return self.mask_free(n)
        return rx(r'[^\[\]]+').sub(
            lambda m: m.group(0) if m.group(0).isdigit()
            else self.get_mask('param', m.group(0), lambda k: u'param_%d' % k), n)

    def mask_value_string(self, v):
        if v is None or v == u'':
            return v
        o = self.opts
        if not o['values']:
            return self.mask_free(v)
        if rx(r'(true|false|null|undefined|nan)\Z', re.I).match(v):
            return v
        if rx(r'[a-z][a-z0-9+.-]*://\S+\Z', re.I).match(v) or rx(r'//[^\s/]+').match(v):
            return self.mask_url(v)
        if EMAIL_FULL.match(v):
            return self.mask_email(v)
        if rx(r'-?\d+(\.\d+)?\Z').match(v):
            return self.mask_number(v)
        if UUID_FULL.match(v) and o['tokens']:
            return self.mask_uuid(v)
        if o['domains'] and (is_ipv4(v) or is_ipv6(v)):
            return self.mask_host(v)
        return self.get_mask('value', v, lambda n: u'value_%d' % n)

    def mask_param_value(self, raw):
        if raw == u'':
            return raw
        decoded = safe_decode(raw.replace(u'+', u' '))
        masked = self.mask_value_string(decoded)
        if masked == decoded:
            return raw
        return quote_utf8(masked) if raw != decoded else masked

    def mask_query_string(self, q, sep=u'&'):
        out = []
        for pair in q.split(sep):
            if not pair:
                out.append(pair)
                continue
            i = pair.find('=')
            if i < 0:
                out.append(self.mask_param_name(pair))
            else:
                out.append(self.mask_param_name(pair[:i]) + u'=' + self.mask_param_value(pair[i + 1:]))
        return sep.join(out)

    # ---- gövde
    def mask_json_text(self, text):
        try:
            json.loads(text)
        except Exception:
            return None

        def f(m):
            tok = m.group(0)
            if tok[0] == '"':
                is_key = RE_JSON_KEY.match(text, m.end()) is not None
                s = json.loads(tok)
                if is_key:
                    if self.opts['params']:
                        r = s if s == u'' else self.get_mask('param', s, lambda n: u'param_%d' % n)
                    else:
                        r = self.mask_free(s)
                else:
                    t = s.strip()
                    nested = self.mask_json_text(s) if (len(t) >= 2 and t[0] in '[{') else None
                    r = nested if nested is not None else self.mask_value_string(s)
                return tok if r == s else json.dumps(r, ensure_ascii=False)
            if tok in ('true', 'false', 'null'):
                return tok
            return self.mask_number(tok) if self.opts['values'] else tok

        return RE_JSON_TOKEN.sub(f, text)

    def mask_file_name(self, f):
        if not f:
            return f
        if not self.opts['values']:
            return self.mask_free(f)
        out = []
        for p in re.split(r'([\\/])', f):
            if p in ('/', '\\') or not p:
                out.append(p)
                continue
            m = rx(r'(.+)\.([A-Za-z0-9]{1,6})\Z', re.S).match(p)
            if m:
                out.append(self.get_mask('value', m.group(1), lambda n: u'value_%d' % n) + u'.' + m.group(2))
            else:
                out.append(self.get_mask('value', p, lambda n: u'value_%d' % n))
        return u''.join(out)

    def mask_multipart(self, body, boundary, eol):
        delim = u'--' + boundary
        pieces = body.split(delim)
        out = []
        for idx, p in enumerate(pieces):
            if idx == 0 or p.startswith('--'):
                out.append(p)
                continue
            m = rx(r'(\r?\n)(.*?)(\r?\n\r?\n)(.*?)(\r?\n)?\Z', re.S).match(p)
            if not m:
                out.append(self.mask_free(p))
                continue
            lead, hdrs, sep, content, trail = m.groups()
            state = {'file': False, 'type': u''}
            new_hdrs = []
            for line in rx(r'\r?\n').split(hdrs):
                if rx(r'content-disposition\s*:', re.I).match(line):
                    def fn_file(mm):
                        state['file'] = True
                        return u'filename="' + self.mask_file_name(mm.group(1)) + u'"'
                    line = rx(r'\bfilename="([^"]*)"', re.I).sub(fn_file, line, 1)
                    line = rx(r'\bname="([^"]*)"', re.I).sub(
                        lambda mm: u'name="' + self.mask_param_name(mm.group(1)) + u'"', line, 1)
                    new_hdrs.append(line)
                elif rx(r'content-type\s*:', re.I).match(line):
                    state['type'] = rx(r'^[^:]*:\s*').sub(u'', line)
                    new_hdrs.append(line)
                else:
                    new_hdrs.append(self.mask_header_line(line))
            if state['file']:
                if content and self.opts['values']:
                    content = self.get_mask('file', content, lambda n: u'FILE_CONTENT_%d' % n)
                else:
                    content = self.mask_free(content)
            elif not state['type'] or rx(r'text/plain', re.I).match(state['type']):
                content = self.mask_value_string(content)
            else:
                content = self.mask_body(content, state['type'], eol)
            out.append(lead + eol.join(new_hdrs) + sep + content + (trail or u''))
        return delim.join(out)

    def mask_body(self, body, ctype, eol=u'\n'):
        if not body:
            return body
        ct = (ctype or u'').lower()
        lead = rx(r'^\s*').match(body).group(0)
        rest = body[len(lead):]
        core = rest.rstrip()
        tail = rest[len(core):]
        if not core:
            return body
        if 'multipart/' in ct:
            bm = rx(r'boundary=(?:"([^"]+)"|([^;\s]+))', re.I).search(ctype or u'')
            if bm:
                return self.mask_multipart(body, bm.group(1) or bm.group(2), eol)
        if 'json' in ct or core[0] in '[{':
            r = self.mask_json_text(core)
            if r is not None:
                return lead + r + tail
        if 'x-www-form-urlencoded' in ct or RE_FORM.match(core):
            return lead + self.mask_query_string(core) + tail
        return lead + self.mask_free(core) + tail

    # ---- header
    def mask_cookie(self, v):
        out = []
        for part in v.split(';'):
            lead = rx(r'^\s*').match(part).group(0)
            p = part[len(lead):]
            if not p:
                out.append(part)
                continue
            i = p.find('=')
            name = p if i < 0 else p[:i]
            val = None if i < 0 else p[i + 1:]
            nn = self.get_mask('param', name.strip(), lambda n: u'param_%d' % n) if self.opts['params'] else name
            if val is None:
                out.append(lead + nn)
                continue
            if val == u'':
                nv = u''
            elif self.opts['tokens'] or self.opts['values']:
                nv = self.get_mask('cookie', val, lambda n: u'cookie_%d' % n)
            else:
                nv = self.mask_free(val)
            out.append(lead + nn + u'=' + nv)
        return u';'.join(out)

    def mask_set_cookie(self, v):
        parts = v.split(';')
        out = [self.mask_cookie(parts[0])]
        for part in parts[1:]:
            i = part.find('=')
            if i < 0:
                out.append(part)
                continue
            name, val = part[:i], part[i + 1:]
            ln = name.strip().lower()
            if ln == 'domain':
                val = u'.' + self.mask_host(val[1:]) if val.startswith('.') else self.mask_host(val)
            elif ln == 'path' and self.opts['paths']:
                val = self.mask_path(val)
            out.append(name + u'=' + val)
        return u';'.join(out)

    def mask_auth(self, v):
        if not self.opts['tokens']:
            return self.mask_free(v)
        m = rx(r'(\s*)([A-Za-z][\w-]*)(\s+)(.+)\Z', re.S).match(v)
        if m:
            return m.group(1) + m.group(2) + m.group(3) + self.mask_token(m.group(4))
        return self.mask_token(v)

    def mask_header_line(self, line):
        m = RE_HEADERLINE.match(line)
        if not m:
            return self.mask_free(line)
        name, sep, val = m.groups()
        ln = name.lower()
        std = (ln in STD_HEADERS or ln.startswith('sec-') or ln.startswith('accept') or
               ln.startswith('access-control-') or ln.startswith('content-') or ln.startswith('if-') or
               ln.startswith('x-amz-'))
        if ln in HOST_HEADERS:
            nv = u''.join(x if (not x or rx(r'\s*,\s*\Z').match(x)) else self.mask_authority(x)
                          for x in rx(r'(\s*,\s*)').split(val))
        elif ln in URL_HEADERS:
            nv = self.mask_url(val)
        elif ln == 'cookie':
            nv = self.mask_cookie(val)
        elif ln == 'set-cookie':
            nv = self.mask_set_cookie(val)
        elif ln in ('authorization', 'proxy-authorization'):
            nv = self.mask_auth(val)
        elif ln in TOKEN_HEADERS:
            nv = self.mask_token(val)
        elif rx(r':?(method|scheme|status)\Z').match(ln):
            nv = val
        elif std:
            nv = self.mask_free(val)
        else:
            nv = self.mask_value_string(val) if self.opts['values'] else self.mask_free(val)
        nn = self.get_mask('header', name, lambda n: u'X-Header-%d' % n) if (not std and self.opts['headers']) else name
        return nn + sep + nv

    # ---- ham HTTP
    def mask_raw(self, text):
        eol = u'\r\n' if u'\r\n' in text else u'\n'
        lines = rx(r'\r?\n').split(text)
        start = 0
        while start < len(lines) and lines[start].strip() == u'':
            start += 1
        end = start
        while end < len(lines) and lines[end].strip() != u'':
            end += 1
        head = lines[start:end]
        has_body = end < len(lines)
        body_raw = eol.join(lines[end + 1:]) if has_body else None
        ctype = u''
        for l in head:
            mm = rx(r'content-type[ \t]*:[ \t]*(.*)\Z', re.I).match(l)
            if mm:
                ctype = mm.group(1)
        masked_body = None
        if has_body:
            if body_raw and RE_BINARY_CT.search(ctype):
                masked_body = u'[ikili içerik, gösterilmiyor: %s]' % ctype
            else:
                masked_body = self.mask_body(body_raw, ctype, eol)
        out = []
        for i, l in enumerate(head):
            if i == 0:
                rm = RE_REQLINE.match(l)
                if rm:
                    out.append(rm.group(1) + rm.group(2) + self.mask_url(rm.group(3)) + (rm.group(4) or u'') + (rm.group(5) or u''))
                    continue
                if RE_STATUSLINE.match(l):
                    out.append(l)
                    continue
            if l[:1] in (u' ', u'\t'):
                out.append(self.mask_free(l))
                continue
            cl = rx(r'(content-length[ \t]*:[ \t]*)(\d+)(\s*)\Z', re.I).match(l)
            if cl and self.opts['fixLength'] and has_body and masked_body != body_raw:
                out.append(cl.group(1) + unicode(len(masked_body.rstrip().encode('utf-8'))) + cl.group(3))
                continue
            out.append(self.mask_header_line(l))
        res = eol.join(lines[:start] + out)
        if has_body:
            res += eol + lines[end] + eol + masked_body
        return res

    # ---- özel kelimeler / geri açma
    def mask_list(self):
        return [self.entries[k] for k in self.order if not self.entries[k]['hidden'] and self.entries[k]['mask'] != self.entries[k]['orig']]

    def build_mask_regex(self, lst):
        if not lst:
            return None

        def alt(arr):
            return u'|'.join(re.escape(x) for x in sorted(set(arr), key=len, reverse=True))
        normal = [e['mask'] for e in lst if e['kind'] != 'custom']
        cust = [e['mask'] for e in lst if e['kind'] == 'custom']
        parts = []
        if normal:
            parts.append(u'(?:(?<=%[0-9A-Fa-f]{2})|(?<![A-Za-z0-9_.-]))(?:' + alt(normal) + u')(?![A-Za-z0-9_-])')
        if cust:
            parts.append(u'(?:' + alt(cust) + u')(?!\\d)')
        return re.compile(u'|'.join(parts))

    def segments(self, text):
        r = self.build_mask_regex(self.mask_list())
        if r is None:
            return [(text, False)]
        out, last = [], 0
        for m in r.finditer(text):
            if m.start() > last:
                out.append((text[last:m.start()], False))
            out.append((m.group(0), True))
            last = m.end()
        if last < len(text):
            out.append((text[last:], False))
        return out

    def apply_custom(self, text):
        words = sorted([w for w in self.custom if w], key=len, reverse=True)
        if not words:
            return text
        r = re.compile(u'|'.join(re.escape(w) for w in words), re.I | re.U)

        def f(m):
            w = m.group(0)
            orig = next((x for x in words if x.lower() == w.lower()), w)
            return self.get_mask('custom', orig, lambda n: u'CUSTOM_%d' % n)
        return u''.join(t if is_mask else r.sub(f, t) for t, is_mask in self.segments(text))

    def detect(self, text):
        t = text.lstrip()
        first = rx(r'\r?\n').split(t)[0] if t else u''
        if RE_REQLINE.match(first) or RE_STATUSLINE.match(first):
            return 'raw'
        if RE_HEADERLIKE.match(first) and not rx(r'[a-z][\w+.-]*://', re.I).match(first):
            return 'raw'
        st = t.strip()
        if st and not rx(r'.*\s', re.S).match(st) and (rx(r'[a-z][\w+.-]*://', re.I).match(st) or st.startswith('/')):
            return 'url'
        return 'text'

    def mask(self, text):
        with self.lock:
            self.used = set()
            kind = self.detect(text)
            if kind == 'raw':
                out = self.mask_raw(text)
            elif kind == 'url':
                lead = text[:len(text) - len(text.lstrip())]
                tail = text[len(text.rstrip()):]
                out = lead + self.mask_url(text.strip()) + tail
            else:
                out = self.mask_free(text)
            return self.apply_custom(out)

    def unmask(self, text):
        with self.lock:
            lst = self.mask_list()
            r = self.build_mask_regex(lst)
            if r is None:
                return text, 0
            by = dict((e['mask'], e['orig']) for e in lst)
            cnt = [0]

            def f(m):
                cnt[0] += 1
                return by[m.group(0)]
            return r.sub(f, text), cnt[0]

    def rows(self):
        with self.lock:
            return [(KIND_LABEL.get(e['kind'], e['kind']), e['orig'], e['mask']) for e in self.mask_list()]

    def export_state(self):
        with self.lock:
            return {'app': 'http-maskeleyici', 'version': 1, 'counters': dict(self.counters),
                    'entries': [dict(key=k, **self.entries[k]) for k in self.order]}

    def import_state(self, s):
        if not isinstance(s, dict) or s.get('app') != 'http-maskeleyici' or not isinstance(s.get('entries'), list):
            raise ValueError(u'Bu dosya bir eşleştirme dosyası değil.')
        with self.lock:
            self.reset()
            for e in s['entries']:
                self.entries[e['key']] = {'kind': e['kind'], 'orig': e['orig'], 'mask': e['mask'], 'hidden': bool(e.get('hidden'))}
                self.order.append(e['key'])
            self.counters = dict(s.get('counters') or {})


# ---------------------------------------------------------------- Burp tarafı
try:
    from burp import (IBurpExtender, IMessageEditorTabFactory, IMessageEditorTab, IContextMenuFactory, ITab,
                      IExtensionStateListener)
    from javax.swing import (JPanel, JCheckBox, JTextArea, JScrollPane, JButton, JLabel, JTable, JMenuItem,
                             JFileChooser, JSplitPane, JTabbedPane, JOptionPane, BoxLayout, BorderFactory)
    from javax.swing.table import DefaultTableModel
    from javax.swing.event import ChangeListener
    from java.awt import BorderLayout, FlowLayout, GridLayout, Toolkit, Font
    from java.awt.datatransfer import StringSelection
    from java.util import ArrayList
    IN_BURP = True
except ImportError:
    IN_BURP = False

MAX_BYTES = 2 * 1024 * 1024
OPT_LABELS = [
    ('domains', u'Domain, host, IP, e-posta'),
    ('params', u'Parametre ve JSON anahtar adları'),
    ('values', u'Parametre değerleri'),
    ('paths', u'URL yol parçaları'),
    ('headers', u'Özel header adları'),
    ('tokens', u'Token, çerez, Authorization, UUID'),
    ('fixLength', u"Content-Length'i güncelle"),
]

if IN_BURP:
    class _OnChange(ChangeListener):
        def __init__(self, fn):
            self._fn = fn

        def stateChanged(self, e):
            self._fn()

    class ReadOnlyModel(DefaultTableModel):
        def isCellEditable(self, row, col):
            return False

    class MaskedTab(IMessageEditorTab):
        def __init__(self, ext):
            self._ext = ext
            self._editor = ext.callbacks.createTextEditor()
            self._editor.setEditable(False)
            self._content = None

        def getTabCaption(self):
            return 'Masked'

        def getUiComponent(self):
            return self._editor.getComponent()

        def isEnabled(self, content, isRequest):
            return content is not None and len(content) > 0

        def setMessage(self, content, isRequest):
            self._content = content
            if content is None:
                self._editor.setText(None)
                return
            if len(content) > MAX_BYTES:
                text = u'[Mesaj %d bayt; maskeli görünüm için çok büyük]' % len(content)
            else:
                try:
                    text = self._ext.masker.mask(self._ext.bytes_to_text(content))
                except Exception as e:
                    text = u'[Maskelenemedi: %s]' % e
            self._editor.setText(self._ext.text_to_bytes(text))

        def getMessage(self):
            return self._content  # salt okunur: orijinali aynen döndür

        def isModified(self):
            return False

        def getSelectedData(self):
            return self._editor.getSelectedText()

    class BurpExtender(IBurpExtender, IMessageEditorTabFactory, IContextMenuFactory, ITab, IExtensionStateListener):

        def registerExtenderCallbacks(self, callbacks):
            self.callbacks = callbacks
            self.helpers = callbacks.getHelpers()
            self.masker = Masker()
            callbacks.setExtensionName('HTTP Masker')
            self._load_settings()
            self._build_ui()
            callbacks.registerMessageEditorTabFactory(self)
            callbacks.registerContextMenuFactory(self)
            callbacks.registerExtensionStateListener(self)
            callbacks.addSuiteTab(self)
            callbacks.printOutput('HTTP Masker yüklendi.')

        # ---- dönüşümler
        def bytes_to_text(self, b):
            raw = self.helpers.bytesToString(b)
            try:
                return raw.encode('latin-1').decode('utf-8')
            except Exception:
                return raw

        def text_to_bytes(self, t):
            return self.helpers.stringToBytes(t.encode('utf-8').decode('latin-1'))

        # ---- ayarlar
        def _load_settings(self):
            try:
                o = self.callbacks.loadExtensionSetting('opts')
                if o:
                    self.masker.opts.update(json.loads(o))
                self._allow_text = self.callbacks.loadExtensionSetting('allow') or u''
                self._custom_text = self.callbacks.loadExtensionSetting('custom') or u''
                self._apply_lists()
                st = self.callbacks.loadExtensionSetting('mapping')
                if st:
                    self.masker.import_state(json.loads(st))
            except Exception as e:
                self.callbacks.printError('Ayarlar okunamadı: %s' % e)

        def _apply_lists(self):
            split = lambda s: [x.strip() for x in re.split(u'[,\n]', s) if x.strip()]
            self.masker.allow = set(x.lower() for x in split(self._allow_text))
            self.masker.custom = split(self._custom_text)

        def _save_mapping(self):
            try:
                self.callbacks.saveExtensionSetting('mapping', json.dumps(self.masker.export_state(), ensure_ascii=False))
            except Exception as e:
                self.callbacks.printError('Eşleştirme kaydedilemedi: %s' % e)

        def extensionUnloaded(self):
            self._save_mapping()

        # ---- Burp arayüzleri
        def createNewInstance(self, controller, editable):
            return MaskedTab(self)

        def getTabCaption(self):
            return 'Masker'

        def getUiComponent(self):
            return self._root

        def createMenuItems(self, invocation):
            msgs = invocation.getSelectedMessages()
            if not msgs:
                return None
            items = ArrayList()
            items.add(JMenuItem(u'Maskeli isteği kopyala', actionPerformed=lambda e: self._copy(msgs, True, False)))
            items.add(JMenuItem(u'Maskeli yanıtı kopyala', actionPerformed=lambda e: self._copy(msgs, False, True)))
            items.add(JMenuItem(u'Maskeli istek + yanıtı kopyala', actionPerformed=lambda e: self._copy(msgs, True, True)))
            return items

        def _copy(self, msgs, req, resp):
            parts = []
            for m in msgs:
                chunk = []
                if req and m.getRequest():
                    chunk.append(self.masker.mask(self.bytes_to_text(m.getRequest())))
                if resp and m.getResponse():
                    r = m.getResponse()
                    chunk.append(u'[Yanıt çok büyük]' if len(r) > MAX_BYTES else self.masker.mask(self.bytes_to_text(r)))
                if chunk:
                    parts.append(u'\n\n'.join(chunk))
            text = (u'\n\n' + u'=' * 60 + u'\n\n').join(parts)
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(StringSelection(text), None)
            self._refresh_table()

        # ---- Masker sekmesi
        def _build_ui(self):
            mono = Font(Font.MONOSPACED, Font.PLAIN, 12)
            tabs = JTabbedPane()

            # Ayarlar
            settings = JPanel(BorderLayout(8, 8))
            settings.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10))
            optp = JPanel(GridLayout(0, 2, 6, 4))
            optp.setBorder(BorderFactory.createTitledBorder(u'Neler maskelensin'))
            self._checks = {}
            for key, label in OPT_LABELS:
                cb = JCheckBox(label, bool(self.masker.opts.get(key, True)), actionPerformed=self._on_option)
                self._checks[key] = cb
                optp.add(cb)
            settings.add(optp, BorderLayout.NORTH)

            lists = JPanel(GridLayout(1, 2, 10, 0))
            self._allow_area = JTextArea(self._allow_text, 8, 30)
            self._custom_area = JTextArea(self._custom_text, 8, 30)
            for area, title in ((self._allow_area, u'Asla maskelenmeyecek kelimeler (virgül veya satırla ayır)'),
                                (self._custom_area, u'Her yerde maskelenecek kelimeler: firma, proje, kişi adları')):
                area.setFont(mono)
                sp = JScrollPane(area)
                sp.setBorder(BorderFactory.createTitledBorder(title))
                lists.add(sp)
            settings.add(lists, BorderLayout.CENTER)
            bp = JPanel(FlowLayout(FlowLayout.LEFT))
            bp.add(JButton(u'Listeleri uygula', actionPerformed=self._on_lists))
            bp.add(JLabel(u'Değişiklikler açık olan Masked sekmelerine, mesaj yeniden seçilince yansır.'))
            settings.add(bp, BorderLayout.SOUTH)
            tabs.addTab(u'Ayarlar', settings)

            # Eşleştirme
            mp = JPanel(BorderLayout(6, 6))
            mp.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10))
            self._model = ReadOnlyModel([u'Tür', u'Orijinal', u'Maske'], 0)
            table = JTable(self._model)
            table.setAutoCreateRowSorter(True)
            mp.add(JScrollPane(table), BorderLayout.CENTER)
            mb = JPanel(FlowLayout(FlowLayout.LEFT))
            mb.add(JButton(u'Yenile', actionPerformed=lambda e: self._refresh_table()))
            mb.add(JButton(u'JSON olarak indir', actionPerformed=self._on_export))
            mb.add(JButton(u'JSON yükle', actionPerformed=self._on_import))
            mb.add(JButton(u'Eşleştirmeyi sıfırla', actionPerformed=self._on_reset))
            self._map_label = JLabel(u'')
            mb.add(self._map_label)
            mp.add(mb, BorderLayout.NORTH)
            tabs.addTab(u'Eşleştirme', mp)

            # Metin
            tp = JPanel(BorderLayout(6, 6))
            tp.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10))
            self._in = JTextArea(20, 60)
            self._out = JTextArea(20, 60)
            self._out.setEditable(False)
            for a in (self._in, self._out):
                a.setFont(mono)
            split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT, JScrollPane(self._in), JScrollPane(self._out))
            split.setResizeWeight(0.5)
            tp.add(split, BorderLayout.CENTER)
            tb = JPanel(FlowLayout(FlowLayout.LEFT))
            tb.add(JButton(u'Maskele', actionPerformed=lambda e: self._on_text(True)))
            tb.add(JButton(u'Geri aç', actionPerformed=lambda e: self._on_text(False)))
            tb.add(JButton(u'Sonucu kopyala', actionPerformed=lambda e: Toolkit.getDefaultToolkit()
                           .getSystemClipboard().setContents(StringSelection(self._out.getText()), None)))
            self._text_label = JLabel(u'Soldaki alana metin yapıştır.')
            tb.add(self._text_label)
            tp.add(tb, BorderLayout.NORTH)
            tabs.addTab(u'Metin maskele / geri aç', tp)

            tabs.addChangeListener(_OnChange(self._refresh_table))
            self._root = tabs
            self.callbacks.customizeUiComponent(tabs)
            self._refresh_table()

        def _on_option(self, e):
            for k, cb in self._checks.items():
                self.masker.opts[k] = cb.isSelected()
            self.callbacks.saveExtensionSetting('opts', json.dumps(self.masker.opts))

        def _on_lists(self, e):
            self._allow_text = self._allow_area.getText()
            self._custom_text = self._custom_area.getText()
            self._apply_lists()
            self.callbacks.saveExtensionSetting('allow', self._allow_text)
            self.callbacks.saveExtensionSetting('custom', self._custom_text)

        def _on_text(self, do_mask):
            src = self._in.getText()
            if do_mask:
                self._out.setText(self.masker.mask(src))
                self._text_label.setText(u'Maskelendi.')
            else:
                res, n = self.masker.unmask(src)
                self._out.setText(res)
                self._text_label.setText(u'%d maske geri açıldı.' % n if n else u'Tanınan maske yok.')
            self._out.setCaretPosition(0)
            self._refresh_table()

        def _refresh_table(self):
            rows = self.masker.rows()
            self._model.setRowCount(0)
            for r in rows:
                orig = r[1] if len(r[1]) <= 300 else r[1][:300] + u'… (%d karakter)' % len(r[1])
                self._model.addRow([r[0], orig, r[2]])
            self._map_label.setText(u'%d kayıt' % len(rows))

        def _on_export(self, e):
            fc = JFileChooser()
            if fc.showSaveDialog(self._root) != JFileChooser.APPROVE_OPTION:
                return
            path = fc.getSelectedFile().getAbsolutePath()
            if not path.lower().endswith('.json'):
                path += '.json'
            with io.open(path, 'w', encoding='utf-8') as f:
                f.write(unicode(json.dumps(self.masker.export_state(), ensure_ascii=False, indent=2)))
            JOptionPane.showMessageDialog(self._root, u'Kaydedildi. Dosya orijinal değerleri içerir, paylaşma.')

        def _on_import(self, e):
            fc = JFileChooser()
            if fc.showOpenDialog(self._root) != JFileChooser.APPROVE_OPTION:
                return
            try:
                with io.open(fc.getSelectedFile().getAbsolutePath(), 'r', encoding='utf-8') as f:
                    self.masker.import_state(json.loads(f.read()))
                self._save_mapping()
                self._refresh_table()
            except Exception as ex:
                JOptionPane.showMessageDialog(self._root, u'Yüklenemedi: %s' % ex)

        def _on_reset(self, e):
            if JOptionPane.showConfirmDialog(
                    self._root, u'Tüm eşleştirmeler silinsin mi? Önceki maskeli metinler geri açılamaz.',
                    u'Sıfırla', JOptionPane.YES_NO_OPTION) == JOptionPane.YES_OPTION:
                self.masker.reset()
                self._save_mapping()
                self._refresh_table()

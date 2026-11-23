# -*- coding: utf-8 -*-
"""
Burp Session Backup v3
Export: Repeater + Intruder sekmeleri, Proxy HTTP history, Site map, Target scope ve Proxy ayarlari.
Import: hepsini geri yukler. Jython 2.7 + Burp Extender (legacy) API.

History import: kayitlar Burp'un Proxy listener'i uzerinden yeniden gecirilir; bu sirada upstream
proxy gecici olarak eklentinin yerel sunucusuna yonlenir ve kayitli yanitlar dondurulur.
Gercek sunuculara istek gitmez (once sahte bir test istegiyle dogrulanir).
"""

from burp import (IBurpExtender, ITab, IHttpListener, IContextMenuFactory,
                  IProxyListener, IInterceptedProxyMessage, IHttpRequestResponse)

from java.awt import BorderLayout, FlowLayout, Container, Window
from java.awt.event import MouseEvent, InputEvent
from java.io import File, ByteArrayInputStream, ByteArrayOutputStream, BufferedInputStream
from java.lang import Runnable, String, System, Class
from java.net import ServerSocket, Socket, InetAddress, InetSocketAddress, SocketTimeoutException
from java.security import KeyStore, SecureRandom
from java.security.cert import X509Certificate
from java.util import ArrayList, Arrays, Base64
from javax.net.ssl import SSLContext, KeyManagerFactory, X509TrustManager, TrustManager
from javax.swing import (JPanel, JButton, JLabel, JFileChooser, JMenuItem,
                         JOptionPane, SwingUtilities, BoxLayout, BorderFactory,
                         JTabbedPane, MenuSelectionManager, AbstractButton, JFrame)
from javax.swing.text import JTextComponent
from javax.swing.filechooser import FileNameExtensionFilter
from jarray import array, zeros

import json
import gzip
import threading
import time
import traceback

EXT_NAME = "Session Backup"
FILE_FORMAT = "burp-session-backup"
FILE_VERSION = 3
FILE_EXT = "burpbak"
MARKER = -89  # Intruder payload isareti (0xA7), signed byte
UP_PATH = "project_options.connections.upstream_proxy"

P12_PASS = "sessionbackup"
P12_B64 = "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"


# ------------------------------------------------------------------ yardimcilar

class Run(Runnable):
    def __init__(self, fn):
        self.fn = fn

    def run(self):
        try:
            self.fn()
        except Exception:
            traceback.print_exc()


def on_ui(fn):
    SwingUtilities.invokeLater(Run(fn))


def b64e(data):
    if data is None:
        return None
    return Base64.getEncoder().encodeToString(data)


def b64d(text):
    if not text:
        return None
    return Base64.getDecoder().decode(text)


def copy_bytes(data):
    if data is None:
        return None
    return Arrays.copyOf(data, len(data))


def to_bytes(s):
    return String(s).getBytes("ISO-8859-1")


def to_str(b, start=0, end=None):
    if end is None:
        end = len(b)
    return unicode(String(b, start, end - start, "ISO-8859-1"))


def concat(*parts):
    bo = ByteArrayOutputStream()
    for p in parts:
        if p is not None:
            bo.write(p, 0, len(p))
    return bo.toByteArray()


def split_first_line(b):
    n = len(b)
    for i in range(n - 1):
        if b[i] == 13 and b[i + 1] == 10:
            return to_str(b, 0, i), Arrays.copyOfRange(b, i, n)
    return to_str(b), array([], 'b')


def to_http11(b):
    """HTTP/2 kayitlarini HTTP/1.1 baglantida gonderilebilir hale getirir."""
    if b is None:
        return None
    first, rest = split_first_line(b)
    parts = first.split(u" ")
    if len(parts) >= 3 and parts[-1].upper().startswith(u"HTTP/2"):
        parts[-1] = u"HTTP/1.1"
    elif parts and parts[0].upper().startswith(u"HTTP/2"):
        parts[0] = u"HTTP/1.1"
    else:
        return b
    return concat(to_bytes(u" ".join(parts)), rest)


def origin_form(target):
    low = target.lower()
    if low.startswith(u"http://") or low.startswith(u"https://"):
        rest = target.split(u"://", 1)[1]
        i = rest.find(u"/")
        return rest[i:] if i >= 0 else u"/"
    return target


def make_absolute(req, host, port):
    first, rest = split_first_line(req)
    parts = first.split(u" ")
    if len(parts) < 3 or parts[1].lower().startswith(u"http://"):
        return req
    hp = host if port == 80 else u"%s:%d" % (host, port)
    path = parts[1] if parts[1].startswith(u"/") else u"/" + parts[1]
    parts[1] = u"http://%s%s" % (hp, path)
    return concat(to_bytes(u" ".join(parts)), rest)


def request_line(req):
    first, _ = split_first_line(req)
    parts = first.split(u" ")
    method = parts[0].upper() if parts else u""
    path = origin_form(parts[1]) if len(parts) > 1 else u"/"
    return method, path


# ---- HTTP okuma

def read_head(inp):
    bo = ByteArrayOutputStream()
    a = b = c = -1
    while True:
        x = inp.read()
        if x == -1:
            return bo.toByteArray() if bo.size() else None
        bo.write(x)
        if a == 13 and b == 10 and c == 13 and x == 10:
            return bo.toByteArray()
        a, b, c = b, c, x


def parse_head(head):
    lines = to_str(head).split(u"\r\n")
    hdrs = {}
    for l in lines[1:]:
        if u":" in l:
            k, v = l.split(u":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return lines[0], hdrs


def read_line(inp, bo):
    chars = []
    while True:
        x = inp.read()
        if x == -1:
            break
        bo.write(x)
        if x == 10:
            break
        chars.append(chr(x))
    return "".join(chars).strip()


def read_exact(inp, n, bo):
    buf = zeros(8192, 'b')
    while n > 0:
        r = inp.read(buf, 0, min(n, 8192))
        if r == -1:
            break
        bo.write(buf, 0, r)
        n -= r


def read_to_eof(inp, bo):
    buf = zeros(8192, 'b')
    try:
        while True:
            r = inp.read(buf, 0, 8192)
            if r == -1:
                break
            bo.write(buf, 0, r)
    except SocketTimeoutException:
        pass


def read_chunked(inp, bo):
    while True:
        line = read_line(inp, bo)
        try:
            size = int(line.split(";")[0].strip() or "0", 16)
        except ValueError:
            return
        if size == 0:
            while read_line(inp, bo) != "":
                pass
            return
        read_exact(inp, size, bo)
        read_line(inp, bo)


def read_body(inp, hdrs, bo, is_response, status=0, method=u"GET"):
    if is_response and (method == u"HEAD" or 100 <= status < 200 or status in (204, 304)):
        return
    if u"chunked" in hdrs.get(u"transfer-encoding", u"").lower():
        read_chunked(inp, bo)
        return
    cl = hdrs.get(u"content-length")
    if cl is not None:
        try:
            read_exact(inp, int(cl), bo)
        except ValueError:
            pass
        return
    if is_response:
        read_to_eof(inp, bo)


def simple_response(code, reason, body):
    return to_bytes(u"HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
                    u"Connection: close\r\n\r\n%s" % (code, reason, len(body), body))


NO_RESPONSE = simple_response(502, u"No Stored Response",
                              u"Session Backup: bu kaydin orijinal yaniti yoktu.\n")
BUSY_RESPONSE = simple_response(503, u"Service Unavailable",
                                u"Session Backup: History import devam ediyor.\n")


class TrustAll(X509TrustManager):
    def checkClientTrusted(self, chain, auth):
        pass

    def checkServerTrusted(self, chain, auth):
        pass

    def getAcceptedIssuers(self):
        return zeros(0, X509Certificate)


# ------------------------------------------------- yerel yanit sunucusu (mock)

class ReplayServer(object):
    """Burp'un upstream proxy'si gibi davranir, kayitli yaniti dondurur."""

    def __init__(self):
        ks = KeyStore.getInstance("PKCS12")
        pw = String(P12_PASS).toCharArray()
        ks.load(ByteArrayInputStream(Base64.getDecoder().decode(P12_B64)), pw)
        kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, pw)
        self.ctx = SSLContext.getInstance("TLS")
        self.ctx.init(kmf.getKeyManagers(), None, None)
        self.server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        self.port = self.server.getLocalPort()
        self.current = None
        self.running = True
        t = threading.Thread(target=self._accept_loop)
        t.daemon = True
        t.start()

    def stop(self):
        self.running = False
        try:
            self.server.close()
        except Exception:
            pass

    def _accept_loop(self):
        while self.running:
            try:
                s = self.server.accept()
            except Exception:
                break
            t = threading.Thread(target=self._handle, args=(s,))
            t.daemon = True
            t.start()

    def _handle(self, sock):
        try:
            sock.setSoTimeout(15000)
            raw_in = sock.getInputStream()
            head = read_head(raw_in)
            if head is None:
                return
            first, hdrs = parse_head(head)
            if first.upper().startswith(u"CONNECT "):
                out = sock.getOutputStream()
                out.write(to_bytes(u"HTTP/1.1 200 Connection established\r\n\r\n"))
                out.flush()
                ssl = self.ctx.getSocketFactory().createSocket(
                    sock, sock.getInetAddress().getHostAddress(), sock.getPort(), True)
                ssl.setUseClientMode(False)
                ssl.startHandshake()
                inp = BufferedInputStream(ssl.getInputStream())
                head = read_head(inp)
                if head is None:
                    return
                first, hdrs = parse_head(head)
                self._serve(first, hdrs, inp, ssl.getOutputStream())
                ssl.close()
            else:
                self._serve(first, hdrs, raw_in, sock.getOutputStream())
        except Exception as ex:
            print("[Session Backup] mock: %s" % ex)
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def _serve(self, first, hdrs, inp, out):
        parts = first.split(u" ")
        method = parts[0].upper() if parts else u""
        path = origin_form(parts[1]) if len(parts) > 1 else u"/"
        if not hdrs.get(u"expect"):
            try:
                read_body(inp, hdrs, ByteArrayOutputStream(), False)
            except Exception:
                pass
        cur = self.current
        if cur is not None and cur["method"] == method and cur["path"] == path:
            resp = cur["response"]
            cur["served"] = True
        else:
            resp = BUSY_RESPONSE
        out.write(resp)
        out.flush()


# ------------------------------------------- Repeater sekmelerini bulma (Swing)

TOOL_NAMES = set([u"Dashboard", u"Target", u"Proxy", u"Intruder", u"Repeater", u"Sequencer",
                  u"Decoder", u"Comparer", u"Logger", u"Organizer", u"Extensions", u"Learn",
                  u"Collaborator", u"Extender", u"Project options", u"User options", u"Scanner"])
SKIP_TITLES = set([u"+", u"...", u"\u2026"])


def cls_name(o):
    """Jython java.lang.Class'i Python tipine cevirdigi icin getName() dogrudan cagrilamiyor."""
    try:
        return Class.getName(o.getClass())
    except Exception:
        try:
            t = type(o)
            return "%s.%s" % (getattr(t, "__module__", ""), t.__name__)
        except Exception:
            return "?"


def find_path(obj, key, path=()):
    """JSON icinde 'key' anahtarini iceren sozlugun yolunu bulur."""
    if isinstance(obj, dict):
        if key in obj:
            return list(path)
        for k, v in obj.items():
            r = find_path(v, key, path + (k,))
            if r is not None:
                return r
    return None


def get_at(obj, path):
    for k in path:
        obj = obj[k]
    return obj


def nest(path, key, value):
    d = {key: value}
    for k in reversed(path):
        d = {k: d}
    return d


def find_all(obj, key, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == key:
                out.append(v)
            find_all(v, key, out)
    elif isinstance(obj, list):
        for v in obj:
            find_all(v, key, out)
    return out


def contains_port(obj, port):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if "port" in k.lower():
                try:
                    if int(v) == port and obj.get("enabled", True):
                        return True
                except Exception:
                    pass
            if contains_port(v, port):
                return True
    elif isinstance(obj, list):
        return any(contains_port(v, port) for v in obj)
    return False


class StoredMessage(IHttpRequestResponse):
    def __init__(self, service, request, response, comment=None, highlight=None):
        self._s, self._q, self._r, self._c, self._h = service, request, response, comment, highlight

    def getRequest(self): return self._q
    def setRequest(self, m): self._q = m
    def getResponse(self): return self._r
    def setResponse(self, m): self._r = m
    def getComment(self): return self._c
    def setComment(self, c): self._c = c
    def getHighlight(self): return self._h
    def setHighlight(self, c): self._h = c
    def getHttpService(self): return self._s
    def setHttpService(self, s): self._s = s


def safe_ascii(t):
    try:
        return unicode(t).encode("ascii", "replace")
    except Exception:
        return "?"


def ui_wait(fn):
    if SwingUtilities.isEventDispatchThread():
        fn()
    else:
        SwingUtilities.invokeAndWait(Run(fn))


def collect_texts(c, out):
    if isinstance(c, (JLabel, JTextComponent)):
        t = c.getText()
        if t and t.strip():
            out.append(unicode(t).strip())
    if isinstance(c, Container):
        for ch in c.getComponents():
            collect_texts(ch, out)


def tab_title(pane, i):
    try:
        t = pane.getTitleAt(i)
    except Exception:
        t = None
    if t and t.strip():
        return unicode(t).strip()
    try:
        tc = pane.getTabComponentAt(i)
    except Exception:
        tc = None
    if tc is not None:
        texts = []
        collect_texts(tc, texts)
        if texts:
            return texts[0]
    return u""


def child_path(root, comp):
    path = []
    c = comp
    while c is not None and not c.equals(root):
        parent = c.getParent()
        if parent is None:
            return None
        idx = -1
        for i, ch in enumerate(parent.getComponents()):
            if ch.equals(c):
                idx = i
                break
        if idx < 0:
            return None
        path.append(idx)
        c = parent
    if c is None:
        return None
    path.reverse()
    return path


def follow_path(root, path):
    c = root
    for i in path:
        if not isinstance(c, Container):
            return None
        kids = c.getComponents()
        if i >= len(kids):
            return None
        c = kids[i]
    return c


def find_by_class(root, cls):
    if cls_name(root) == cls and root.isShowing():
        return root
    if isinstance(root, Container):
        for ch in root.getComponents():
            r = find_by_class(ch, cls)
            if r is not None:
                return r
    return None


def fire_popup(comp, event_id):
    w, h = comp.getWidth(), comp.getHeight()
    x, y = max(1, min(w // 2, 120)), max(1, min(h // 2, 40))
    mods = InputEvent.BUTTON3_DOWN_MASK if event_id == MouseEvent.MOUSE_PRESSED else 0
    comp.dispatchEvent(MouseEvent(comp, event_id, System.currentTimeMillis(), mods,
                                  x, y, 1, True, MouseEvent.BUTTON3))


def close_popups():
    try:
        MenuSelectionManager.defaultManager().clearSelectedPath()
    except Exception:
        pass
    for w in Window.getWindows():
        try:
            if w.isShowing() and "Popup" in cls_name(w):
                w.setVisible(False)
        except Exception:
            pass



# ------------------------------------------------- arayuz otomasyonu yardimcilari

NON_TAB_WORDS = [u"attribute", u"parameter", u"cookie", u"header", u"inspector", u"notes",
                 u"pretty", u"raw", u"hex", u"render", u"selection", u"decoded", u"send", u"cancel"]


def comp_text(c):
    try:
        if isinstance(c, (JLabel, AbstractButton)):
            t = c.getText()
            return unicode(t).strip() if t else None
    except Exception:
        pass
    return None


def all_components(root, limit=60000):
    out, stack = [], [root]
    while stack and len(out) < limit:
        c = stack.pop()
        out.append(c)
        if isinstance(c, Container) and not isinstance(c, JTextComponent):
            kids = list(c.getComponents())
            kids.reverse()
            stack.extend(kids)
    return out


def ancestors(c):
    out = []
    while c is not None:
        out.append(c)
        c = c.getParent()
    return out


def screen_pos(c):
    try:
        p = c.getLocationOnScreen()
        return (p.y, p.x)
    except Exception:
        return (10 ** 9, 10 ** 9)


def has_real_mouse_listener(c):
    try:
        for l in c.getMouseListeners():
            if "ToolTipManager" not in cls_name(l):
                return True
    except Exception:
        pass
    return False


def click_like_user(c, max_up=4):
    """Bilesene kullanici gibi sol tik yapar (buton ise doClick)."""
    if isinstance(c, AbstractButton):
        c.doClick()
        return True
    label = c
    for d in all_components(c, 200):
        if isinstance(d, JLabel) and comp_text(d):
            label = d
            break
    target, up = label, 0
    while target is not None and up <= max_up + 3 and not has_real_mouse_listener(target):
        target = target.getParent()
        up += 1
    if target is None or not has_real_mouse_listener(target):
        return False
    p = SwingUtilities.convertPoint(label, label.getWidth() // 2, label.getHeight() // 2, target)
    now = System.currentTimeMillis()
    for eid, mods in ((MouseEvent.MOUSE_PRESSED, InputEvent.BUTTON1_DOWN_MASK),
                      (MouseEvent.MOUSE_RELEASED, 0), (MouseEvent.MOUSE_CLICKED, 0)):
        target.dispatchEvent(MouseEvent(target, eid, now, mods, p.x, p.y, 1, False, MouseEvent.BUTTON1))
    return True


def looks_like_tabs(texts):
    if any(t in TOOL_NAMES for t in texts):
        return False
    bad = len([t for t in texts if any(w in t.lower() for w in NON_TAB_WORDS)])
    return bad * 2 < len(texts)


def find_header_group(root):
    """Ayni turden, yazili, buton olmayan >=2 kardes bilesen = sekme basliklari."""
    best = None
    stack = [(root, 0)]
    while stack:
        c, d = stack.pop()
        if d > 7 or not isinstance(c, Container) or isinstance(c, JTextComponent):
            continue
        kids = [k for k in c.getComponents() if k.isVisible()]
        groups = {}
        for k in kids:
            if isinstance(k, (AbstractButton, JTextComponent)) or k.getWidth() < 10 or k.getHeight() < 8:
                continue
            texts = []
            collect_texts(k, texts)
            texts = [t for t in texts if t not in SKIP_TITLES]
            if texts:
                groups.setdefault(cls_name(k), []).append((k, texts[0]))
        for g in groups.values():
            if len(g) >= 2 and looks_like_tabs([t for _, t in g]):
                if best is None or len(g) > len(best):
                    best = g
        for k in kids:
            stack.append((k, d + 1))
    return best


def locate_bar(src):
    """Sekmeleri tutan JTabbedPane'i bulur (sag tik surumunde dogrulanan yontem).
    Ozel bilesenlere tiklama yapilmaz; boylece Target penceresi vb. acilmaz."""
    cands = []
    c = src
    while c is not None:
        parent = c.getParent()
        if isinstance(parent, JTabbedPane):
            titles = [tab_title(parent, i) for i in range(parent.getTabCount())]
            if not any(t in TOOL_NAMES for t in titles):
                cands.append((parent, c))
        c = parent
    if not cands:
        return None
    pane, page = cands[-1]
    return pane, child_path(page, src), cls_name(src)


def largest_showing_of_class(root, cls):
    best, area = None, -1
    for c in all_components(root):
        if cls_name(c) == cls and c.isShowing() and c.getWidth() * c.getHeight() > area:
            best, area = c, c.getWidth() * c.getHeight()
    return best


def is_empty_got(got):
    """Bos sekmeden gelen kayit (istek yok, bos istek ya da hedef yok)."""
    if not got:
        return True
    svc, req = got[0], got[1]
    try:
        if svc is None or not svc.getHost():
            return True
    except Exception:
        return True
    return req is None or len(req) == 0


def drop_key(obj, key):
    if isinstance(obj, dict):
        obj.pop(key, None)
        for v in obj.values():
            drop_key(v, key)
    elif isinstance(obj, list):
        for v in obj:
            drop_key(v, key)


# ---------------------------------------------------------------------- eklenti

class BurpExtender(IBurpExtender, ITab, IHttpListener, IContextMenuFactory, IProxyListener):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName(EXT_NAME)

        self.captured = []          # Send ile giden Repeater istekleri (yedek yontem)
        self._lock = threading.Lock()
        self._replay_cur = None
        self._harvesting = False
        self._harvest_flag = None
        self._harvest_got = None
        self._harvest_evt = threading.Event()
        self._frame = None

        self._client_ctx = SSLContext.getInstance("TLS")
        self._client_ctx.init(None, array([TrustAll()], TrustManager), SecureRandom())

        self._build_ui()
        callbacks.registerHttpListener(self)
        callbacks.registerProxyListener(self)
        callbacks.registerContextMenuFactory(self)
        callbacks.addSuiteTab(self)
        print("[Session Backup] v3 yuklendi.")

    # ------------------------------------------------------------------ UI

    def _build_ui(self):
        self._panel = JPanel(BorderLayout())
        box = JPanel()
        box.setLayout(BoxLayout(box, BoxLayout.Y_AXIS))
        box.setBorder(BorderFactory.createEmptyBorder(15, 15, 15, 15))
        row = JPanel(FlowLayout(FlowLayout.LEFT))
        self._btnExport = JButton(u"Export", actionPerformed=self._on_export)
        self._btnImport = JButton(u"Import File", actionPerformed=self._on_import)
        row.add(self._btnExport)
        row.add(self._btnImport)
        box.add(row)
        row2 = JPanel(FlowLayout(FlowLayout.LEFT))
        self._status = JLabel(u"Haz\u0131r.")
        row2.add(self._status)
        box.add(row2)
        self._panel.add(box, BorderLayout.NORTH)
        self._callbacks.customizeUiComponent(self._panel)

    def getTabCaption(self):
        return EXT_NAME

    def getUiComponent(self):
        return self._panel

    def _status_async(self, text):
        on_ui(lambda: self._status.setText(text))

    def _set_busy(self, text):
        def do():
            self._btnExport.setEnabled(False)
            self._btnImport.setEnabled(False)
            self._status.setText(text)
        on_ui(do)

    def _done(self, text, error=False):
        def do():
            self._btnExport.setEnabled(True)
            self._btnImport.setEnabled(True)
            self._status.setText(u"Haz\u0131r.")
            JOptionPane.showMessageDialog(
                self._panel, text, EXT_NAME,
                JOptionPane.ERROR_MESSAGE if error else JOptionPane.INFORMATION_MESSAGE)
        on_ui(do)

    # ------------------------------------------------- yedek: Send yakalama

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if messageIsRequest or toolFlag != self._callbacks.TOOL_REPEATER:
            return
        try:
            with self._lock:
                self.captured.append((messageInfo.getHttpService(), copy_bytes(messageInfo.getRequest()),
                                      copy_bytes(messageInfo.getResponse())))
        except Exception:
            traceback.print_exc()

    # ---------------------------------------- sekme okuma (context menu hilesi)

    def createMenuItems(self, invocation):
        # Yalnizca otomatik okuma sirasinda kullanilir; kullaniciya menu eklemez.
        if self._harvesting and self._harvest_got is None:
            try:
                if invocation.getToolFlag() == self._harvest_flag:
                    msgs = invocation.getSelectedMessages()
                    if msgs:
                        m = msgs[0]
                        self._harvest_got = (m.getHttpService(), copy_bytes(m.getRequest()),
                                             copy_bytes(m.getResponse()))
                        self._harvest_evt.set()
            except Exception:
                traceback.print_exc()
        return None

    def _probe(self, comp, tool_flag):
        """Bilesende sag tik olayi uretir; Burp o sekmenin istegini eklentiye verir."""
        self._harvest_flag = tool_flag
        self._harvest_got = None
        self._harvest_evt = threading.Event()
        self._harvesting = True
        try:
            ui_wait(lambda: fire_popup(comp, MouseEvent.MOUSE_PRESSED))
            self._harvest_evt.wait(0.7)
            if self._harvest_got is None:
                ui_wait(lambda: fire_popup(comp, MouseEvent.MOUSE_RELEASED))
                self._harvest_evt.wait(1.5)
            time.sleep(0.05)
        finally:
            self._harvesting = False
            ui_wait(close_popups)
        return self._harvest_got

    def _probe_any(self, root, tool_flag):
        cands = []

        def collect():
            comps = [c for c in all_components(root) if c.isShowing()]
            tier1 = [c for c in comps if c.getWidth() > 150 and c.getHeight() > 80 and
                     (isinstance(c, JTextComponent) or
                      any(w in cls_name(c).lower() for w in ("editor", "text", "syntax", "message", "area")))]
            tier1.sort(key=lambda c: -(c.getWidth() * c.getHeight()))
            pts = []
            W, H = root.getWidth(), root.getHeight()
            for fx, fy in ((0.25, 0.55), (0.25, 0.75), (0.7, 0.65)):
                d = SwingUtilities.getDeepestComponentAt(root, int(W * fx), int(H * fy))
                if d is not None:
                    pts.append(d)
            seen = set()
            for c in tier1[:4] + pts:
                k = System.identityHashCode(c)
                if k not in seen:
                    seen.add(k)
                    cands.append(c)
        ui_wait(collect)
        for c in cands:
            got = self._probe(c, tool_flag)
            if got:
                return c, got
        return None

    def _main_root(self):
        return self._frame.getContentPane() if self._frame is not None else None

    def _nav_to(self, name):
        ok = [False]

        def do():
            root = self._main_root()
            if root is None:
                return
            comps = all_components(root)
            for c in comps:
                if isinstance(c, JTabbedPane):
                    for i in range(c.getTabCount()):
                        if tab_title(c, i) == name:
                            c.setSelectedIndex(i)
                            ok[0] = True
                            return
            cands = [c for c in comps if c.isShowing() and comp_text(c) == name]
            cands.sort(key=screen_pos)
            for c in cands:
                if click_like_user(c):
                    ok[0] = True
                    return
        ui_wait(do)
        if ok[0]:
            time.sleep(0.6)
        return ok[0]

    def _harvest_tool(self, tool_name, tool_flag, log):
        res = {"items": None, "bar": False, "src": None}
        if not self._nav_to(tool_name):
            log(u"%s arac\u0131na ge\u00e7ilemedi." % tool_name)
            return res
        first = self._probe_any(self._main_root(), tool_flag)
        if first is None:
            log(u"%s: a\u00e7\u0131k sekme yok (bo\u015f ge\u00e7ildi)." % tool_name)
            return res
        src, got0 = first
        res["src"] = src
        holder = [None]
        ui_wait(lambda: holder.__setitem__(0, locate_bar(src)))
        if holder[0] is None:
            log(u"%s: sekme yap\u0131s\u0131 tan\u0131namad\u0131, yaln\u0131zca a\u00e7\u0131k olan sekme al\u0131nd\u0131." % tool_name)
            res["items"] = [] if is_empty_got(got0) else [(None, got0)]
            return res
        res["bar"] = True
        pane, path, cls = holder[0]
        info = [0, 0, []]

        def get_info():
            info[0] = pane.getTabCount()
            info[1] = pane.getSelectedIndex()
            info[2] = [tab_title(pane, i) for i in range(info[0])]
        ui_wait(get_info)
        count, orig, titles = info

        items = []
        try:
            for i in range(count):
                title = titles[i]
                if title in SKIP_TITLES:
                    continue
                ui_wait(lambda i=i: pane.setSelectedIndex(i))
                time.sleep(0.25)
                target = [None]

                def find(i=i):
                    page = pane.getComponentAt(i)
                    t = follow_path(page, path) if path is not None else None
                    if t is None or not t.isShowing() or cls_name(t) != cls:
                        t = largest_showing_of_class(page, cls)
                    target[0] = t
                ui_wait(find)
                got = self._probe(target[0], tool_flag) if target[0] is not None else None
                if got is None:
                    # bir kez daha, biraz bekleyip dene (sekme gec cizilmis olabilir)
                    time.sleep(0.4)
                    ui_wait(find)
                    if target[0] is not None:
                        got = self._probe(target[0], tool_flag)
                if got and not is_empty_got(got):
                    items.append((title, got))
                elif got:
                    pass   # bos sekme, atla
                else:
                    log(u"%s: '%s' sekmesi okunamad\u0131." % (tool_name, title or i + 1))
                self._status_async(u"%s sekmeleri okunuyor: %d / %d" % (tool_name, i + 1, count))
        finally:
            ui_wait(close_popups)
            try:
                ui_wait(lambda: pane.setSelectedIndex(orig))
            except Exception:
                pass
        res["items"] = items
        return res

    # ------------------------------------------------------------- export

    def _ser(self, service, request, response, comment=None, highlight=None,
             caption=None, offsets=None):
        return {"host": service.getHost(), "port": service.getPort(),
                "protocol": service.getProtocol(),
                "request": b64e(request), "response": b64e(response),
                "comment": comment, "highlight": highlight, "caption": caption,
                "offsets": offsets or []}

    def _strip_markers(self, request):
        data = list(request)
        if MARKER not in data:
            return request, []
        out, marks = [], []
        for b in data:
            if b == MARKER:
                marks.append(len(out))
            else:
                out.append(b)
        if len(marks) % 2 != 0:
            return request, []
        return array(out, 'b'), [[marks[i], marks[i + 1]] for i in range(0, len(marks), 2)]

    def _unique(self, title, used, n):
        cap = title or u"%d" % n
        used[cap] = used.get(cap, 0) + 1
        return cap if used[cap] == 1 else u"%s (%d)" % (cap, used[cap])

    def _export_settings(self, log):
        full = self._config()
        out = {}
        for k in ("target", "proxy"):
            if k in full:
                out[k] = full[k]
        if not out:
            log(u"Target/Proxy ayarlar\u0131 okunamad\u0131.")
            return {}
        drop_key(out, "request_listeners")   # makineye ozel, tasinmaz
        return out

    def _on_export(self, event):
        self._frame = SwingUtilities.getWindowAncestor(self._panel)
        chooser = JFileChooser()
        chooser.setDialogTitle(u"Export")
        chooser.setFileFilter(FileNameExtensionFilter(u"Burp Session Backup (*.%s)" % FILE_EXT, [FILE_EXT]))
        chooser.setSelectedFile(File("burp-session-%s.%s" % (time.strftime("%Y%m%d-%H%M%S"), FILE_EXT)))
        if chooser.showSaveDialog(self._panel) != JFileChooser.APPROVE_OPTION:
            return
        path = chooser.getSelectedFile().getAbsolutePath()
        if not path.lower().endswith("." + FILE_EXT):
            path += "." + FILE_EXT
        if JOptionPane.showConfirmDialog(
                self._panel,
                u"Export s\u0131ras\u0131nda eklenti Repeater ve Intruder sekmelerini s\u0131rayla a\u00e7\u0131p okuyacak.\n"
                u"Bitene kadar fare ve klavyeye dokunma. Devam edilsin mi?",
                EXT_NAME, JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION:
            return
        self._set_busy(u"Export ediliyor...")
        t = threading.Thread(target=self._do_export, args=(path,))
        t.daemon = True
        t.start()

    def _do_export(self, path):
        log = []
        try:
            # 1) Repeater ve Intruder sekmeleri
            rep = self._harvest_tool("Repeater", self._callbacks.TOOL_REPEATER, log.append)
            intr = self._harvest_tool("Intruder", self._callbacks.TOOL_INTRUDER, log.append)
            self._nav_to(EXT_NAME)

            dump = None
            if not rep["bar"]:
                start = [rep["src"] or self._main_root()]
                if self._nav_to("Repeater"):
                    ui_wait(lambda: start.__setitem__(0, self._safe_dump(start[0])))
                    dump = start[0]
                    self._nav_to(EXT_NAME)

            repeater, used = [], {}
            if rep["items"]:
                for n, (title, (svc, req, resp)) in enumerate(rep["items"], 1):
                    repeater.append(self._ser(svc, req, resp, caption=self._unique(title, used, n)))
            if not rep["bar"]:
                # sekmeler okunamadiysa Send ile yakalananlari da ekle
                with self._lock:
                    extra = list(self.captured)
                seen = set(x["request"] for x in repeater)
                for svc, req, resp in extra:
                    k = b64e(req)
                    if k not in seen:
                        seen.add(k)
                        repeater.append(self._ser(svc, req, resp))

            intruder, used = [], {}
            for n, (title, (svc, req, resp)) in enumerate(intr["items"] or [], 1):
                req2, offs = self._strip_markers(req)
                intruder.append(self._ser(svc, req2, resp, caption=self._unique(title, used, n), offsets=offs))

            # 2) HTTP history ve Site map
            self._status_async(u"HTTP history ve Site map okunuyor...")
            history = []
            for it in self._callbacks.getProxyHistory():
                if it.getRequest() is not None:
                    history.append(self._ser(it.getHttpService(), it.getRequest(), it.getResponse(),
                                             it.getComment(), it.getHighlight()))
            site = []
            for it in self._callbacks.getSiteMap(None):
                if it.getRequest() is not None:
                    site.append(self._ser(it.getHttpService(), it.getRequest(), it.getResponse(),
                                          it.getComment(), it.getHighlight()))

            # 3) Scope ve Proxy ayarlari
            settings = self._export_settings(log.append)

            data = {"format": FILE_FORMAT, "version": FILE_VERSION, "created": int(time.time()),
                    "history": history, "site_map": site, "repeater": repeater,
                    "intruder": intruder, "settings": settings}
            self._status_async(u"Dosya yaz\u0131l\u0131yor...")
            f = gzip.open(path, "wb")
            try:
                f.write(json.dumps(data))
            finally:
                f.close()

            msg = (u"Export tamam:\n%s\n\nRepeater sekmesi: %d\nIntruder sekmesi: %d\nHTTP history: %d\n"
                   u"Site map: %d\nScope / Proxy ayarlar\u0131: %s"
                   % (path, len(repeater), len(intruder), len(history), len(site),
                      u"var" if settings else u"yok"))
            if log:
                msg += u"\n\nNotlar:\n- " + u"\n- ".join(log[:15])
            if dump:
                msg += (u"\n\nRepeater sekmeleri otomatik okunamad\u0131. Aray\u00fcz yap\u0131s\u0131 \u015fu dosyaya yaz\u0131ld\u0131:\n%s\n"
                        u"Bu dosyay\u0131 g\u00f6nderirsen bu Burp s\u00fcr\u00fcm\u00fcne g\u00f6re d\u00fczeltilebilir." % dump)
            self._done(msg)
        except Exception as ex:
            traceback.print_exc()
            self._nav_to(EXT_NAME)
            self._done(u"Export hatas\u0131: %s" % ex, error=True)

    def _safe_dump(self, start):
        try:
            return self._write_ui_dump(start)
        except Exception as ex:
            print("[Session Backup] dump hatasi: %s" % safe_ascii(unicode(ex)))
            return None

    # ------------------------------------------------------------- import

    def _on_import(self, event):
        chooser = JFileChooser()
        chooser.setDialogTitle(u"Import File")
        chooser.setFileFilter(FileNameExtensionFilter(u"Burp Session Backup (*.%s)" % FILE_EXT, [FILE_EXT]))
        if chooser.showOpenDialog(self._panel) != JFileChooser.APPROVE_OPTION:
            return
        path = chooser.getSelectedFile().getAbsolutePath()
        self._set_busy(u"Import ediliyor...")
        t = threading.Thread(target=self._do_import, args=(path,))
        t.daemon = True
        t.start()

    def _import_settings(self, settings, log):
        if not settings:
            return u"dosyada yok"
        try:
            self._callbacks.loadConfigFromJson(json.dumps(settings))
            return u"y\u00fcklendi"
        except Exception as ex:
            print("[Session Backup] ayarlar toplu yuklenemedi: %s" % safe_ascii(unicode(ex)))
        ok, bad = 0, []
        for top, val in settings.items():
            parts = val.items() if isinstance(val, dict) else [(None, val)]
            for sub, v in parts:
                piece = {top: {sub: v}} if sub is not None else {top: v}
                try:
                    self._callbacks.loadConfigFromJson(json.dumps(piece))
                    ok += 1
                except Exception as ex:
                    bad.append(u"%s.%s" % (top, sub))
                    print("[Session Backup] %s.%s yuklenemedi: %s" % (top, sub, safe_ascii(unicode(ex))))
        if bad:
            log(u"Y\u00fcklenemeyen ayarlar: %s" % u", ".join(bad))
        return u"%d b\u00f6l\u00fcm y\u00fcklendi" % ok

    def _do_import(self, path):
        log = []
        try:
            data = self._read_file(path)
            if data.get("format") != FILE_FORMAT:
                raise ValueError(u"Bu dosya Session Backup format\u0131nda de\u011fil.")
            site = self._deser_list(data.get("site_map"))
            hist = self._deser_list(data.get("history"))
            rep = self._deser_list(data.get("repeater"))
            intr = self._deser_list(data.get("intruder"))

            # 1) Site map
            self._status_async(u"Site map y\u00fckleniyor...")
            for e in site:
                try:
                    self._callbacks.addToSiteMap(StoredMessage(e["service"], e["request"], e["response"],
                                                               e["comment"], e["highlight"]))
                except Exception:
                    pass

            # 2) HTTP history (ayarlardan once: match & replace kurallari kayitlari degistirmesin)
            hist_msg = u"0"
            if hist:
                failed = []
                try:
                    ok, failed = self._import_history(hist)
                    hist_msg = u"%d / %d" % (ok, len(hist))
                except Exception as ex:
                    traceback.print_exc()
                    hist_msg = u"AKTARILAMADI (%s)" % ex
                    failed = hist
                if failed and not site:
                    for e in failed:
                        try:
                            self._callbacks.addToSiteMap(StoredMessage(e["service"], e["request"], e["response"],
                                                                       e["comment"], e["highlight"]))
                        except Exception:
                            pass
                    log(u"Aktar\u0131lamayan %d History kayd\u0131 Site map'e eklendi." % len(failed))

            # 3) Scope ve Proxy ayarlari
            settings_msg = self._import_settings(data.get("settings"), log.append)

            # 4) Repeater ve Intruder sekmeleri
            rep = [e for e in rep if e["request"] is not None and len(e["request"]) > 0]
            intr = [e for e in intr if e["request"] is not None and len(e["request"]) > 0]
            for i, e in enumerate(rep):
                svc = e["service"]
                self._callbacks.sendToRepeater(svc.getHost(), svc.getPort(),
                                               svc.getProtocol().lower() == "https",
                                               e["request"], e["caption"] or u"Imp #%d" % (i + 1))
            for e in intr:
                svc = e["service"]
                https = svc.getProtocol().lower() == "https"
                if e["offsets"]:
                    lst = ArrayList()
                    for s0, s1 in e["offsets"]:
                        lst.add(array([int(s0), int(s1)], 'i'))
                    self._callbacks.sendToIntruder(svc.getHost(), svc.getPort(), https, e["request"], lst)
                else:
                    self._callbacks.sendToIntruder(svc.getHost(), svc.getPort(), https, e["request"])

            msg = (u"Import tamam.\n\nRepeater sekmesi: %d\nIntruder sekmesi: %d\nHTTP history: %s\n"
                   u"Site map: %d\nScope / Proxy ayarlar\u0131: %s"
                   % (len(rep), len(intr), hist_msg, len(site), settings_msg))
            if log:
                msg += u"\n\nNotlar:\n- " + u"\n- ".join(log[:15])
            self._done(msg)
        except Exception as ex:
            traceback.print_exc()
            self._done(u"Import hatas\u0131: %s" % ex, error=True)


    def processProxyMessage(self, messageIsRequest, message):
        cur = self._replay_cur
        if cur is None:
            return
        try:
            info = message.getMessageInfo()
            if info.getHttpService().getHost() != cur["host"]:
                return
            message.setInterceptAction(IInterceptedProxyMessage.ACTION_DONT_INTERCEPT)
            if not messageIsRequest:
                if cur.get("comment"):
                    info.setComment(cur["comment"])
                if cur.get("highlight"):
                    info.setHighlight(cur["highlight"])
        except Exception:
            traceback.print_exc()

    def _describe(self, c, mark=""):
        try:
            d = mark + cls_name(c)
            if isinstance(c, Container) and c.getLayout() is not None:
                d += " layout=" + cls_name(c.getLayout()).split(".")[-1]
                d += " kids=%d" % c.getComponentCount()
            d += " vis=%s show=%s %dx%d@%d,%d" % (c.isVisible(), c.isShowing(), c.getWidth(),
                                                 c.getHeight(), c.getX(), c.getY())
            if isinstance(c, JTabbedPane):
                d += " TABS=%s" % [safe_ascii(tab_title(c, i)) for i in range(min(c.getTabCount(), 20))]
            if isinstance(c, (JLabel, AbstractButton)):
                t = c.getText()
                if t:
                    d += ' text="%s"' % safe_ascii(t[:40])
            return d
        except Exception as ex:
            return "?? %s" % safe_ascii(unicode(ex))

    def _write_ui_dump(self, src):
        """Arayuz yapisini dosyaya yazar (istek/yanit icerigi yazilmaz)."""
        lines = ["Session Backup UI dump", "Burp: %s" % " ".join(self._callbacks.getBurpVersion()), "",
                 "== Sag tiklanan bilesenden yukari zincir =="]
        chain = []
        c = src
        while c is not None:
            chain.append(c)
            c = c.getParent()
        for c in chain:
            lines.append("  " + self._describe(c))
        lines.append("")
        lines.append("== Agac (* = zincirdeki bilesen) ==")
        root = chain[-1] if chain else None
        count = [0]

        def walk(c, depth):
            if count[0] > 12000 or depth > 40:
                return
            count[0] += 1
            mark = "*" if any(c.equals(x) for x in chain) else " "
            lines.append("  " * depth + self._describe(c, mark))
            if isinstance(c, JTextComponent):
                return   # metin icerigi yazilmaz
            if isinstance(c, Container):
                for ch in c.getComponents():
                    walk(ch, depth + 1)
        if root is not None:
            walk(root, 0)
        path = File(System.getProperty("user.home"), "session_backup_ui_dump.txt").getAbsolutePath()
        f = open(path, "w")
        try:
            f.write("\n".join(lines))
        finally:
            f.close()
        print("[Session Backup] UI dump yazildi: %s" % path)
        return path

    def _read_file(self, path):
        try:
            f = gzip.open(path, "rb")
            try:
                raw = f.read()
            finally:
                f.close()
        except IOError:
            f = open(path, "rb")
            try:
                raw = f.read()
            finally:
                f.close()
        return json.loads(raw)

    def _deser_list(self, items):
        out = []
        for d in items or []:
            try:
                req = b64d(d.get("request"))
                if req is None:
                    continue
                out.append({
                    "service": self._helpers.buildHttpService(d["host"], int(d["port"]), d["protocol"]),
                    "request": req, "response": b64d(d.get("response")),
                    "comment": d.get("comment"), "highlight": d.get("highlight"),
                    "caption": d.get("caption"), "offsets": d.get("offsets") or []})
            except Exception:
                traceback.print_exc()
        return out

    def _config(self, *paths):
        try:
            return json.loads(self._callbacks.saveConfigAsJson(array(list(paths), String)))
        except Exception as ex:
            print("[Session Backup] config okunamadi %s: %s" % (paths, safe_ascii(unicode(ex))))
            return {}

    def _port_open(self, host, port):
        sock = Socket()
        try:
            sock.connect(InetSocketAddress(host, port), 1500)
            return True
        except Exception:
            return False
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def _proxy_listener(self):
        for cfg in (self._config("proxy.request_listeners"), self._config("proxy"), self._config()):
            lists = find_all(cfg, "request_listeners", [])
            for lst in lists:
                for l in (lst if isinstance(lst, list) else []):
                    if not isinstance(l, dict) or l.get("running") is False or l.get("redirect_to_host"):
                        continue
                    port = None
                    for k in ("listener_port", "port", "bind_port"):
                        if l.get(k):
                            port = int(l[k])
                            break
                    if not port:
                        continue
                    addr = "127.0.0.1"
                    if "specific" in unicode(l.get("listen_mode", "")) and l.get("listen_specific_address"):
                        addr = l["listen_specific_address"]
                    if self._port_open(addr, port):
                        return addr, port
                    print("[Session Backup] listener %s:%d ayarda var ama baglanilamadi" % (addr, port))
            if lists:
                print("[Session Backup] listener ayari: %s" % safe_ascii(json.dumps(lists)[:1500]))
        if self._port_open("127.0.0.1", 8080):
            return "127.0.0.1", 8080
        # Son care: kullaniciya sor
        ans = [None]

        def ask():
            ans[0] = JOptionPane.showInputDialog(
                self._panel, u"Burp Proxy listener adresini bulamad\u0131m.\nProxy \u2192 Proxy settings'teki adresi yaz:",
                u"127.0.0.1:8080")
        ui_wait(ask)
        if ans[0]:
            try:
                h, pt = unicode(ans[0]).strip().rsplit(u":", 1)
                if self._port_open(h, int(pt)):
                    return h, int(pt)
            except Exception:
                pass
        return None

    def _enable_upstream(self, port):
        cfg = self._config(UP_PATH)
        path = find_path(cfg, "upstream_proxy")
        if path is None:
            cfg = self._config()
            path = find_path(cfg, "upstream_proxy")
        if path is None:
            print("[Session Backup] upstream_proxy ayari bulunamadi. Ust anahtarlar: %s" % safe_ascii(list(cfg.keys())))
            raise RuntimeError(u"Burp'\u00fcn upstream proxy ayar\u0131 bulunamad\u0131.")
        orig_val = get_at(cfg, path)["upstream_proxy"]
        restore = json.dumps(nest(path, "upstream_proxy", orig_val))

        base = {"enabled": True, "destination_host": "*", "proxy_host": "127.0.0.1", "proxy_port": port}
        cands = []
        servers = orig_val.get("servers") if isinstance(orig_val, dict) else None
        if servers:
            t = dict(servers[0])
            for k in list(t.keys()):
                kl = k.lower()
                if "user" in kl or "pass" in kl or "domain" in kl and k != "destination_host":
                    t.pop(k, None)
                elif "auth" in kl:
                    t[k] = "none"
            t.update(base)
            cands.append(t)
        cands += [dict(base, auth_type="none"), dict(base, authentication_type="none"), dict(base)]

        for srv in cands:
            up = dict(orig_val) if isinstance(orig_val, dict) else {}
            up["servers"] = [srv]
            if "use_user_options" in up:
                up["use_user_options"] = False
            try:
                self._callbacks.loadConfigFromJson(json.dumps(nest(path, "upstream_proxy", up)))
            except Exception as ex:
                print("[Session Backup] upstream denemesi reddedildi: %s" % safe_ascii(unicode(ex)))
                continue
            now = get_at(self._config(), path) if path else {}
            if contains_port(now.get("upstream_proxy", {}), port):
                return restore
        try:
            self._callbacks.loadConfigFromJson(restore)
        except Exception:
            pass
        print("[Session Backup] upstream ayari: %s" % safe_ascii(json.dumps(orig_val)[:1500]))
        raise RuntimeError(u"Upstream proxy ayar\u0131 uygulanamad\u0131.")

    def _replay_one(self, item, listener, server):
        svc = item["service"]
        host, port = svc.getHost(), svc.getPort()
        https = svc.getProtocol().lower() == "https"
        req = to_http11(item["request"])
        resp = to_http11(item["response"]) if item["response"] is not None else NO_RESPONSE
        method, path = request_line(req)
        cur = {"method": method, "path": path, "response": resp, "served": False,
               "host": host, "comment": item.get("comment"), "highlight": item.get("highlight")}
        server.current = cur
        self._replay_cur = cur
        sock = Socket()
        try:
            sock.connect(InetSocketAddress(listener[0], listener[1]), 5000)
            sock.setSoTimeout(15000)
            conn = sock
            if https:
                hp = u"%s:%d" % (host, port)
                o = sock.getOutputStream()
                o.write(to_bytes(u"CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (hp, hp)))
                o.flush()
                h = read_head(sock.getInputStream())
                if h is None or u" 200" not in parse_head(h)[0]:
                    return False
                conn = self._client_ctx.getSocketFactory().createSocket(sock, host, port, True)
                conn.setSoTimeout(15000)
                conn.startHandshake()
                data = req
            else:
                data = make_absolute(req, host, port)
            out = conn.getOutputStream()
            inp = BufferedInputStream(conn.getInputStream())
            out.write(data)
            out.flush()
            rh = read_head(inp)
            if rh is not None:
                f, hd = parse_head(rh)
                try:
                    st = int(f.split(u" ")[1])
                except Exception:
                    st = 0
                conn.setSoTimeout(3000)
                read_body(inp, hd, ByteArrayOutputStream(), True, st, method)
            return cur["served"]
        finally:
            server.current = None
            self._replay_cur = None
            try:
                sock.close()
            except Exception:
                pass

    def _import_history(self, hist):
        listener = self._proxy_listener()
        if not listener:
            raise RuntimeError(u"\u00c7al\u0131\u015fan bir Proxy listener bulunamad\u0131 (Proxy \u2192 Proxy settings).")
        server = ReplayServer()
        orig = None
        try:
            orig = self._enable_upstream(server.port)
            canary = {
                "service": self._helpers.buildHttpService("session-backup-check.invalid", 80, "http"),
                "request": to_bytes(u"GET /session-backup-check HTTP/1.1\r\n"
                                    u"Host: session-backup-check.invalid\r\n\r\n"),
                "response": simple_response(200, u"OK", u"ok\n"),
                "comment": u"Session Backup ba\u011flant\u0131 testi", "highlight": "gray"}
            if not self._replay_one(canary, listener, server):
                raise RuntimeError(u"Y\u00f6nlendirme do\u011frulanamad\u0131, g\u00fcvenlik i\u00e7in History import iptal edildi. "
                                   u"Ger\u00e7ek sunuculara istek g\u00f6nderilmedi.")
            ok, fail = 0, []
            for i, it in enumerate(hist):
                try:
                    r = self._replay_one(it, listener, server)
                except Exception as ex:
                    print("[Session Backup] kayit %d: %s" % (i + 1, ex))
                    r = False
                if r:
                    ok += 1
                else:
                    fail.append(it)
                if (i + 1) % 20 == 0 or i + 1 == len(hist):
                    self._status_async(u"HTTP History aktar\u0131l\u0131yor: %d / %d" % (i + 1, len(hist)))
            return ok, fail
        finally:
            self._replay_cur = None
            if orig is not None:
                try:
                    self._callbacks.loadConfigFromJson(orig)
                except Exception:
                    traceback.print_exc()
            server.stop()


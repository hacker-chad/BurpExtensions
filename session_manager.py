# -*- coding: utf-8 -*-
#
# Burp Suite - Session Manager (Jython / Legacy Extender API)
#
# Right click on any request:
#   Extensions > Session Manager > Store Session   -> save Cookie / Authorization (etc.) under App + Label
#   Extensions > Session Manager > Set Session > X -> replace those headers in the selected request
#
# Sessions are listed (and editable) in the "Session Manager" tab and persist across Burp restarts.

from burp import IBurpExtender, ITab, IContextMenuFactory

from javax.swing import (JPanel, JTable, JScrollPane, JButton, JMenuItem, JMenu, JComboBox,
                         JLabel, JOptionPane, JTextArea, JSplitPane, JTextField,
                         ListSelectionModel, SwingUtilities, DefaultComboBoxModel, BorderFactory)
from javax.swing.table import AbstractTableModel
from java.awt import BorderLayout, FlowLayout, GridBagLayout, GridBagConstraints, Insets, Dimension, Font
from java.util import ArrayList

import json
import time
import threading

EXT_NAME = "Session Manager"
SETTING_SESSIONS = "session_manager.sessions"
SETTING_TRACKED = "session_manager.tracked_headers"
DEFAULT_TRACKED = "Cookie, Authorization"


# ----------------------------------------------------------------------------- helpers

def parse_cookie_string(s):
    pairs = []
    for part in (s or "").split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
        else:
            k, v = part, ""
        pairs.append([k.strip(), v.strip()])
    return pairs


def merge_set_cookies(cookie_str, set_cookie_values):
    """Apply Set-Cookie values on top of an existing Cookie header value."""
    pairs = parse_cookie_string(cookie_str)
    for sc in set_cookie_values:
        first = sc.split(";", 1)[0].strip()
        if "=" not in first:
            continue
        name, value = first.split("=", 1)
        name, value = name.strip(), value.strip()
        attrs = sc.lower().replace(" ", "")
        removed = "max-age=0" in attrs or "expires=thu,01jan1970" in attrs
        existing = [p for p in pairs if p[0] == name]
        if removed:
            pairs = [p for p in pairs if p[0] != name]
        elif existing:
            existing[0][1] = value
        else:
            pairs.append([name, value])
    return "; ".join("%s=%s" % (k, v) for k, v in pairs)


def headers_to_text(headers):
    return "\n".join("%s: %s" % (k, v) for k, v in headers)


def text_to_headers(text):
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        out.append([k.strip(), v.strip()])
    return out


# ----------------------------------------------------------------------------- table model

class SessionTableModel(AbstractTableModel):
    COLS = ["Application", "Label", "Session", "Updated"]

    def __init__(self, ext):
        self._ext = ext

    def getRowCount(self):
        return len(self._ext.sessions)

    def getColumnCount(self):
        return len(self.COLS)

    def getColumnName(self, col):
        return self.COLS[col]

    def isCellEditable(self, row, col):
        return False

    def getValueAt(self, row, col):
        try:
            s = self._ext.sessions[row]
        except IndexError:
            return ""
        if col == 0:
            return s["app"]
        if col == 1:
            return s["label"]
        if col == 2:
            return " | ".join("%s: %s" % (k, v) for k, v in s["headers"])
        if col == 3:
            return s.get("updated", "")
        return ""


# ----------------------------------------------------------------------------- extension

class BurpExtender(IBurpExtender, ITab, IContextMenuFactory):

    # ---------------------------------------------------------------- setup
    def registerExtenderCallbacks(self, callbacks):
        self._cb = callbacks
        self._helpers = callbacks.getHelpers()
        self._lock = threading.RLock()
        callbacks.setExtensionName(EXT_NAME)

        self.sessions = []
        self.tracked = DEFAULT_TRACKED
        self._load()

        self._build_ui()
        callbacks.addSuiteTab(self)
        callbacks.registerContextMenuFactory(self)
        callbacks.printOutput("%s loaded. %d session(s) restored." % (EXT_NAME, len(self.sessions)))

    def getTabCaption(self):
        return EXT_NAME

    def getUiComponent(self):
        return self._panel

    # ---------------------------------------------------------------- persistence
    def _load(self):
        try:
            raw = self._cb.loadExtensionSetting(SETTING_SESSIONS)
            if raw:
                self.sessions = json.loads(raw)
            t = self._cb.loadExtensionSetting(SETTING_TRACKED)
            if t:
                self.tracked = t
        except Exception as e:
            self._cb.printError("Load error: %s" % e)
            self.sessions = []

    def _save(self):
        with self._lock:
            self._cb.saveExtensionSetting(SETTING_SESSIONS, json.dumps(self.sessions))
            self._cb.saveExtensionSetting(SETTING_TRACKED, self.tracked)
        SwingUtilities.invokeLater(lambda: self._model.fireTableDataChanged())

    def _tracked_names(self):
        return [h.strip() for h in self.tracked.split(",") if h.strip()]

    def _find(self, app, label):
        for s in self.sessions:
            if s["app"] == app and s["label"] == label:
                return s
        return None

    def _apps(self):
        seen = []
        for s in self.sessions:
            if s["app"] not in seen:
                seen.append(s["app"])
        return seen

    def _labels_for(self, app):
        return [s["label"] for s in self.sessions if s["app"] == app]

    def _upsert(self, app, label, headers):
        with self._lock:
            s = self._find(app, label)
            if s is None:
                s = {"app": app, "label": label}
                self.sessions.append(s)
            s["headers"] = headers
            s["updated"] = time.strftime("%Y-%m-%d %H:%M:%S")
        self._save()

    # ---------------------------------------------------------------- UI (tab)
    def _build_ui(self):
        self._panel = JPanel(BorderLayout())

        # top bar: tracked headers
        top = JPanel(FlowLayout(FlowLayout.LEFT))
        top.add(JLabel("Tracked headers (comma separated):"))
        self._trackedField = JTextField(self.tracked, 40)
        top.add(self._trackedField)
        top.add(JButton("Save", actionPerformed=self._on_save_tracked))

        # table
        self._model = SessionTableModel(self)
        self._table = JTable(self._model)
        self._table.setAutoCreateRowSorter(True)
        self._table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION)
        self._table.getSelectionModel().addListSelectionListener(self._on_select)
        cm = self._table.getColumnModel()
        cm.getColumn(0).setPreferredWidth(180)
        cm.getColumn(1).setPreferredWidth(140)
        cm.getColumn(2).setPreferredWidth(600)
        cm.getColumn(3).setPreferredWidth(140)

        # detail editor
        bottom = JPanel(BorderLayout())
        bottom.setBorder(BorderFactory.createTitledBorder("Selected session (one header per line: Name: value)"))
        self._detail = JTextArea(6, 80)
        self._detail.setFont(Font("Monospaced", Font.PLAIN, 12))
        self._detail.setLineWrap(True)
        bottom.add(JScrollPane(self._detail), BorderLayout.CENTER)
        btns = JPanel(FlowLayout(FlowLayout.LEFT))
        btns.add(JButton("Save changes", actionPerformed=self._on_save_detail))
        btns.add(JButton("Delete selected", actionPerformed=self._on_delete))
        btns.add(JButton("Delete all", actionPerformed=self._on_delete_all))
        bottom.add(btns, BorderLayout.SOUTH)

        split = JSplitPane(JSplitPane.VERTICAL_SPLIT, JScrollPane(self._table), bottom)
        split.setResizeWeight(0.7)

        self._panel.add(top, BorderLayout.NORTH)
        self._panel.add(split, BorderLayout.CENTER)

    def _selected_session(self):
        row = self._table.getSelectedRow()
        if row < 0:
            return None
        idx = self._table.convertRowIndexToModel(row)
        if idx < len(self.sessions):
            return self.sessions[idx]
        return None

    def _on_select(self, event):
        if event.getValueIsAdjusting():
            return
        s = self._selected_session()
        self._detail.setText(headers_to_text(s["headers"]) if s else "")

    def _on_save_tracked(self, event):
        self.tracked = self._trackedField.getText().strip() or DEFAULT_TRACKED
        self._save()

    def _on_save_detail(self, event):
        s = self._selected_session()
        if s is None:
            return
        self._upsert(s["app"], s["label"], text_to_headers(self._detail.getText()))

    def _on_delete(self, event):
        s = self._selected_session()
        if s is None:
            return
        with self._lock:
            self.sessions.remove(s)
        self._detail.setText("")
        self._save()

    def _on_delete_all(self, event):
        if JOptionPane.showConfirmDialog(self._panel, "Delete ALL saved sessions?", EXT_NAME,
                                         JOptionPane.YES_NO_OPTION) == JOptionPane.YES_OPTION:
            with self._lock:
                self.sessions = []
            self._detail.setText("")
            self._save()

    # ---------------------------------------------------------------- context menu
    def createMenuItems(self, invocation):
        msgs = invocation.getSelectedMessages()
        if not msgs:
            return None

        host = None
        try:
            host = msgs[0].getHttpService().getHost()
        except Exception:
            pass

        items = ArrayList()
        items.add(JMenuItem("Store Session", actionPerformed=lambda e: self._store_session(invocation)))

        setMenu = JMenu("Set Session")
        if not self.sessions:
            empty = JMenuItem("(no saved sessions)")
            empty.setEnabled(False)
            setMenu.add(empty)
        else:
            # sessions of the current app first, other apps in sub-menus
            for s in self.sessions:
                if s["app"] == host:
                    setMenu.add(JMenuItem(s["label"],
                                          actionPerformed=lambda e, s=s: self._set_session(invocation, s)))
            others = [a for a in self._apps() if a != host]
            if others:
                if setMenu.getItemCount() > 0:
                    setMenu.addSeparator()
                for app in others:
                    sub = JMenu(app)
                    for s in self.sessions:
                        if s["app"] == app:
                            sub.add(JMenuItem(s["label"],
                                              actionPerformed=lambda e, s=s: self._set_session(invocation, s)))
                    setMenu.add(sub)
        items.add(setMenu)
        return items

    # ---------------------------------------------------------------- store
    def _extract(self, msg):
        """Collect tracked headers from the request (+ Set-Cookie from the response)."""
        tracked = self._tracked_names()
        tracked_lower = [t.lower() for t in tracked]
        found = {}
        order = []

        req = msg.getRequest()
        if req is not None:
            for h in list(self._helpers.analyzeRequest(req).getHeaders())[1:]:
                if ":" not in h:
                    continue
                name, value = h.split(":", 1)
                key = name.strip().lower()
                if key in tracked_lower:
                    canonical = tracked[tracked_lower.index(key)]
                    value = value.strip()
                    if canonical in found:
                        sep = "; " if key == "cookie" else ", "
                        found[canonical] = found[canonical] + sep + value
                    else:
                        found[canonical] = value
                        order.append(canonical)

        merged_note = ""
        resp = msg.getResponse()
        if resp is not None and "cookie" in tracked_lower:
            set_cookies = []
            for h in list(self._helpers.analyzeResponse(resp).getHeaders())[1:]:
                if h.lower().startswith("set-cookie:"):
                    set_cookies.append(h.split(":", 1)[1].strip())
            if set_cookies:
                cname = tracked[tracked_lower.index("cookie")]
                found[cname] = merge_set_cookies(found.get(cname, ""), set_cookies)
                if cname not in order:
                    order.append(cname)
                merged_note = "%d Set-Cookie value(s) from the response were merged." % len(set_cookies)

        return [[k, found[k]] for k in order], merged_note

    def _store_session(self, invocation):
        msg = invocation.getSelectedMessages()[0]
        host = msg.getHttpService().getHost()
        headers, note = self._extract(msg)
        parent = self._parent(invocation)

        if not headers:
            JOptionPane.showMessageDialog(parent,
                                          "No tracked headers (%s) found in this message.\n"
                                          "You can type them manually in the next dialog." % self.tracked,
                                          EXT_NAME, JOptionPane.WARNING_MESSAGE)

        panel = JPanel(GridBagLayout())
        c = GridBagConstraints()
        c.insets = Insets(4, 4, 4, 4)
        c.anchor = GridBagConstraints.WEST
        c.fill = GridBagConstraints.HORIZONTAL

        appModel = DefaultComboBoxModel()
        apps = self._apps()
        if host not in apps:
            appModel.addElement(host)
        for a in apps:
            appModel.addElement(a)
        appCombo = JComboBox(appModel)
        appCombo.setEditable(True)
        appCombo.setSelectedItem(host)

        labelCombo = JComboBox(DefaultComboBoxModel())
        labelCombo.setEditable(True)

        def refresh_labels(event=None):
            app = unicode(appCombo.getEditor().getItem() or "").strip()
            current = labelCombo.getEditor().getItem()
            m = DefaultComboBoxModel()
            for l in self._labels_for(app):
                m.addElement(l)
            labelCombo.setModel(m)
            labelCombo.getEditor().setItem(current if current else "")

        appCombo.addActionListener(refresh_labels)
        refresh_labels()
        labelCombo.getEditor().setItem("")

        preview = JTextArea(headers_to_text(headers), 8, 60)
        preview.setFont(Font("Monospaced", Font.PLAIN, 12))
        preview.setLineWrap(True)
        sp = JScrollPane(preview)
        sp.setPreferredSize(Dimension(600, 160))

        rows = [("Application:", appCombo),
                ("Label (pick existing to update):", labelCombo)]
        for i, (txt, comp) in enumerate(rows):
            c.gridx, c.gridy, c.weightx = 0, i, 0
            panel.add(JLabel(txt), c)
            c.gridx, c.weightx = 1, 1
            panel.add(comp, c)

        c.gridx, c.gridy, c.gridwidth, c.weightx = 0, 2, 2, 1
        panel.add(JLabel("Session headers (editable):" + ("   [" + note + "]" if note else "")), c)
        c.gridy = 3
        c.fill = GridBagConstraints.BOTH
        c.weighty = 1
        panel.add(sp, c)

        res = JOptionPane.showConfirmDialog(parent, panel, EXT_NAME + " - Store Session",
                                            JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE)
        if res != JOptionPane.OK_OPTION:
            return

        app = unicode(appCombo.getEditor().getItem() or "").strip()
        label = unicode(labelCombo.getEditor().getItem() or "").strip()
        final_headers = text_to_headers(preview.getText())
        if not app or not label:
            JOptionPane.showMessageDialog(parent, "Application and Label are required.", EXT_NAME,
                                          JOptionPane.ERROR_MESSAGE)
            return
        if not final_headers:
            JOptionPane.showMessageDialog(parent, "Nothing to save (no headers).", EXT_NAME,
                                          JOptionPane.ERROR_MESSAGE)
            return

        existed = self._find(app, label) is not None
        self._upsert(app, label, final_headers)
        self._cb.printOutput("%s session [%s] %s" % ("Updated" if existed else "Stored", app, label))

    # ---------------------------------------------------------------- set
    def _apply(self, req, session_headers):
        info = self._helpers.analyzeRequest(req)
        headers = list(info.getHeaders())
        body = req[info.getBodyOffset():]

        wanted = {}
        order = []
        for k, v in session_headers:
            wanted[k.lower()] = (k, v)
            order.append(k.lower())

        out = [headers[0]]
        done = set()
        for h in headers[1:]:
            key = h.split(":", 1)[0].strip().lower() if ":" in h else None
            if key in wanted:
                if key not in done:          # replace in place, drop duplicates
                    out.append("%s: %s" % wanted[key])
                    done.add(key)
                continue
            out.append(h)
        for key in order:                   # add headers missing from the request
            if key not in done:
                out.append("%s: %s" % wanted[key])
                done.add(key)

        return self._helpers.buildHttpMessage(ArrayList(out), body)

    def _set_session(self, invocation, session):
        parent = self._parent(invocation)
        changed, sent = 0, 0
        for msg in invocation.getSelectedMessages():
            req = msg.getRequest()
            if req is None:
                continue
            new_req = self._apply(req, session["headers"])
            try:
                msg.setRequest(new_req)       # works in Repeater / Intruder / editable editors
                changed += 1
            except Exception:
                # read-only context (Proxy history, Site map...): open modified copy in Repeater
                svc = msg.getHttpService()
                self._cb.sendToRepeater(svc.getHost(), svc.getPort(),
                                        svc.getProtocol().lower() == "https",
                                        new_req, session["label"])
                sent += 1

        self._cb.printOutput("Set session [%s] %s -> %d replaced, %d sent to Repeater"
                             % (session["app"], session["label"], changed, sent))
        if sent:
            JOptionPane.showMessageDialog(parent,
                                          "This view is read-only, so %d request(s) were sent to Repeater "
                                          "with session '%s'." % (sent, session["label"]),
                                          EXT_NAME, JOptionPane.INFORMATION_MESSAGE)

    # ---------------------------------------------------------------- misc
    def _parent(self, invocation):
        try:
            return invocation.getInputEvent().getComponent()
        except Exception:
            return self._panel

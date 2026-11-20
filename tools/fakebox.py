# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
"""A firewall's few places in a temporary directory, for the tests of the plugin's scripts.

The scripts' modules are imported from src/ and every path of common.py is pointed into the directory: config.xml,
Suricata's rule directories, its log and eve.json, the plugin's state. What only a firewall has is answered by
Box.run, which takes common.run's place: configctl's actions (ids reload, ids status, ids query rules, ids query
alerts, xgs status), sysctl and ifconfig, each call written down. A reload can make the stand-in Suricata write to
its log, as Suricata does after the signal.
"""

import json
import os
import sys
import tempfile
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'filetypes')
sys.path.insert(0, SCRIPTS)
import common                                                            # noqa: E402

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


def done():
    print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
    return 1 if failures else 0


def config(enabled=True, types=None, ids=None, interfaces=None, extra=''):
    """config.xml as OPNsense writes it, with the plugin's settings, the Intrusion Detection's and the interfaces."""
    ids = dict({'enabled': '1', 'mode': 'netmap', 'interfaces': 'lan'}, **(ids or {}))
    interfaces = interfaces or {'lan': ('LAN', 'igc1'), 'wan': ('WAN', 'igc0')}
    rows = ''
    for i, (name, value) in enumerate((types or {}).items()):
        action, magic, ext = value
        rows += ('<type uuid="00000000-0000-4000-8000-%012d"><name>%s</name><action>%s</action><magic>%s</magic>'
                 '<extension>%s</extension></type>' % (i, name, action, magic, ext))
    ifs = ''.join('<%s><descr>%s</descr><if>%s</if><enable>1</enable></%s>' % (k, escape(d), dev, k)
                  for k, (d, dev) in interfaces.items())
    general = ''.join('<%s>%s</%s>' % (k, v, k) for k, v in ids.items())
    return ('<?xml version="1.0"?>\n<opnsense><interfaces>%s</interfaces><OPNsense>'
            '<FileTypes version="1.0.0"><general><enabled>%s</enabled></general><types>%s</types></FileTypes>'
            '<IDS version="1.1.2"><general>%s</general></IDS>%s</OPNsense></opnsense>\n'
            % (ifs, '1' if enabled else '0', rows, general, extra))


class Box:
    """A temporary root and the stand-ins. answers: {('ids', 'status'): text, ...}; reload_log: what the stand-in
    Suricata writes to its log at a reload (None: nothing)."""

    def __init__(self):
        self.tmp = tempfile.mkdtemp(prefix='ft-test-')
        t = self.tmp
        self.paths = {
            'CONFIG': os.path.join(t, 'conf', 'config.xml'),
            'RULES_DIR': os.path.join(t, 'suricata', 'rules'),
            'RULES': os.path.join(t, 'suricata', 'rules', common.FILENAME),
            'INSTALLED': os.path.join(t, 'suricata', 'opnsense.rules', common.FILENAME),
            'INSTALLED_LIST': os.path.join(t, 'suricata', 'installed_rules.yaml'),
            'SURICATA_LOG': os.path.join(t, 'log', 'latest.log'),
            'EVE': os.path.join(t, 'log', 'eve.json'),
            'STATE': os.path.join(t, 'db', 'os-filetypes'),
            'XGS_STATUS': os.path.join(t, 'xgs', 'status.py'),
        }
        for key, path in self.paths.items():
            setattr(common, key, path)
        for key in ('RULES_DIR',):
            os.makedirs(self.paths[key], exist_ok=True)
        os.makedirs(os.path.dirname(self.paths['INSTALLED']), exist_ok=True)
        os.makedirs(os.path.dirname(self.paths['SURICATA_LOG']), exist_ok=True)
        os.makedirs(os.path.dirname(self.paths['CONFIG']), exist_ok=True)
        self.calls = []
        self.answers = {('ids', 'status'): 'suricata is running as pid 4242.', ('ids', 'reload'): 'OK'}
        self.reload_log = ['<Notice> -- rule reload starting', '<Notice> -- rule reload complete']
        self.install_on_reload = True
        self.sysctl = {'dev.netmap.buf_size': '2048'}
        self.mtu = {}
        common.run = self.run

    # --- the files -------------------------------------------------------------------------------------------

    def write(self, key_or_path, text):
        path = self.paths.get(key_or_path, key_or_path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(text)

    def read(self, key_or_path):
        try:
            with open(self.paths.get(key_or_path, key_or_path), encoding='utf-8') as handle:
                return handle.read()
        except OSError:
            return None

    def exists(self, key):
        return os.path.exists(self.paths[key])

    def remove(self, key):
        try:
            os.remove(self.paths[key])
        except OSError:
            pass

    def log(self, *lines):
        with open(self.paths['SURICATA_LOG'], 'a', encoding='utf-8') as handle:
            for line in lines:
                handle.write('2026-11-20T10:00:00 fw suricata[4242]: [100] %s\n' % line)

    # --- what only a firewall has ----------------------------------------------------------------------------

    def run(self, argv, timeout, stdin=None):
        self.calls.append(list(argv))
        if argv[0] == common.CONFIGCTL:
            args = tuple(argv[1:])
            if args == ('ids', 'reload'):
                if self.install_on_reload:
                    self.install()
                if self.reload_log:
                    self.log(*self.reload_log)
            for key, answer in self.answers.items():
                if args[:len(key)] == key:
                    if answer is None:
                        return None, 'took more than %d s' % timeout
                    return 0, (answer if isinstance(answer, str) else json.dumps(answer)) + '\n'
            return 0, 'Action not found\n'
        if argv[0] == '/sbin/sysctl':
            value = self.sysctl.get(argv[-1])
            return (0, value + '\n') if value is not None else (1, '')
        if argv[0] == '/sbin/ifconfig':
            mtu = self.mtu.get(argv[-1])
            return (0, '%s: flags=8843<UP> metric 0 mtu %d\n' % (argv[-1], mtu)) if mtu else (1, '')
        return None, 'not here: %s' % argv[0]

    def install(self):
        """What installRules.py does with this plugin's file: copied (or its copy removed), named in the list."""
        text = self.read('RULES')
        if text is None:
            self.remove('INSTALLED')
            self.write('INSTALLED_LIST', '%YAML 1.1\n---\nrule-files:\n')
        else:
            self.write('INSTALLED', text)
            self.write('INSTALLED_LIST', '%YAML 1.1\n---\nrule-files:\n - ' + common.FILENAME + '\n')

    def asked(self):
        """The configctl actions asked, as words."""
        return [' '.join(c[1:]) for c in self.calls if c[0] == common.CONFIGCTL]

    def forget(self):
        self.calls = []

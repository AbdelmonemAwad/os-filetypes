# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
"""What make_rules.py, status.py and matches.py share: where things are, config.xml read as OPNsense reads it,
the plugin's settings and the Intrusion Detection's, the types of types.json checked, configd asked, Suricata's
log read since a point, and the plugin's state kept.

Nothing here prints or exits: each script does, with one JSON answer and exit 0. A path is a module value so that
the tests can point it into a temporary directory.
"""

import json
import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET

try:
    import fcntl
except ImportError:             # not a firewall: the tests run anywhere
    fcntl = None
try:
    import syslog
except ImportError:
    syslog = None

HERE = os.path.dirname(os.path.abspath(__file__))
TYPES = os.path.join(HERE, 'types.json')
CONFIG = '/conf/config.xml'
# OPNsense's rule source directory (core 26.7.9, scripts/suricata/lib/__init__.py): installRules.py copies
# every *.rules file in it into opnsense.rules/, names it in installed_rules.yaml, and indexes it for the
# Rules tab; a rules update removes only the files of rulesets it knows.
RULES_DIR = '/usr/local/etc/suricata/rules'
FILENAME = 'os-filetypes.rules'
RULES = os.path.join(RULES_DIR, FILENAME)
INSTALLED = '/usr/local/etc/suricata/opnsense.rules/' + FILENAME
INSTALLED_LIST = '/usr/local/etc/suricata/installed_rules.yaml'
# Suricata's own log, as OPNsense keeps it (Services: Intrusion Detection: Log File): the day's file and this
# name for it; and its events, where the alerts are
SURICATA_LOG = '/var/log/suricata/latest.log'
EVE = '/var/log/suricata/eve.json'
STATE = '/var/db/os-filetypes'
CONFIGCTL = '/usr/local/sbin/configctl'
# os-xgs-npu's status script: where it is, os-xgs-npu is installed (place-menu.sh looks at its menu file)
XGS_STATUS = '/usr/local/opnsense/scripts/xgs/status.py'
TAG = 'filetypes'

ACTIONS = ('allow', 'log', 'block')
# what each action writes: allow writes no rule
RULE_ACTION = {'log': 'alert', 'block': 'drop'}
# Suricata's capture modes that make it an IPS (OPNsense 26.7's IDS model, general.mode: pcap is IDS); general.ips
# is older OPNsense's, read as os-xgs-npu and os-blocklists read it
IPS_MODES = ('netmap', 'divert')

# what may go into a rule unescaped (Suricata 8.0.8, rules/meta.rst: ; \ and " are escaped in a msg) and what
# OPNsense's rule cache reads back whole (core 26.7.9, lib/rulecache.py, list_rules(): the options split at ;)
SAFE_TEXT = re.compile(r'^[A-Za-z0-9 +.,()/:-]{1,80}$')
SAFE_EXT = re.compile(r'^[a-z0-9]{1,10}$')
SAFE_ID = re.compile(r'^[a-z]{2,20}$')


def log(message):
    if syslog is None:
        return
    syslog.openlog(TAG, syslog.LOG_PID, syslog.LOG_DAEMON)
    syslog.syslog(syslog.LOG_NOTICE, message)


# --- config.xml ----------------------------------------------------------------------------------------------

def read_config(path=None):
    """config.xml's root, read as OPNsense's own reader reads it (Config::loadFromStream): under a shared lock,
    and when what was read does not parse - a writer was at it - once more after waiting for the writer. Opened
    read-only; nothing of this plugin writes it."""
    with open(path or CONFIG, 'rb') as handle:
        failure = None
        for wait in (False, True):
            locked = False
            if fcntl is not None:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_SH | (0 if wait else fcntl.LOCK_NB))
                    locked = True
                except OSError:
                    pass
            try:
                handle.seek(0)
                data = handle.read()
            finally:
                if locked:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            try:
                return ET.fromstring(data)
            except ET.ParseError as exc:
                failure = exc
        raise failure


def text(node, path, default=''):
    value = node.findtext(path) if node is not None else None
    return default if value is None else value.strip()


def settings(root, catalogue):
    """The plugin's settings as config.xml holds them, read by element name as the model writes them:
    {'enabled', 'types': {id: {'action', 'magic', 'extension'}}} - every type of the catalogue, a type with no
    row taking the model's defaults (allow, both kinds of match), a row of a type the catalogue does not have
    left out, and of two rows for one type the first (the model refuses the second)."""
    base = root.find('OPNsense/FileTypes') if root is not None else None
    out = {'enabled': text(base, 'general/enabled', '0') == '1', 'types': {}}
    rows = {}
    for row in (base.findall('types/type') if base is not None else []):
        name = text(row, 'name')
        if name and name not in rows:
            rows[name] = row
    for kind in catalogue['types']:
        row = rows.get(kind['id'])
        action = text(row, 'action', 'allow')
        out['types'][kind['id']] = {
            'action': action if action in ACTIONS else 'allow',
            'magic': text(row, 'magic', '1') != '0',
            'extension': text(row, 'extension', '1') != '0',
        }
    return out


def ids_settings(root):
    """The Intrusion Detection as Services: Intrusion Detection sets it: {'enabled', 'mode' ('ids' or 'ips'),
    'capture' (pcap, netmap or divert), 'interfaces': [{'key', 'name', 'device'}]}."""
    ids = root.find('OPNsense/IDS/general') if root is not None else None
    capture = text(ids, 'mode', 'pcap') or 'pcap'
    ips = capture in IPS_MODES or text(ids, 'ips', '0') == '1'
    interfaces = []
    for key in [k.strip() for k in text(ids, 'interfaces').split(',') if k.strip()]:
        interfaces.append({'key': key, 'name': text(root, 'interfaces/%s/descr' % key) or key.upper(),
                           'device': text(root, 'interfaces/%s/if' % key)})
    return {'enabled': text(ids, 'enabled', '0') == '1', 'mode': 'ips' if ips else 'ids',
            'capture': capture, 'interfaces': interfaces}


# --- types.json ------------------------------------------------------------------------------------------------

def load_types(path=None):
    """types.json, checked: every type an id, a name and a note; each text libmagic names it by, each extension and
    each signature id of the form a rule takes whole; every sid once, inside the plugin's block of 1000. A file
    that does not pass raises ValueError, and no rule is written from it."""
    with open(path or TYPES, encoding='utf-8') as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or not isinstance(data.get('types'), list) or not data['types']:
        raise ValueError('types.json has no types')
    first, last = data.get('first'), data.get('last')
    if not isinstance(first, int) or not isinstance(last, int) or first % 1000 or last != first + 999:
        raise ValueError('types.json: first and last are not a block of 1000')
    if data.get('protocol') != 'http':
        raise ValueError('types.json: the protocol is not http')
    seen_ids, seen_sids = set(), set()
    for kind in data['types']:
        if not isinstance(kind, dict) or not SAFE_ID.match(str(kind.get('id', ''))) or kind['id'] in seen_ids:
            raise ValueError('types.json: a type without an id of its own')
        seen_ids.add(kind['id'])
        for key in ('name', 'note'):
            if not isinstance(kind.get(key), str) or not kind[key].strip():
                raise ValueError('types.json: %s has no %s' % (kind['id'], key))
        if not SAFE_TEXT.match(kind['name']):
            raise ValueError('types.json: the name of %s cannot go into a rule' % kind['id'])
        if not isinstance(kind.get('magic'), list) or not isinstance(kind.get('extensions'), list) or \
                not kind['extensions']:
            raise ValueError('types.json: %s has no extensions' % kind['id'])
        for entry in kind['magic'] + kind['extensions']:
            sid = entry.get('sid') if isinstance(entry, dict) else None
            if not isinstance(sid, int) or not first <= sid <= last or sid in seen_sids:
                raise ValueError('types.json: %s has a signature id outside the block or taken twice' % kind['id'])
            seen_sids.add(sid)
        for entry in kind['magic']:
            if not SAFE_TEXT.match(str(entry.get('text', ''))):
                raise ValueError('types.json: a text of %s cannot go into a rule' % kind['id'])
        for entry in kind['extensions']:
            if not SAFE_EXT.match(str(entry.get('ext', ''))):
                raise ValueError('types.json: an extension of %s cannot go into a rule' % kind['id'])
    return data


def by_sid(catalogue):
    """{sid: (type id, 'content' or 'extension', the text or the extension)} for every rule the catalogue has."""
    out = {}
    for kind in catalogue['types']:
        for entry in kind['magic']:
            out[entry['sid']] = (kind['id'], 'content', entry['text'])
        for entry in kind['extensions']:
            out[entry['sid']] = (kind['id'], 'extension', entry['ext'])
    return out


# --- the rules file --------------------------------------------------------------------------------------------

RULE = re.compile(r'^(#?)\s*(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)\s.*\bsid:\s*(\d+)\s*;')


def rules_in(path):
    """{sid: action} of a rules file - a rule commented out as 'off' - or None where there is no such file."""
    try:
        with open(path, encoding='utf-8', errors='replace') as handle:
            lines = handle.read().splitlines()
    except OSError:
        return None
    out = {}
    for line in lines:
        m = RULE.match(line.strip())
        if m:
            out[int(m.group(3))] = 'off' if m.group(1) else m.group(2)
    return out


# --- configd and the system ------------------------------------------------------------------------------------

def run(argv, timeout, stdin=None):
    """(exit status, standard output); (None, why) where it could not run or did not end in time."""
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, input=stdin,
                              errors='replace')
    except subprocess.TimeoutExpired:
        return None, 'took more than %d s' % timeout
    except (OSError, subprocess.SubprocessError) as exc:
        return None, str(exc)
    return done.returncode, done.stdout


def configctl(args, timeout):
    """configd asked through configctl, as a shell would ask it: (its answer stripped, or None, why)."""
    status, out = run([CONFIGCTL] + list(args), timeout)
    if status is None:
        return None, out
    return out.strip(), None


def configctl_json(args, timeout):
    """A configd answer that is JSON: (a dict, None) or (None, why). Not every answer is the object the action
    promises: an empty list, an empty answer or an error text come too (the pilots' lab, 2026-11-20), and each is
    taken as no answer."""
    out, why = configctl(args, timeout)
    if out is None:
        return None, why
    try:
        data = json.loads(out)
    except ValueError:
        return None, 'not JSON: %s' % out[:120]
    if not isinstance(data, dict):
        return None, 'not an object: %s' % out[:120]
    return data, None


def suricata_running(timeout=10):
    """True or False as `configctl ids status` says it ("suricata is running as pid N." or "suricata is not
    running."), None where it says neither."""
    out, _ = configctl(['ids', 'status'], timeout)
    if out is None:
        return None
    if 'is not running' in out:
        return False
    if 'is running' in out:
        return True
    return None


# --- Suricata's log since a point ------------------------------------------------------------------------------

def log_mark(path=None):
    """Where Suricata's log ends now: (its inode, its size), or None where it cannot be read."""
    try:
        info = os.stat(path or SURICATA_LOG)
    except OSError:
        return None
    return (info.st_ino, info.st_size)


def log_since(mark, path=None, most=1048576):
    """What Suricata's log gained since the mark: the same file from where it stood, or - another file there now,
    the day's log begun, or one emptied - the new one from its start. None where it cannot be read."""
    path = path or SURICATA_LOG
    try:
        info = os.stat(path)
        with open(path, 'rb') as handle:
            start = 0
            if mark is not None and mark[0] == info.st_ino and info.st_size >= mark[1]:
                start = mark[1]
            handle.seek(max(start, info.st_size - most))
            return handle.read().decode('utf-8', 'replace')
    except OSError:
        return None


def log_tail(path=None, size=65536):
    """The end of Suricata's log, or None."""
    path = path or SURICATA_LOG
    try:
        with open(path, 'rb') as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - size))
            return handle.read().decode('utf-8', 'replace')
    except OSError:
        return None


def message_of(line):
    """A line of Suricata's log as it says it: what follows its level ("<Error> -- "), without the stamp."""
    m = re.search(r'<(?:Error|Warning|Notice|Info|Config|Perf)>\s*(?:--\s*)?(.*)$', line)
    return (m.group(1) if m else line).strip()[:300]


# --- the plugin's state ----------------------------------------------------------------------------------------

def state(name):
    return os.path.join(STATE, name)


def read_json(name):
    try:
        with open(state(name), encoding='utf-8') as handle:
            found = json.load(handle)
    except (OSError, ValueError):
        return None
    return found if isinstance(found, dict) else None


def write_json(name, data):
    """Written whole or not at all: a new file beside the old, then renamed over it."""
    os.makedirs(STATE, mode=0o750, exist_ok=True)
    path = state(name)
    temporary = '%s.%d.new' % (path, os.getpid())
    with open(temporary, 'w', encoding='utf-8') as handle:
        json.dump(data, handle, sort_keys=True)
        handle.write('\n')
    os.chmod(temporary, 0o640)
    os.replace(temporary, path)


class Lock:
    """One Apply at a time: an Apply and the removal write the rules file and reload the rules under it, so two
    never cross. Whoever comes second waits for the first to end."""

    def __init__(self, name='lock'):
        self.name = name

    def __enter__(self):
        os.makedirs(STATE, mode=0o750, exist_ok=True)
        self.handle = open(state(self.name), 'a')
        if fcntl is not None:
            fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        if fcntl is not None:
            fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
        self.handle.close()


def now():
    return int(time.time())

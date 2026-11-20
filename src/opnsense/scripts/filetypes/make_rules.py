#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
"""The rules of the File Types page: each type logged or blocked written as Suricata rules into the Intrusion
Detection's rule directory, and the Intrusion Detection's rules reloaded so that they act.

    make_rules.py            the page's Apply: the rules the settings make written, or the file taken out when
                             they make none; reloaded where the file changed
    make_rules.py --remove   the plugin's removal: the file taken out, and the Intrusion Detection's installed
                             copy of it with it
    make_rules.py --print    the rules the settings make, written nowhere

WHERE (phase 0, settled point 1): /usr/local/etc/suricata/rules/os-filetypes.rules, OPNsense's rule source
directory, then `configctl ids reload` - installRules.py, which copies every *.rules file there into opnsense.rules/
with the owner's changes per rule and the Intrusion Detection's policies applied, names it in installed_rules.yaml
and indexes it for the Rules tab, then Suricata's rules swapped live by its USR2 signal, without a restart. A
rules update leaves the file: it removes only rulesets it knows. Measured on both lab appliances (2026-11-19): the
file named in installed_rules.yaml, its rules loaded, no error.

WHAT (settled points 2 to 4): for each type set to Log an alert rule, to Block a drop rule, one for each text
libmagic names the type by (filemagic, where By content is on) and one for each extension (fileext, where By
extension is on), with the signature ids types.json gives - in the form the lab measured:

    alert http any any -> any any (msg:"FILETYPES PDF documents: content PDF document"; filemagic:"PDF document"; sid:1717501; rev:1;)

Allow writes no rule. Off, or every type Allow: no file. A drop is a drop only in IPS mode; in IDS mode Suricata
listens, and it is the page that says Block is logged only there.

THE RELOAD is asked where the file changed, where the installed rules do not carry it as they should (the file
there and no copy installed, or the reverse), and where the last Apply's reload did not end with the rules in
Suricata - otherwise nothing is reloaded, so an Apply that changes nothing does not make Suricata load its rules
again. Where the Intrusion Detection is off nothing is reloaded at an Apply: its own Apply, when it is turned on,
installs every rules file there, this one with them. The removal reloads
wherever this file or its installed copy was there, so nothing of the plugin is left in what Suricata loads.
configctl returns once installRules.py has run and the signal is sent: Suricata loads the rules after it. So where
Suricata runs, its log is read a second at a time, LOADED_WAIT seconds at most, for its "rule reload complete"
line, and for every rule of this file it refused ("error parsing signature ... os-filetypes.rules") - the answer
says which, or that it was still loading. The log is OPNsense's own day files (common.log_files()), never the
latest.log link; where OPNsense keeps no log (System: Settings: Logging, local logging off), the reload is not
followed, and configd's OK is taken for its end.

Never fails its caller: one JSON answer, exit 0. The last Apply's answer is kept in /var/db/os-filetypes/apply.json
for the page. One Apply at a time (common.Lock).
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common                                                            # noqa: E402

# The page's Apply waits 120 s for configd: the reload, Suricata's state (10 s) and the wait stay inside it together.
RELOAD_TIMEOUT = 70     # seconds `configctl ids reload` may take: installRules.py goes through every rule installed
LOADED_WAIT = 30        # seconds Suricata's own reload is waited for after the signal, looked for a second at a time

HEADER = (
    '# The File Types page\'s rules (os-filetypes), written by /usr/local/opnsense/scripts/filetypes/make_rules.py\n'
    '# at each Apply of the page: a change made here is lost at the next one. Services: Intrusion Detection lists\n'
    '# them under Rules, and its policies and its changes to a rule apply to them as to any other.\n'
    '# Signature ids %d to %d are this plugin\'s.\n'
)


def build(conf, catalogue):
    """The rules the settings make, in the catalogue's order: [{'sid', 'action', 'keyword', 'value', 'type', 'line'}]."""
    rules = []
    if not conf['enabled']:
        return rules
    protocol = catalogue['protocol']
    for kind in catalogue['types']:
        chosen = conf['types'][kind['id']]
        action = common.RULE_ACTION.get(chosen['action'])
        if action is None:
            continue
        found = []
        if chosen['magic']:
            found += [(e['sid'], 'filemagic', e['text'], 'content %s' % e['text'], e.get('rev', 1)) for e in kind['magic']]
        if chosen['extension']:
            found += [(e['sid'], 'fileext', e['ext'], 'extension .%s' % e['ext'], e.get('rev', 1)) for e in kind['extensions']]
        for sid, keyword, value, what, rev in found:
            msg = 'FILETYPES %s: %s' % (kind['name'], what)
            rules.append({'sid': sid, 'action': action, 'keyword': keyword, 'value': value, 'type': kind['id'],
                          'line': '%s %s any any -> any any (msg:"%s"; %s:"%s"; sid:%d; rev:%d;)'
                                  % (action, protocol, msg, keyword, value, sid, rev)})
    return rules


def text_of(rules, catalogue):
    if not rules:
        return None
    return HEADER % (catalogue['first'], catalogue['last']) + ''.join(r['line'] + '\n' for r in rules)


def current(path=None):
    try:
        with open(path or common.RULES, encoding='utf-8') as handle:
            return handle.read()
    except OSError:
        return None


def write(content, path=None):
    """The rules file made to hold content - taken out for None. True where it changed. Written beside itself under
    a name installRules.py does not take (it reads *.rules) and renamed over the old, so no reader meets half a
    file."""
    path = path or common.RULES
    if content == current(path):
        return False
    if content is None:
        try:
            os.unlink(path)
        except FileNotFoundError:
            return False
        return True
    temporary = os.path.join(os.path.dirname(path), '.%s.%d.new' % (os.path.basename(path), os.getpid()))
    with open(temporary, 'w', encoding='utf-8', newline='\n') as handle:
        handle.write(content)
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)
    return True


def installed():
    """How the Intrusion Detection's installed rules carry this file: (its copy in opnsense.rules/ is there, its name
    is in installed_rules.yaml) - both as installRules.py leaves a file it installed, neither for one it did not."""
    try:
        with open(common.INSTALLED_LIST, encoding='utf-8', errors='replace') as handle:
            listed = any(line.strip().lstrip('- ').strip() == common.FILENAME for line in handle)
    except OSError:
        listed = False
    return os.path.exists(common.INSTALLED), listed


def matches_install(content):
    """Whether what is installed is what the file asks: copied and listed where there are rules, neither where none."""
    copy, listed = installed()
    return (copy and listed) if content is not None else not (copy or listed)


def reloaded(text):
    """What Suricata's log after a reload's mark says of it: (state, [what it said of each rule of this file it
    refused]) - complete for a "rule reload complete" after a "rule reload starting", failed for a reload that kept
    the rules it had and none complete since, loading for one begun and not ended, pending for none begun."""
    state, refused, begun = 'pending', [], False
    for kind, what in common.events(text):
        if kind == 'reload':
            state, refused, begun = 'loading', [], True
        elif kind == 'refused' and begun:
            refused.append(what[:300])
        elif kind == 'reloaded' and begun:
            return 'complete', refused
        elif kind == 'failed' and begun:
            state, begun = 'failed', False
    return state, refused


def loaded(mark, wait=None, sleep=None):
    """Suricata's log read after the mark, once and then once a second, wait seconds at most - a count of looks, not
    a clock, so the wait ends whatever the clock does: {'state': 'complete', 'failed', 'loading', 'pending' or
    'unknown', 'refused': [what Suricata said of each rule of this file it refused], 'seconds'}. Unknown where the
    log cannot be read, or where no file of it is there at the end: syslog-ng writes none (System: Settings:
    Logging, local logging off), and the reload is not followed."""
    wait = int(LOADED_WAIT if wait is None else wait)
    sleep = sleep or time.sleep
    started = time.monotonic()
    state, refused = 'pending', []
    for look in range(wait + 1):
        gained = common.log_after(mark)
        if gained is None:
            state, refused = 'unknown', []
            break
        state, refused = reloaded(gained)
        if state in ('complete', 'failed'):
            break
        if look < wait:
            sleep(1)
    if state in ('pending', 'loading') and not common.log_files():
        state = 'unknown'
    return {'state': state, 'refused': refused, 'seconds': int(round(time.monotonic() - started))}


def settled(reload):
    """Whether the last Apply's reload, where it asked one, ended with the rules in Suricata: configd's OK and
    Suricata's "rule reload complete" - or configd's OK alone where Suricata's log is not kept, so its end cannot be
    seen. One that did not - Suricata not running, still loading, configd's error - is asked again at the next
    Apply, the file unchanged or not."""
    if not isinstance(reload, dict) or not reload.get('asked'):
        return True
    state = (reload.get('loaded') or {}).get('state')
    return reload.get('answer') == 'OK' and state in ('complete', 'unknown')


def reload_ids(why, wait=None, kept=True):
    """`configctl ids reload`, and where Suricata runs its own reload waited for in its log - where the log is kept
    (common.log_kept()): {'asked': True, 'why', 'answer', 'running', 'loaded'}."""
    mark = common.log_mark() if kept else None
    answer, problem = common.configctl(['ids', 'reload'], RELOAD_TIMEOUT)
    out = {'asked': True, 'why': why, 'answer': answer if answer is not None else problem}
    out['running'] = common.suricata_running()
    if out['running']:
        out['loaded'] = loaded(mark, wait) if mark is not None else {'state': 'unknown', 'refused': [], 'seconds': 0}
    return out


def apply(argv):
    catalogue = common.load_types()
    root = common.read_config()
    conf = common.settings(root, catalogue)
    ids = common.ids_settings(root)
    rules = build(conf, catalogue)
    content = text_of(rules, catalogue)
    answer = {'status': 'ok', 'enabled': conf['enabled'], 'rules': len(rules), 'file': content is not None,
              'types': {r['type']: conf['types'][r['type']]['action'] for r in rules},
              'ids': {'enabled': ids['enabled'], 'mode': ids['mode']}}
    if '--print' in argv:
        answer['text'] = content or ''
        return answer
    with common.Lock():
        last = common.read_json('apply.json') or {}
        answer['changed'] = write(content)
        why = None
        if ids['enabled']:
            if answer['changed']:
                why = 'changed'
            elif not matches_install(content):
                why = 'not installed'
            elif content is not None and not settled(last.get('reload')):
                why = 'again'
        if why:
            answer['reload'] = reload_ids(why, kept=common.log_kept(root))
        else:
            answer['reload'] = {'asked': False, 'why': 'unchanged' if ids['enabled'] else 'ids off'}
        answer['at'] = common.now()
        common.write_json('apply.json', answer)
    if answer['changed']:
        common.log('rules written: %d (%s)%s' % (
            len(rules), ', '.join('%s %s' % (k, v) for k, v in sorted(answer['types'].items())) or 'none',
            '' if ids['enabled'] else '; the Intrusion Detection is off, so they act once it is on'))
    return answer


def remove():
    with common.Lock():
        there = current() is not None or any(installed())
        changed = write(None)
        answer = {'status': 'ok', 'removed': changed}
        kept = True
        try:
            kept = common.log_kept(common.read_config())
        except (OSError, SyntaxError):          # SyntaxError: ElementTree's ParseError
            pass
        answer['reload'] = reload_ids('removed', kept=kept) if there else {'asked': False, 'why': 'nothing installed'}
    if there:
        common.log('rules taken out: File Types is being removed')
    return answer


def main(argv):
    try:
        answer = remove() if '--remove' in argv else apply(argv)
    except Exception as exc:         # never fail the caller: configd, the page, the removal
        answer = {'status': 'failed', 'error': '%s: %s' % (type(exc).__name__, exc)}
        common.log('stopped: %s' % answer['error'])
    print(json.dumps(answer, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

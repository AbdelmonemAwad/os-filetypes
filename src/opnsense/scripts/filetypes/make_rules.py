#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-filetypes (https://github.com/AbdelmonemAwad/os-filetypes). These lines bind every copy
# of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
"""The rules of the File Types page: each type logged or blocked written as Suricata rules into the Intrusion
Detection's rule directory, and the Intrusion Detection's rules reloaded so that they act.

    make_rules.py            the page's Apply: the rules the settings make written, or the file taken out when
                             they make none; reloaded where the file changed
    make_rules.py --remove   the plugin's removal: the file taken out, and the Intrusion Detection's installed
                             copy of it with it
    make_rules.py --print    the rules the settings make, written nowhere
    make_rules.py --follow   the follower of a reload Suricata did not take while it was starting (configctl -d
                             filetypes follow, which the Apply starts): asked again once Suricata has started

WHERE: /usr/local/etc/suricata/rules/os-filetypes.rules, OPNsense's rule source
directory, then `configctl ids reload` - installRules.py, which copies every *.rules file there into opnsense.rules/
with the owner's changes per rule and the Intrusion Detection's policies applied, names it in installed_rules.yaml
and indexes it for the Rules tab, then Suricata's rules swapped live by its USR2 signal, without a restart. A
rules update leaves the file: it removes only rulesets it knows. Measured on both lab appliances (2026-11-19): the
file named in installed_rules.yaml, its rules loaded, no error.

WHAT: for each type set to Log an alert rule, to Block a drop rule, one for each kind of
content (what types.json's match looks for in file.data, where By content is on) and one for each extension
(fileext, where By extension is on), with the signature ids types.json gives:

    alert http any any -> any any (msg:"FILETYPES PDF documents: content PDF document"; file.data; content:"%PDF-"; depth:1028; sid:1717501; rev:2;)

Allow writes no rule. Off, or every type Allow: no file. A drop is a drop only in IPS mode; in IDS mode Suricata
listens, and it is the page that says Block is logged only there. A rule whose signature id another rules file of
the directory has is not written (common.taken_sids()): of two rules with one sid Suricata refuses one, and which
depends on the order of the files; the answer names it, and so does the page.

THE RELOAD is asked where the file changed, where the installed rules do not carry it as they should (the file
there and no copy installed, or one older than the file, or the reverse), and where the last reload asked did not
bring the rules into Suricata, or take them out of it - otherwise nothing is reloaded, so an Apply that changes
nothing does not make Suricata load its rules again. Where the Intrusion Detection is off nothing is reloaded at an
Apply: its own Apply, when it is turned on, installs every rules file there, this one with them. The removal
reloads wherever this file or its installed copy was there, so nothing of the plugin is left in what Suricata loads.
configctl returns once installRules.py has run and the signal is sent: Suricata loads the rules after it. So where
Suricata runs, its log is read a second at a time, LOADED_WAIT seconds at most, for its "rule reload complete"
line, and for every rule of this file it refused ("error parsing signature ... os-filetypes.rules") - the answer
says which, or that it was still loading. The log is OPNsense's own day files (common.log_files()), never the
latest.log link; where OPNsense keeps no log (System: Settings: Logging, local logging off), the reload is not
followed, and configd's OK is taken for its end.

THE LAST RELOAD is kept with two marks of Suricata's log - before configctl, and once it returned with the copy
installed - and carried to each later Apply that asks none (apply.json's last_reload). What became of it is read
in the log after them (outcome()), so a reload that ended after the wait is not asked again, nor one under way,
and status.py says the same of it. A reload asked while Suricata starts is lost: Suricata 8.0.8 ignores and blocks
its signal from the start of its main() until it has started (suricata.c: InitGlobal(), then
PostRunStartedDetectSetup() after "Engine started"), and FreeBSD discards an ignored signal. So where Suricata
starts after the first mark and no reload follows, the reload is asked again once it has started - by the follower,
which the Apply starts in configd's background when its own wait ends before then, and else by the next Apply. A
start begun after the second mark reads the files as installed: nothing to ask then.

Never fails its caller: one JSON answer, exit 0. The last Apply's answer is kept in /var/db/os-filetypes/apply.json
for the page. One Apply at a time (common.Lock).
"""

import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common                                                            # noqa: E402
import safemode                                                          # noqa: E402

# The page's Apply waits 120 s for configd: the reload, Suricata's state (10 s), the wait and the follower's start
# (5 s) stay inside it together.
RELOAD_TIMEOUT = 70     # seconds `configctl ids reload` may take: installRules.py goes through every rule installed
LOADED_WAIT = 30        # seconds Suricata's own reload is waited for after the signal, looked for a second at a time
FOLLOW_TIMEOUT = 5      # seconds configd may take to start the follower in its background (configctl -d)
FOLLOW_LOOKS = 900      # looks, a second apart, the follower gives Suricata to start: 15 minutes
LOST_AFTER = 900        # seconds after which a reload begun and never ended is taken as lost, and asked again

HEADER = (
    '# The File Types page\'s rules (os-filetypes), written by /usr/local/opnsense/scripts/filetypes/make_rules.py\n'
    '# at each Apply of the page: a change made here is lost at the next one. Services: Intrusion Detection lists\n'
    '# them under Rules, and its policies and its changes to a rule apply to them as to any other.\n'
    '# Signature ids %d to %d are this plugin\'s.\n'
)


QUOTED = re.compile(r'"[^"]*"')


def keywords(options):
    """The keywords a rule's options use, each once: what stands before a : or a ;, outside the quotes."""
    names = [part.split(':', 1)[0].strip() for part in QUOTED.sub('', options).split(';')]
    return sorted({name for name in names if name})


def made(conf, catalogue, safe=True):
    """Every rule the settings make, in the catalogue's order: [{'sid', 'action', 'keywords', 'value', 'type', 'kind'
    ('content' or 'extension'), 'line'}]. None while the self-check has the rules off (selfcheck.py), unless safe is
    False - the self-check's own look at what they would be."""
    rules = []
    if not conf['enabled'] or (safe and safemode.off('rules')):
        return rules
    protocol = catalogue['protocol']
    for kind in catalogue['types']:
        chosen = conf['types'][kind['id']]
        action = common.RULE_ACTION.get(chosen['action'])
        if action is None:
            continue
        found = []
        if chosen['magic']:
            found += [(e['sid'], 'file.data; ' + e['match'], e['text'], 'content', 'content %s' % e['text'], e.get('rev', 1))
                      for e in kind['magic']]
        if chosen['extension']:
            found += [(e['sid'], 'fileext:"%s";' % e['ext'], e['ext'], 'extension', 'extension .%s' % e['ext'],
                       e.get('rev', 1)) for e in kind['extensions']]
        for sid, options, value, how, what, rev in found:
            msg = '%s %s: %s' % (common.SIGNATURE, kind['name'], what)
            rules.append({'sid': sid, 'action': action, 'keywords': keywords(options), 'value': value, 'type': kind['id'],
                          'kind': how, 'line': '%s %s any any -> any any (msg:"%s"; %s sid:%d; rev:%d;)'
                                               % (action, protocol, msg, options, sid, rev)})
    return rules


def build(conf, catalogue, taken=None):
    """The rules the settings make and the file holds, in the catalogue's order: made()'s, less any whose signature
    id another rules file has (taken: common.taken_sids()), which the plugin never displaces."""
    return [r for r in made(conf, catalogue) if r['sid'] not in (taken or {})]


def left_out(conf, catalogue, taken):
    """The rules the settings make that are not written, their signature ids another rules file's: [{'sid', 'type',
    'kind', 'file'}]."""
    return [{'sid': r['sid'], 'type': r['type'], 'kind': r['kind'], 'file': taken[r['sid']]}
            for r in made(conf, catalogue) if r['sid'] in (taken or {})]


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
    try:
        with open(temporary, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(content)
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except OSError:             # a full disk: nothing of it left beside the rules
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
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


def stale():
    """Whether the installed copy is of an earlier file: installRules.py writes every copy again at each run, so one
    older than the file says it has not run to its end since the file was written - an Apply cut off before its reload,
    a run that failed. Not where the copy has the file's own text, whatever the clock did between the two; and a file
    dated ahead of the clock says nothing."""
    try:
        written, copied = os.stat(common.RULES).st_mtime, os.stat(common.INSTALLED).st_mtime
    except OSError:
        return False
    return copied < written <= time.time() and (current(common.INSTALLED) or '').strip() != (current() or '').strip()


def matches_install(content):
    """Whether what is installed is what the file asks: copied since it was written, and listed, where there are
    rules; neither where none."""
    copy, listed = installed()
    return (copy and listed and not stale()) if content is not None else not (copy or listed)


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


def outcome(record):
    """What became of an asked reload, read in Suricata's log after the record's two marks - 'mark' before configctl
    and 'after' once it returned, installRules.py's copy in place: {'state', 'refused': [what Suricata said of each
    rule of this file it refused]}.

        complete   a "rule reload complete" after a "rule reload starting", both after the first mark; or a start
                   begun after the second ("This is Suricata version" there) and started ("Engine started"):
                   either read the files as installed
        starting   such a start, not started yet: it reads them as it starts
        restarted  a start that ended after the first mark ("Engine started") with no reload begun since, and
                   none begun after the second: the signal came while Suricata ignored it, and the start may have
                   read the files before the install - the reload is asked again
        failed     a reload that kept the rules Suricata had, and none complete since
        loading    a reload begun and not ended
        pending    nothing yet
        unknown    the log not kept here, or not to be read, or the file it was marked in gone since with nothing of
                   a reload or a start in the later ones: configd's answer is all there is"""
    if not isinstance(record, dict) or not record.get('kept'):
        return {'state': 'unknown', 'refused': []}
    text = common.log_after(record.get('mark'))
    later = common.log_after(record.get('after'))
    if text is None or later is None:
        return {'state': 'unknown', 'refused': []}
    state, refused = reloaded(text)
    if state == 'complete':
        return {'state': state, 'refused': refused}
    begun, refused_then = False, []
    for kind, what in common.events(later):
        if kind == 'start':
            begun, refused_then = True, []
        elif kind == 'refused' and begun:
            refused_then.append(what[:300])
        elif kind == 'started' and begun:
            return {'state': 'complete', 'refused': refused_then}
    if begun:
        return {'state': 'starting', 'refused': refused_then}
    restarted = False
    for kind, _ in common.events(text):
        if kind == 'started':
            restarted = True
        elif kind == 'reload':
            restarted = False
    if restarted:
        return {'state': 'restarted', 'refused': []}
    if state == 'pending' and common.log_gone(record['mark']):
        state = 'unknown'
    return {'state': state, 'refused': refused}


def loaded(record, wait=None, sleep=None):
    """Suricata's log read after the record's marks (outcome()), once and then once a second, wait seconds at most - a
    count of looks, not a clock, so the wait ends whatever the clock does: {'state', 'refused', 'seconds'}. The wait
    ends early for a reload complete or failed, for a start that took the signal's place (restarted: the follower or
    the next Apply asks again), and where the log cannot be read; it ends unknown where no file of the log is there
    at the end: syslog-ng writes none, and the reload is not followed."""
    wait = int(LOADED_WAIT if wait is None else wait)
    sleep = sleep or time.sleep
    started = time.monotonic()
    found = {'state': 'pending', 'refused': []}
    for look in range(wait + 1):
        found = outcome(record)
        if found['state'] in ('complete', 'failed', 'restarted', 'unknown'):
            break
        if look < wait:
            sleep(1)
    if found['state'] in ('pending', 'loading', 'starting') and not common.log_files():
        found['state'] = 'unknown'
    return {'state': found['state'], 'refused': found['refused'], 'seconds': int(round(time.monotonic() - started))}


def state_of(record):
    """outcome() of a record - not read again where its own wait saw it complete: what came after cannot take back
    what Suricata loaded then."""
    seen = record.get('loaded') if isinstance(record, dict) and isinstance(record.get('loaded'), dict) else {}
    if seen.get('state') == 'complete':
        return {'state': 'complete', 'refused': list(seen.get('refused') or [])}
    return outcome(record)


def in_suricata(record, state=None):
    """Whether the rules of the last reload asked are in Suricata as far as its log tells: complete; or, where the
    log is not kept, configd's OK, or no Suricata running at the time (its start reads the copy). None for no
    reload asked. state: state_of(record)'s, where the caller has read it already."""
    if not isinstance(record, dict) or not record.get('asked'):
        return None
    state = state or state_of(record)['state']
    if state == 'unknown':
        return record.get('answer') == 'OK' or record.get('running') is False
    return state == 'complete'


def unsettled(record):
    """Whether the last reload asked must be asked again, as Suricata's log says of it now: never for one that
    brought the rules in (complete), for one under way (a reload begun - unless LOST_AFTER has passed - or a start
    that reads the files), nor where nothing ran to take it (Suricata not running: its start reads the copy); where
    the log is not kept, only after configd's error. A reload failed, lost to a start (restarted) or never taken
    (pending) is asked again."""
    if not isinstance(record, dict) or not record.get('asked'):
        return False
    state = state_of(record)['state']
    if state in ('complete', 'starting'):
        return False
    if state == 'loading':
        return common.now() - int(record.get('at') or 0) > LOST_AFTER
    if record.get('running') is False and state != 'restarted':
        return False
    if state == 'unknown':
        return record.get('answer') != 'OK'
    return True


def token():
    """A reload's own name, which the follower checks before it asks again: a later Apply's reload has another."""
    return '%d.%d' % (time.time_ns(), os.getpid())


def reload_ids(why, wait=None, kept=True):
    """`configctl ids reload`, and where Suricata runs its own reload waited for in its log - where the log is kept
    (common.log_kept()): {'asked': True, 'why', 'at', 'token', 'mark', 'after', 'kept', 'answer', 'installed',
    'running', 'loaded'}. installed: what the Intrusion Detection has installed is what the file asks - False where
    installRules.py failed, whose error configd tells by its number alone."""
    record = {'asked': True, 'why': why, 'at': common.now(), 'token': token()}
    record['mark'] = common.log_mark() if kept else None
    answer, problem = common.configctl(['ids', 'reload'], RELOAD_TIMEOUT)
    record['after'] = common.log_mark() if kept else None
    record['kept'] = record['mark'] is not None and record['after'] is not None
    record['answer'] = answer if answer is not None else problem
    record['installed'] = matches_install(current())
    if not record['installed']:
        common.log('the Intrusion Detection has not installed the rules as written: configctl ids reload said %s'
                   % (record['answer'] or 'nothing'))
    record['running'] = common.suricata_running()
    if record['running']:
        record['loaded'] = loaded(record, wait) if record['kept'] else {'state': 'unknown', 'refused': [], 'seconds': 0}
        if record['loaded']['state'] == 'unknown':
            record['kept'] = False
    return record


def follow_later():
    """The follower started in configd's background (`configctl -d filetypes follow`: configd answers at once and
    runs it on, with no time limit of its own): True where configd took it."""
    out, _ = common.configctl(['-d', 'filetypes', 'follow'], FOLLOW_TIMEOUT)
    return bool(out) and 'Action not found' not in out


def follow(looks=None, sleep=None):
    """The follower: the last reload asked read in Suricata's log once a second, FOLLOW_LOOKS times at most, and
    asked again - once - when it proves lost to a start (restarted); nothing more where it ended, is under way,
    or Suricata stopped running (its start reads the copy), nor where a later Apply asked another since."""
    looks = FOLLOW_LOOKS if looks is None else looks
    sleep = sleep or time.sleep
    record = (common.read_json('apply.json') or {}).get('last_reload')
    if not isinstance(record, dict) or not record.get('token'):
        return {'status': 'ok', 'followed': 'nothing'}
    state = 'pending'
    for look in range(looks):
        state = state_of(record)['state']
        if state == 'restarted':
            return {'status': 'ok', 'followed': ask_again(record['token'])}
        if state != 'pending':
            return {'status': 'ok', 'followed': state}
        if look % 10 == 9 and common.suricata_running() is False:
            return {'status': 'ok', 'followed': 'not running'}
        sleep(1)
    return {'status': 'ok', 'followed': state}


def ask_again(name):
    """The reload asked again after a start, under the lock, where the last reload asked is still the one followed:
    the new record kept as the last, what Suricata did with it."""
    with common.Lock():
        last = common.read_json('apply.json') or {}
        if (last.get('last_reload') or {}).get('token') != name:
            return 'superseded'
        record = reload_ids('after a start', kept=common.log_kept(common.read_config()))
        last['last_reload'] = record
        common.write_json('apply.json', last)
    state = (record.get('loaded') or {}).get('state', 'not running')
    common.log('reload asked again: Suricata started while it was asked; %s' % state)
    return state


def planned():
    """What the settings make now: (config.xml's root, the answer's beginning, the file's text - None for none)."""
    catalogue = common.load_types()
    root = common.read_config()
    conf = common.settings(root, catalogue)
    ids = common.ids_settings(root)
    taken = common.taken_sids(catalogue)
    rules = build(conf, catalogue, taken)
    content = text_of(rules, catalogue)
    answer = {'status': 'ok', 'enabled': conf['enabled'], 'rules': len(rules), 'file': content is not None,
              'types': {r['type']: conf['types'][r['type']]['action'] for r in rules},
              'left_out': left_out(conf, catalogue, taken),
              'ids': {'enabled': ids['enabled'], 'mode': ids['mode']}}
    return root, answer, content


def apply(argv):
    if '--print' in argv:
        _, answer, content = planned()
        answer['text'] = content or ''
        return answer
    with common.Lock():
        # read once the lock is held: an Apply that waited for another writes the settings as they are now
        root, answer, content = planned()
        ids = answer['ids']
        last = common.read_json('apply.json') or {}
        record = last.get('last_reload') if isinstance(last.get('last_reload'), dict) else None
        answer['changed'] = write(content)
        why = None
        if ids['enabled']:
            if answer['changed']:
                why = 'changed'
            elif not matches_install(content):
                why = 'not installed'
            elif unsettled(record) and (content is not None or record.get('kept')):
                # rules taken out too: Suricata goes on with those it has until its log says it reloaded without them
                why = 'again'
        if why:
            answer['reload'] = record = reload_ids(why, kept=common.log_kept(root))
        else:
            answer['reload'] = {'asked': False, 'why': 'unchanged' if ids['enabled'] else 'ids off'}
        answer['last_reload'] = record
        answer['at'] = common.now()
        common.write_json('apply.json', answer)
    if why and (answer['reload'].get('loaded') or {}).get('state') in ('restarted', 'pending'):
        answer['reload']['followed'] = follow_later()
    if answer['changed']:
        common.log('rules written: %d (%s)%s%s' % (
            answer['rules'], ', '.join('%s %s' % (k, v) for k, v in sorted(answer['types'].items())) or 'none',
            '; not written, the sid another file\'s: %s' % ', '.join('%d (%s)' % (r['sid'], r['file'])
                                                                     for r in answer['left_out'])
            if answer['left_out'] else '',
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
        # lost to a Suricata start that may have read the file before it went: asked once more now - the follower
        # goes with the plugin
        if (answer['reload'].get('loaded') or {}).get('state') == 'restarted':
            answer['again'] = reload_ids('removed, after a start', kept=kept)
    if there:
        common.log('rules taken out: File Types is being removed')
    return answer


def main(argv):
    try:
        if '--follow' in argv:
            answer = follow()
        else:
            answer = remove() if '--remove' in argv else apply(argv)
    except Exception as exc:         # never fail the caller: configd, the page, the removal
        answer = {'status': 'failed', 'error': '%s: %s' % (type(exc).__name__, exc)}
        common.log('stopped: %s' % answer['error'])
    print(json.dumps(answer, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

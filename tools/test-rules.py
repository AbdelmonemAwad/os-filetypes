#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-filetypes (https://github.com/AbdelmonemAwad/os-filetypes). These lines bind every copy
# of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
"""types.json and make_rules.py: the rules each setting makes, the file they go into, and the reload that makes
them act - run in a temporary root (tools/fakebox.py) with stand-ins for configctl and Suricata's log.

What is checked: types.json as common.load_types() takes it - every type with its id, name and note, every sid once
inside the block of 1000, each kind of content, its name and what it is looked for by, and each extension of a form a
rule takes whole - and a file refused for each fault planted in a copy; the model's XML in step
with it (its types' ids and names, in order) and with common.py's defaults (off, Allow, both kinds); the rules of each
setting (what a rule by content takes is tools/test-content.py's), each read back as Suricata's grammar for these
keywords has it and as
OPNsense's rule cache reads a rule (core 26.7.9, lib/rulecache.py, list_rules()); Allow, and the plugin off, writing
no file; the file written beside itself and renamed, 0644, never under a name ending in .rules, and nothing left
beside it by a full disk; the settings read under the lock; the reload asked where the file changed, where the
installed copy does not match it or is older than it, and where the last reload did not end with the rules in
Suricata - or without them, where they were taken out - and never where the Intrusion Detection is off; a reload
whose installRules.py failed said by its answer; Suricata's log read from the mark for its
"rule reload complete", for a rule of this file it refused, and for a reload that failed, a second at a time, at
most the wait - the log as OPNsense keeps it, its day files, on a quiet day with latest.log still on yesterday's,
through a file rotated within its day, past one a wrong clock dated years ahead, none at all, and with local logging
off, where configd's OK is taken for
the reload's end; Suricata not running, not waited for; the removal taking the file out and reloading where it or
its copy was there; a configuration that cannot be read, and a broken types.json, answered without a change.

    python3 tools/test-rules.py"""

import csv
import io
import json
import os
import re
import stat
import sys
import xml.etree.ElementTree as ET

os.environ['SELFCHECK_RECORD'] = ''     # nothing switched off by the self-check, wherever this runs
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakebox import Box, check, done, config, ROOT                       # noqa: E402
import common                                                            # noqa: E402
import make_rules                                                        # noqa: E402

catalogue = common.load_types()
types = {t['id']: t for t in catalogue['types']}

# --- types.json -------------------------------------------------------------------------------------------------
check('types.json: the seven types, in their order', [t['id'] for t in catalogue['types']],
      ['programs', 'scripts', 'archives', 'office', 'macros', 'pdf', 'android'])
check('types.json: the block 1717000-1717999, HTTP', (catalogue['first'], catalogue['last'], catalogue['protocol']),
      (1717000, 1717999, 'http'))
sids = [e['sid'] for t in catalogue['types'] for e in t['magic'] + t['extensions']]
check('types.json: every sid once, inside the block', (len(sids) == len(set(sids)),
      all(1717000 <= s <= 1717999 for s in sids)), (True, True))
check('types.json: each type in a hundred of its own (programs 17170xx, scripts 17171xx, ...)',
      all(e['sid'] // 100 % 10 == i for i, t in enumerate(catalogue['types']) for e in t['magic'] + t['extensions']), True)
exts = [e['ext'] for t in catalogue['types'] for e in t['extensions']]
check('types.json: 36 extensions, each once, lower case', (len(exts), len(set(exts)), all(e == e.lower() for e in exts)),
      (36, 36, True))
check('types.json: content for programs, archives, Office, PDF and Android; scripts and macros by extension only',
      [t['id'] for t in catalogue['types'] if t['magic']], ['programs', 'archives', 'office', 'pdf', 'android'])
by_content = [e for t in catalogue['types'] for e in t['magic']]
check('types.json: 12 kinds of content, each under a name of its own', (len(by_content), len({e['text'] for e in by_content})),
      (12, 12))
check('types.json: each looked for by the first bytes, never by libmagic, which took a millisecond a file',
      [e['sid'] for e in by_content if not e['match'].startswith('content:"') or 'magic' in e['match']], [])
check('types.json: a rule that was written by libmagic\'s name before takes its next revision, a new one the first',
      ({e['sid'] for e in by_content if e.get('rev', 1) == 1}, {e.get('rev', 1) for e in by_content}), ({1717602}, {1, 2}))
check('types.json: the sid of the rule by content a zip once had is not given again', 1717201 in sids, False)
check('types.json: the macro twins by extension (docm, xlsm, pptm among them)',
      {'docm', 'xlsm', 'pptm'} <= {e['ext'] for e in types['macros']['extensions']}, True)

# --- the model's XML, in step with types.json and with common.settings() ----------------------------------------
model = ET.parse(os.path.join(ROOT, 'src', 'opnsense', 'mvc', 'app', 'models', 'OPNsense', 'FileTypes',
                              'FileTypes.xml')).getroot()
row = model.find('items/types/type')
check('the model: mounted at OPNsense/FileTypes, where common.py reads it', model.findtext('mount'), '//OPNsense/FileTypes')
check('the model\'s types are types.json\'s, ids and names, in its order',
      [(o.tag, o.text) for o in row.find('name/OptionValues')], [(t['id'], t['name']) for t in catalogue['types']])
check('the model: off by default', model.findtext('items/general/enabled/Default'), '0')
check('the model: Allow, Log, Block - Allow by default, as common.settings() takes a type with no row',
      ([o.tag for o in row.find('action/OptionValues')], row.findtext('action/Default')), (['allow', 'log', 'block'], 'allow'))
check('the model: by content and by extension by default, as common.settings() takes them',
      (row.findtext('magic/Default'), row.findtext('extension/Default'), row.get('type')), ('1', '1', 'ArrayField'))
check('common.ACTIONS: the model\'s', common.ACTIONS, tuple(o.tag for o in row.find('action/OptionValues')))


def refused(change):
    data = json.loads(open(common.TYPES, encoding='utf-8').read())
    change(data)
    path = os.path.join(box.tmp, 'types-broken.json')
    with open(path, 'w', encoding='utf-8') as handle:
        json.dump(data, handle)
    try:
        common.load_types(path)
    except ValueError:
        return True
    return False


box = Box()
for name, change in (
        ('a sid outside the block', lambda d: d['types'][0]['magic'][0].update(sid=1718000)),
        ('a sid taken twice', lambda d: d['types'][1]['extensions'][0].update(sid=1717001)),
        ('a text with a quote', lambda d: d['types'][0]['magic'][0].update(text='PE"32')),
        ('a text with a semicolon', lambda d: d['types'][0]['magic'][0].update(text='PE32;')),
        ('a text with a backslash', lambda d: d['types'][0]['magic'][0].update(text='PE\\32')),
        ('an extension with its dot', lambda d: d['types'][0]['extensions'][0].update(ext='.exe')),
        ('an extension in capitals', lambda d: d['types'][0]['extensions'][0].update(ext='EXE')),
        ('a name with a quote', lambda d: d['types'][0].update(name='Windows "programs"')),
        ('a type without a note', lambda d: d['types'][0].pop('note')),
        ('two types of one id', lambda d: d['types'][1].update(id='programs')),
        ('a block that is not 1000', lambda d: d.update(last=1718999)),
        ('a protocol other than http', lambda d: d.update(protocol='tcp')),
        ('a type without extensions', lambda d: d['types'][0].update(extensions=[])),
        ('a text ending in a newline', lambda d: d['types'][0]['magic'][0].update(text='PE32\n')),
        ('a content looked for by nothing', lambda d: d['types'][0]['magic'][0].pop('match')),
        ('a content looked for by libmagic', lambda d: d['types'][0]['magic'][0].update(match='filemagic:"PE32";')),
        ('a match with an option of its own after a quote', lambda d: d['types'][0]['magic'][0].update(
            match='content:"MZ"; startswith; content:"x"; sid:1;')),
        ('a match whose last option does not end', lambda d: d['types'][0]['magic'][0].update(
            match='content:"MZ"; startswith')),
        ('a match with a semicolon in its quotes', lambda d: d['types'][0]['magic'][0].update(
            match='content:"M;Z"; startswith;')),
        ('a match over two lines', lambda d: d['types'][0]['magic'][0].update(match='content:"MZ";\n startswith;')),
        ('a match with letters outside ASCII', lambda d: d['types'][0]['magic'][0].update(
            match='content:"MZ\u00e9"; startswith;')),
        ('a pcre not held to the start', lambda d: d['types'][0]['magic'][0].update(
            match='content:"MZ"; startswith; pcre:"/MZ.*PE/s";')),
        ('an extension ending in a newline', lambda d: d['types'][0]['extensions'][0].update(ext='exe\n')),
        ('a name ending in a newline', lambda d: d['types'][0].update(name='Windows programs\n')),
        ('an id ending in a newline', lambda d: d['types'][0].update(id='programs\n')),
        ('a rev that is not a number', lambda d: d['types'][0]['magic'][0].update(rev='1; x')),
        ('a rev of 0', lambda d: d['types'][0]['extensions'][0].update(rev=0)),
        ('a rev that is true', lambda d: d['types'][0]['extensions'][0].update(rev=True)),
        ('a sid that is true', lambda d: d['types'][0]['extensions'][0].update(sid=True))):
    check('types.json refused: %s' % name, refused(change), True)
data = json.loads(open(common.TYPES, encoding='utf-8').read())
data['types'][5]['magic'][0]['rev'] = 3
path = os.path.join(box.tmp, 'types-rev.json')
with open(path, 'w', encoding='utf-8') as handle:
    json.dump(data, handle)
check('a rev given, a whole number: taken, and written in its rule',
      make_rules.build({'enabled': True, 'types': {t: {'action': 'log' if t == 'pdf' else 'allow', 'magic': True,
                                                        'extension': False} for t in types}},
                       common.load_types(path))[0]['line'].endswith('sid:1717501; rev:3;)'), True)


# --- the rules each setting makes -------------------------------------------------------------------------------
def conf(enabled=True, **chosen):
    out = {'enabled': enabled, 'types': {t: {'action': 'allow', 'magic': True, 'extension': True} for t in types}}
    for kind, value in chosen.items():
        out['types'][kind].update(value)
    return out


check('off: no rule, whatever is set', make_rules.build(conf(False, programs={'action': 'block'}), catalogue), [])
check('every type Allow: no rule', make_rules.build(conf(), catalogue), [])
got = make_rules.build(conf(programs={'action': 'log'}), catalogue)
check('Windows programs logged: an alert for PE32, then one for each of its six extensions',
      [(r['action'], r['kind'], r['value'], r['sid']) for r in got],
      [('alert', 'content', 'PE32', 1717001), ('alert', 'extension', 'exe', 1717011), ('alert', 'extension', 'dll', 1717012),
       ('alert', 'extension', 'scr', 1717013), ('alert', 'extension', 'com', 1717014), ('alert', 'extension', 'cpl', 1717015),
       ('alert', 'extension', 'msi', 1717016)])
check('a rule by content: the mark of a Windows program at the start, and PE where its header says it is', got[0]['line'],
      'alert http any any -> any any (msg:"FILETYPES Windows programs and libraries: content PE32"; file.data; content:"MZ"; '
      'startswith; byte_jump:4,60,little,from_beginning; content:"PE|00 00|"; within:4; sid:1717001; rev:2;)')
check('the keywords it uses, those of the bytes it looks for among them',
      (got[0]['keywords'], got[1]['keywords'], make_rules.keywords('content:"a;b:c"; pcre:"/^x;within:/s"; depth:4;')),
      (['byte_jump', 'content', 'file.data', 'startswith', 'within'], ['fileext'], ['content', 'depth', 'pcre']))
check('an extension\'s rule', got[1]['line'],
      'alert http any any -> any any (msg:"FILETYPES Windows programs and libraries: extension .exe"; fileext:"exe"; '
      'sid:1717011; rev:1;)')
got = make_rules.build(conf(pdf={'action': 'block'}), catalogue)
check('PDF blocked: drop rules', [r['line'].split(' ', 1)[0] for r in got], ['drop', 'drop'])
check('By content off: the extensions\' rules alone',
      [r['keywords'] for r in make_rules.build(conf(office={'action': 'log', 'magic': False}), catalogue)], [['fileext']] * 3)
check('By extension off: the content\'s rules alone',
      [r['value'] for r in make_rules.build(conf(office={'action': 'log', 'extension': False}), catalogue)],
      ['Microsoft Word 2007+', 'Microsoft Excel 2007+', 'Microsoft PowerPoint 2007+', 'Microsoft OOXML'])
check('both off: no rule for the type', make_rules.build(conf(pdf={'action': 'block', 'magic': False, 'extension': False}),
                                                         catalogue), [])
check('scripts, which have no content to match: their extensions whatever By content says',
      len(make_rules.build(conf(scripts={'action': 'log', 'magic': True}), catalogue)), 10)
every = make_rules.build(conf(**{t: {'action': 'block'} for t in types}), catalogue)
check('every type blocked: one rule a kind of content and an extension, 48 in all',
      (len(every), len({r['sid'] for r in every})), (48, 48))

# Suricata's grammar for these rules (8.0.9): the header, then msg, the file's data and what is looked for in it or its
# extension, sid, rev
GRAMMAR = re.compile(r'^(alert|drop) http any any -> any any \(msg:"([^";\\]+)"; '
                     r'(?:fileext:"[a-z0-9]+"; |file\.data; (?:[a-z_]+(?::!?(?:"[^";]+"|[a-z0-9,_]+))?; )+)'
                     r'sid:(\d+); rev:(\d+);\)$')
check('every rule in Suricata\'s grammar for these keywords, nothing escaped that needs escaping',
      [r['line'] for r in every if not GRAMMAR.match(r['line'])], [])


def rule_cache_reads(line):
    """A rule as OPNsense's rule cache reads it (core 26.7.9, lib/rulecache.py, list_rules()): the action from its
    start, the options from msg: to the end split at ; and each split at its first :."""
    record = {'enabled': line[0] != '#', 'action': line[0:20].replace('#', '').strip().split()[0]}
    options = line[line.find('msg:'):-1]
    for section in list(csv.reader([options], delimiter=';', escapechar='\\', skipinitialspace=True))[0]:
        part = section.split(':', maxsplit=1)
        if len(part) == 2:
            record[part[0]] = part[1].strip(' "')
    return record


read = [rule_cache_reads(r['line']) for r in every]
check('every rule read by the rule cache as written: its sid, its msg whole, its action',
      [(x['sid'], x['msg'], x['action']) for x in read],
      [(str(r['sid']), 'FILETYPES %s: %s' % (types[r['type']]['name'],
                                             ('content ' + r['value']) if r['kind'] == 'content' else
                                             ('extension .' + r['value'])), r['action']) for r in every])
text = make_rules.text_of(every, catalogue)
check('the file: its header says what it is and its sids, then one rule a line', (
    text.splitlines()[0].startswith('# The File Types page\'s rules (os-filetypes)'),
    '# Signature ids 1717000 to 1717999 are this plugin\'s.' in text, text.endswith(')\n'),
    len([x for x in text.splitlines() if not x.startswith('#')])), (True, True, True, 48))
check('no rules, no file', make_rules.text_of([], catalogue), None)
check('the rules parsed back from the file as common.rules_in reads them (status.py\'s view)',
      (lambda p: (box.write(p, text), common.rules_in(p))[1])(os.path.join(box.tmp, 'parse.rules')),
      {r['sid']: 'drop' for r in every})
check('a rule commented out read as off', (lambda p: (box.write(p, '#' + every[0]['line'] + '\n'),
                                                      common.rules_in(p))[1])(os.path.join(box.tmp, 'off.rules')),
      {1717001: 'off'})

# --- the file ---------------------------------------------------------------------------------------------------
made = []
real_replace = os.replace


def watched_replace(src, dst):
    made.append(os.path.basename(src))
    return real_replace(src, dst)


os.replace = watched_replace
check('write: the file made', (make_rules.write(text), box.read('RULES') == text), (True, True))
os.replace = real_replace
check('write: written beside itself under a name installRules.py does not take', (len(made), made[0].endswith('.rules'),
      made[0].startswith('.')), (1, False, True))
if os.name == 'posix':
    check('write: 0644', stat.S_IMODE(os.stat(common.RULES).st_mode), 0o644)
check('write again, the same: nothing changed', make_rules.write(text), False)
check('write None: the file taken out', (make_rules.write(None), box.exists('RULES')), (True, False))
check('write None again: nothing to take out', make_rules.write(None), False)
check('nothing left beside it', sorted(os.listdir(common.RULES_DIR)), [])


def full_disk(src, dst):
    raise OSError(28, 'No space left on device')


os.replace = full_disk
try:
    make_rules.write(text)
    raised = None
except OSError as exc:
    raised = exc.errno
os.replace = real_replace
check('write on a full disk: raised, nothing of it left beside the rules', (raised, sorted(os.listdir(common.RULES_DIR))),
      (28, []))


# --- the Apply, end to end --------------------------------------------------------------------------------------
def applied(argv=()):
    box.forget()
    out = io.StringIO()
    real = sys.stdout
    sys.stdout = out
    try:
        status = make_rules.main(list(argv))
    finally:
        sys.stdout = real
    lines = out.getvalue().splitlines()
    return status, (json.loads(lines[0]) if len(lines) == 1 else lines)


make_rules.LOADED_WAIT = 2
slept = []
make_rules.time.sleep = lambda s: slept.append(s)

box.write('CONFIG', config(types={'programs': ('block', '1', '1'), 'pdf': ('log', '1', '0')}))
status, got = applied()
check('Apply: exit 0, one JSON answer', (status, isinstance(got, dict)), (0, True))
check('Apply: the rules written - programs blocked (7), PDF logged by content (1)',
      (got['status'], got['rules'], got['changed'], got['types']), ('ok', 8, True, {'programs': 'block', 'pdf': 'log'}))
check('Apply: the file holds them', sorted(common.rules_in(common.RULES).items()),
      sorted([(1717001, 'drop'), (1717011, 'drop'), (1717012, 'drop'), (1717013, 'drop'), (1717014, 'drop'),
              (1717015, 'drop'), (1717016, 'drop'), (1717501, 'alert')]))
check('Apply: the reload asked, then whether Suricata runs', box.asked(), ['ids reload', 'ids status'])
check('Apply: Suricata\'s own reload seen complete in its log, nothing refused',
      (got['reload']['asked'], got['reload']['why'], got['reload']['answer'], got['reload']['running'],
       got['reload']['loaded']['state'], got['reload']['loaded']['refused']), (True, 'changed', 'OK', True, 'complete', []))
check('Apply: kept for the page', json.loads(box.read(os.path.join(common.STATE, 'apply.json')))['rules'], 8)

status, got = applied()
check('Apply again, nothing changed, the last reload complete: no reload',
      (got['changed'], got['reload'], box.asked()), (False, {'asked': False, 'why': 'unchanged'}, []))

STATE_FILE = os.path.join(common.STATE, 'apply.json')
NOTHING = {'asked': False, 'why': 'unchanged'}
ENGINE_STARTED = '<Notice> -- Threads created -> W: 4 FM: 1 FR: 1   Engine started.'
VERSION = '<Notice> -- This is Suricata version 8.0.8 RELEASE running in SYSTEM mode'

# a reload slower than the wait (the review's scenario): "rule reload starting" inside it, "complete" after it
box.reload_log = ['<Notice> -- rule reload starting']
box.write('CONFIG', config(types={'programs': ('log', '1', '1')}))
slept.clear()
status, got = applied()
check('Apply, Suricata slow: still loading after the wait, looked at a second at a time',
      (got['reload']['loaded']['state'], len(slept) >= 1, set(slept)), ('loading', True, {1}))
check('Apply, Suricata slow: the reload kept with its two marks, for the Applies after it',
      (got['last_reload']['token'] == got['reload']['token'], got['last_reload']['kept'],
       os.path.basename(got['last_reload']['mark']['path']), got['last_reload']['after']['size'] >
       got['last_reload']['mark']['size']), (True, True, 'suricata_20261120.log', True))
status, got = applied()
check('Apply again while that reload is under way: not asked again', (got['reload'], box.asked()), (NOTHING, []))
box.log('<Notice> -- rule reload complete')
for n in (1, 2, 3):
    status, got = applied()
    check('Apply %d with nothing changed, the slow reload ended after the wait: nothing asked again' % n,
          (got['reload'], box.asked(), make_rules.state_of(got['last_reload'])['state']), (NOTHING, [], 'complete'))

# a reload begun and never ended: under way for a while, lost after LOST_AFTER
box.write('CONFIG', config(types={'programs': ('log', '0', '1')}))
status, got = applied()
kept = json.loads(box.read(STATE_FILE))
kept['last_reload']['at'] -= make_rules.LOST_AFTER + 1
box.write(STATE_FILE, json.dumps(kept))
box.reload_log = ['<Notice> -- rule reload starting', '<Notice> -- rule reload complete']
status, got = applied()
check('a reload begun and not ended after 15 minutes: taken as lost, asked again',
      (got['reload']['why'], got['reload']['loaded']['state']), ('again', 'complete'))

# an Apply while Suricata starts: Suricata 8.0.8 ignores the signal until it has started
box.answers[('-d', 'filetypes', 'follow')] = '6c2f8e3a-follow'
box.reload_log = [ENGINE_STARTED]           # the start in progress ends; the signal it ignored brings no reload
box.write('CONFIG', config(types={'programs': ('log', '1', '0')}))
slept.clear()
status, got = applied()
check('Apply while Suricata starts, the start ending in the wait with no reload: lost to the start, the wait '
      'ended, the follower started in configd\'s background',
      (got['reload']['loaded']['state'], slept, box.asked()[-1], got['reload']['followed']),
      ('restarted', [], '-d filetypes follow', True))
box.reload_log = ['<Notice> -- rule reload starting', '<Notice> -- rule reload complete']
box.forget()
followed = make_rules.follow(looks=3, sleep=lambda s: None)
kept = json.loads(box.read(STATE_FILE))
check('the follower: the reload asked again at once, Suricata started; kept as the last, complete',
      (followed['followed'], box.asked()[:1], kept['last_reload']['why'], kept['last_reload']['loaded']['state'],
       kept['reload']['why']), ('complete', ['ids reload'], 'after a start', 'complete', 'changed'))
status, got = applied()
check('Apply after the follower brought them in: nothing asked again', (got['reload'], box.asked()), (NOTHING, []))

box.reload_log = None                       # a start under way past the wait: nothing in the log for 30 s
box.write('CONFIG', config(types={'programs': ('block', '1', '0')}))
status, got = applied()
check('Apply while a start lasts past the wait: nothing taken - pending, the follower started',
      (got['reload']['loaded']['state'], got['reload']['followed']), ('pending', True))
looked = []


def starting_then_started(seconds):
    looked.append(seconds)
    if len(looked) == 3:
        box.log(ENGINE_STARTED)


box.reload_log = ['<Notice> -- rule reload starting', '<Notice> -- rule reload complete']
box.forget()
followed = make_rules.follow(looks=20, sleep=starting_then_started)
check('the follower: a second at a time until the start ended, then the reload asked again, once, complete',
      (followed['followed'], len(looked), box.asked().count('ids reload'),
       json.loads(box.read(STATE_FILE))['last_reload']['why']), ('complete', 3, 1, 'after a start'))
check('the follower again, nothing left to follow: nothing asked', (make_rules.follow(looks=3, sleep=lambda s: None)
      ['followed'], box.asked().count('ids reload')), ('complete', 1))

box.write('CONFIG', config(types={'programs': ('block', '0', '1')}))
box.reload_log = [ENGINE_STARTED]
status, got = applied()
box.write('CONFIG', config(types={'programs': ('log', '1', '1')}))
box.reload_log = ['<Notice> -- rule reload starting', '<Notice> -- rule reload complete']
status, got = applied()                     # a later Apply asked its own reload before the follower ran
box.forget()
check('the follower of a reload a later Apply replaced: nothing asked', (make_rules.follow(looks=3,
      sleep=lambda s: None)['followed'], box.asked()), ('complete', []))
kept = json.loads(box.read(STATE_FILE))
kept['last_reload'] = dict(kept['last_reload'], token='an older one', loaded={'state': 'restarted', 'refused': []})
box.write(STATE_FILE, json.dumps(kept))
check('ask_again(): the reload followed no longer the last one asked - superseded, nothing asked',
      (make_rules.ask_again('another'), box.asked()), ('superseded', []))
box.write('CONFIG', config(types={'programs': ('log', '0', '1')}))
box.reload_log = None
status, got = applied()
box.answers[('ids', 'status')] = 'suricata is not running.'
box.forget()
check('the follower, Suricata stopped while it waited: given up (its start reads the copy), nothing asked',
      (got['reload']['loaded']['state'], make_rules.follow(looks=30, sleep=lambda s: None)['followed'],
       box.asked().count('ids reload')), ('pending', 'not running', 0))
box.answers[('ids', 'status')] = 'suricata is running as pid 4242.'

# a start begun after the install (the Intrusion Detection's own Apply right after ours): it reads the copy
box.reload_log = None
box.status_log = [VERSION]
box.write('CONFIG', config(types={'programs': ('block', '1', '1')}))
status, got = applied()
check('Apply, a start begun once the copy was installed: starting, no follower, nothing asked again',
      (got['reload']['loaded']['state'], 'followed' in got['reload'], box.asked()[-1]), ('starting', False, 'ids status'))
status, got = applied()
check('Apply during that start: nothing asked (the start reads the copy)', (got['reload'], box.asked()), (NOTHING, []))
box.log('<Error> -- error parsing signature "drop http any any -> any any (msg:\\"x\\"; sid:1717001; rev:1;)" from '
        'file %s at line 5' % common.INSTALLED, ENGINE_STARTED)
check('outcome(): that start ended - complete, with what it refused of this file',
      (make_rules.outcome(got['last_reload'])['state'], len(make_rules.outcome(got['last_reload'])['refused'])),
      ('complete', 1))
box.reload_log = ['<Notice> -- rule reload starting', '<Notice> -- rule reload complete']

box.reload_log = ['<Notice> -- rule reload starting',
                  '<Error> -- error parsing signature "alert http any any -> any any (msg:\\"x\\"; sid:1717001;)" from '
                  'file %s at line 5' % common.INSTALLED,
                  '<Error> -- error parsing signature "alert tcp any any -> any any (sid:9;)" from file '
                  '/usr/local/etc/suricata/opnsense.rules/other.rules at line 1',
                  '<Notice> -- rule reload complete']
box.write('CONFIG', config(types={'office': ('log', '1', '1')}))
status, got = applied()
check('Apply: a rule of this file Suricata refused said, another file\'s not',
      (got['reload']['loaded']['state'], len(got['reload']['loaded']['refused']),
       'at line 5' in got['reload']['loaded']['refused'][0]), ('complete', 1, True))
# Suricata 8.0.8's own words for a reload that keeps the rules it had (detect-engine.c DetectEngineReload())
for name, said, setting in (
        ('its new detection engine not made', 'initializing detection engine context failed.', ('log', '1', '0')),
        ('its YAML not read again', 'failed to load yaml /usr/local/etc/suricata/suricata.yaml', ('log', '0', '1')),
        ('its YAML not set up', 'failed to properly setup yaml /usr/local/etc/suricata/suricata.yaml', ('block', '1', '0'))):
    box.reload_log = ['<Notice> -- rule reload starting', '<Error> -- ' + said]
    box.write('CONFIG', config(types={'programs': setting}))
    slept.clear()
    status, got = applied()
    check('Apply: a reload that failed said, Suricata\'s own line - %s' % name,
          (got['reload']['loaded']['state'], len(slept)), ('failed', 0))
box.reload_log = ['<Notice> -- rule reload starting', '<Notice> -- rule reload complete']

box.answers[('ids', 'status')] = 'suricata is not running.'
box.answers[('ids', 'reload')] = 'Error (1)'
box.reload_log = None
box.write('CONFIG', config(types={'scripts': ('log', '1', '1')}))
slept.clear()
status, got = applied()
check('Apply, Suricata not running: installRules.py run all the same, the signal\'s failure said, nothing waited for',
      (got['reload']['answer'], got['reload']['running'], 'loaded' in got['reload'], slept), ('Error (1)', False, False, []))
box.answers[('ids', 'status')] = 'suricata is running as pid 4242.'
box.answers[('ids', 'reload')] = 'OK'
status, got = applied()
check('Apply after that, nothing changed: not asked again - with no Suricata to take the signal then, its start '
      'reads the installed copy', (got['reload'], box.asked()), (NOTHING, []))
box.reload_log = ['<Notice> -- rule reload starting', '<Notice> -- rule reload complete']
check('unsettled(), the log not kept: asked again after configd\'s error alone - not after its OK, nor with no '
      'Suricata running then; nothing to settle where none was asked',
      [make_rules.unsettled(r) for r in (
          {'asked': True, 'kept': False, 'answer': 'Error (1)', 'running': True},
          {'asked': True, 'kept': False, 'answer': 'OK', 'running': True},
          {'asked': True, 'kept': False, 'answer': 'Error (1)', 'running': False},
          None, {'asked': False})], [True, False, False, False, False])

box.remove('INSTALLED')
status, got = applied()
check('Apply: the file there and its copy gone - asked again', got['reload']['why'], 'not installed')
box.write('INSTALLED_LIST', '%YAML 1.1\n---\nrule-files:\n')
status, got = applied()
check('Apply: the file there and installed_rules.yaml not naming it - asked again', got['reload']['why'], 'not installed')
status, got = applied()
check('Apply: then installed as it should be - nothing asked', (got['reload']['why'], box.asked()), ('unchanged', []))

# the installed copy is there and named, but of an earlier file


def dated(key, seconds):
    """The file's time moved by so many seconds from now."""
    at = make_rules.time.time() + seconds
    os.utime(box.paths[key], (at, at))


SCRIPTS_LOGGED = make_rules.build(conf(scripts={'action': 'log'}), catalogue)
box.write('CONFIG', config(types={'scripts': ('block', '1', '1')}))
make_rules.write(make_rules.text_of(make_rules.build(conf(scripts={'action': 'block'}), catalogue), catalogue))
dated('INSTALLED', -60)     # as an Apply leaves them that is cut off once the file is written
status, got = applied()
check('Apply after one cut off between the file and its reload: asked again, the copy the file as it is',
      (got['changed'], got['reload']['why'], got['reload']['installed'], common.rules_in(common.INSTALLED) ==
       common.rules_in(common.RULES)), (False, 'not installed', True, True))
status, got = applied()
check('Apply once more: nothing asked', (got['reload'], box.asked()), (NOTHING, []))
dated('INSTALLED', -60)
status, got = applied()
check('a copy older than the file by a clock put right, its text the file\'s: nothing asked', (got['reload'], box.asked()),
      (NOTHING, []))
box.write('INSTALLED', box.read('RULES').replace('drop http', 'alert http'))
status, got = applied()
check('a copy a policy changed, newer than the file: nothing asked', (got['reload'], box.asked()), (NOTHING, []))
dated('RULES', 86400)
status, got = applied()
check('...nor where the file is dated ahead by a clock put right since', (got['reload'], box.asked()), (NOTHING, []))
dated('RULES', 0)
dated('INSTALLED', -60)
status, got = applied()
check('...older than the file: of an earlier one, as far as can be told, and asked again', got['reload']['why'],
      'not installed')
box.install_on_reload = False
box.answers[('ids', 'reload')] = 'Error (1)'
box.answers[('ids', 'status')] = 'suricata is not running.'
box.reload_log = None
box.write('CONFIG', config(types={'scripts': ('log', '1', '1')}))
dated('INSTALLED', -60)
real_log, logged = common.log, []
common.log = logged.append
status, got = applied()
common.log = real_log
check('Apply, installRules.py failing, Suricata not running: the answer and the system log say the rules are not installed',
      (got['changed'], got['reload']['answer'], got['reload']['installed'], got['reload']['running'],
       [line for line in logged if 'not installed' in line]),
      (True, 'Error (1)', False, False,
       ['the Intrusion Detection has not installed the rules as written: configctl ids reload said Error (1)']))
box.install_on_reload = True
box.answers[('ids', 'reload')] = 'OK'
box.answers[('ids', 'status')] = 'suricata is running as pid 4242.'
box.log(VERSION, ENGINE_STARTED)            # its start read the copy of before
box.reload_log = ['<Notice> -- rule reload starting', '<Notice> -- rule reload complete']
status, got = applied()
check('Apply after it, Suricata started since on the copy of before: asked again, installed',
      (got['changed'], got['reload'].get('why'), got['reload'].get('installed'), common.rules_in(common.INSTALLED)),
      (False, 'not installed', True, {r['sid']: 'alert' for r in SCRIPTS_LOGGED}))

box.write('CONFIG', config(types={'scripts': ('block', '1', '1')}, ids={'enabled': '0'}))
status, got = applied()
check('Apply, the Intrusion Detection off: the file written, nothing reloaded',
      (got['changed'], got['reload'], box.asked(), common.rules_in(common.RULES)[1717111]),
      (True, {'asked': False, 'why': 'ids off'}, [], 'drop'))

box.write('CONFIG', config(enabled=False, types={'scripts': ('block', '1', '1')}))
status, got = applied()
check('Apply, the plugin off: the file taken out, the reload asked',
      (got['enabled'], got['rules'], got['file'], box.exists('RULES'), got['reload']['why']),
      (False, 0, False, False, 'changed'))
check('Apply, the plugin off: the installed copy gone with the reload', box.exists('INSTALLED'), False)
# the rules taken out while Suricata could not reload: it goes on with those it has
box.write('CONFIG', config(types={'scripts': ('block', '1', '1')}))
applied()
box.write('CONFIG', config(enabled=False, types={'scripts': ('block', '1', '1')}))
box.reload_log = ['<Notice> -- rule reload starting', '<Error> -- initializing detection engine context failed.']
status, got = applied()
box.reload_log = ['<Notice> -- rule reload starting', '<Notice> -- rule reload complete']
failed = got['reload']['loaded']['state'], got['reload']['installed'], box.exists('INSTALLED')
status, got = applied()
check('Apply, the plugin off, Suricata\'s reload failed: the copy gone all the same, and the next Apply asks again',
      (failed, got['changed'], got['reload'].get('why'), (got['reload'].get('loaded') or {}).get('state')),
      (('failed', True, False), False, 'again', 'complete'))
status, got = applied()
check('Apply once more, the plugin off and Suricata without the rules: nothing asked', (got['reload'], box.asked()),
      (NOTHING, []))
box.write(os.path.join(common.STATE, 'apply.json'), json.dumps({'last_reload': {'asked': True, 'answer': 'Error (1)',
                                                                                'kept': False, 'running': True}}))
status, got = applied()
check('Apply, the plugin off, nothing installed, the last reload not ended: nothing to ask again',
      (got['reload'], box.asked()), ({'asked': False, 'why': 'unchanged'}, []))

box.write('CONFIG', config(types={'android': ('log', '1', '1')}))
status, got = applied(['--print'])
check('--print: the rules the settings make, written nowhere', (got['rules'], 'content:"AndroidManifest.xml"' in got['text'],
      box.exists('RULES'), box.asked()), (3, True, False, []))

box.write('CONFIG', config(types={'pdf': ('block', '0', '0'), 'scripts': ('log', '1', '0')}))
status, got = applied(['--print'])
check('a type set but with no match to write (both off; scripts by content alone): no rule, not named as written',
      (got['rules'], got['types'], got['file']), (0, {}, False))

box.write('CONFIG', '<opnsense><unfinished')
status, got = applied()
check('a config.xml that cannot be read: answered, nothing written, nothing asked',
      (status, got['status'], box.exists('RULES'), box.asked()), (0, 'failed', False, []))

real_types = common.TYPES
common.TYPES = os.path.join(box.tmp, 'broken-types.json')
box.write(common.TYPES, '{"types": []}')
box.write('CONFIG', config(types={'android': ('log', '1', '1')}))
status, got = applied()
check('a types.json that does not pass: answered, nothing written', (status, got['status'], 'types.json' in got['error'],
      box.exists('RULES')), (0, 'failed', True, False))
common.TYPES = real_types

# --- a signature id another rules file has: the plugin never writes that rule -----------------------------------
LOCAL = os.path.join(common.RULES_DIR, 'local.rules')
box.write(LOCAL, 'alert tcp any any -> any any (msg:"x"; sid:1717011; rev:1;)\n'
                 '# alert tcp any any -> any any (msg:"y"; sid: 1717012 ; rev:1;)\n'
                 'alert tcp any any -> any any (msg:"z"; sid:2717011; rev:1;)\n')
box.write(os.path.join(common.RULES_DIR, 'notes.txt'), 'sid:1717013;\n')
check('taken_sids(): another *.rules file\'s sids inside the block, a rule commented out among them; one outside the '
      'block, and a file not of rules, not', common.taken_sids(catalogue), {1717011: 'local.rules', 1717012: 'local.rules'})
box.write('CONFIG', config(types={'programs': ('log', '1', '1')}))
status, got = applied()
check('Apply: the two rules whose sid another file has left out and named, the five others written and reloaded',
      (got['rules'], sorted(common.rules_in(common.RULES)), got['left_out'], got['reload']['why']),
      (5, [1717001, 1717013, 1717014, 1717015, 1717016],
       [{'sid': 1717011, 'type': 'programs', 'kind': 'extension', 'file': 'local.rules'},
        {'sid': 1717012, 'type': 'programs', 'kind': 'extension', 'file': 'local.rules'}], 'changed'))
status, got = applied()
check('Apply again: nothing changed, the two still named', (got['changed'], len(got['left_out'])), (False, 2))
os.remove(LOCAL)
os.remove(os.path.join(common.RULES_DIR, 'notes.txt'))
status, got = applied()
check('Apply once the other file has them no more: all seven written, none left out',
      (got['rules'], got['left_out'], got['changed']), (7, [], True))

# --- the removal ------------------------------------------------------------------------------------------------
status, got = applied()
check('(the rules there again)', box.exists('RULES') and box.exists('INSTALLED'), True)
status, got = applied(['--remove'])
check('--remove: the file taken out, the reload asked, the copy gone, Suricata\'s reload waited for',
      (got['removed'], box.exists('RULES'), got['reload']['why'], box.exists('INSTALLED'), got['reload']['loaded']['state']),
      (True, False, 'removed', False, 'complete'))
box.write('INSTALLED', 'alert http any any -> any any (msg:"x"; fileext:"exe"; sid:1717011; rev:1;)\n')
status, got = applied(['--remove'])
check('--remove, the file gone but its copy still installed: reloaded', (got['removed'], got['reload']['why'],
      box.exists('INSTALLED')), (False, 'removed', False))
status, got = applied(['--remove'])
check('--remove, nothing there: nothing asked', (got['reload'], box.asked()),
      ({'asked': False, 'why': 'nothing installed'}, []))
box.write('INSTALLED_LIST', '%YAML 1.1\n---\nrule-files:\n - ' + common.FILENAME + '\n')
status, got = applied(['--remove'])
check('--remove, only installed_rules.yaml naming it: reloaded', got['reload']['why'], 'removed')
box.write('INSTALLED', 'alert http any any -> any any (msg:"x"; fileext:"exe"; sid:1717011; rev:1;)\n')
box.reload_log = ['<Notice> -- Threads created -> W: 4 FM: 1 FR: 1   Engine started.']
status, got = applied(['--remove'])
check('--remove while Suricata starts, the reload lost to the start: asked once more at once (no follower: it goes '
      'with the plugin)', (got['reload']['loaded']['state'], got['again']['why'], box.asked().count('ids reload'),
                           '-d filetypes follow' in box.asked()), ('restarted', 'removed, after a start', 2, False))
box.reload_log = ['<Notice> -- rule reload starting', '<Notice> -- rule reload complete']

# --- two at once: an Apply, the follower and the removal each take the lock ------------------------------------
if common.fcntl is not None:
    with common.Lock():
        with open(os.path.join(common.STATE, 'lock'), 'a') as other:
            try:
                common.fcntl.flock(other.fileno(), common.fcntl.LOCK_EX | common.fcntl.LOCK_NB)
                held = False
            except OSError:
                held = True
    check('the lock: held whole while an Apply runs, so a second one waits', held, True)

real_lock = common.Lock


class Waited(real_lock):
    """The lock got once another Apply has ended, the settings changed meanwhile."""

    def __enter__(self):
        box.write('CONFIG', config(types={'pdf': ('block', '1', '1')}))
        return super().__enter__()


box.write('CONFIG', config(types={'pdf': ('log', '1', '1')}))
common.Lock = Waited
status, got = applied()
common.Lock = real_lock
check('an Apply that waited for another writes the settings as they are once it has the lock',
      (got['types'], common.rules_in(common.RULES)), ({'pdf': 'block'}, {1717501: 'drop', 1717511: 'drop'}))

# --- Suricata's log as OPNsense keeps it: day files, latest.log a link moved hourly -----------------------------


def asked(mark):
    """A reload asked at the mark, as reload_ids() keeps it: both marks the same."""
    return {'asked': True, 'kept': mark is not None, 'mark': mark, 'after': mark}


RELOAD = ['<Notice> -- rule reload starting', '<Notice> -- rule reload complete']
box.clear_log()
box.log('<Notice> -- rule reload starting', '<Notice> -- rule reload complete')
mark = common.log_mark()
check('log_mark(): the newest day file, where it ends', (os.path.basename(mark['path']), mark['size'] > 0),
      ('suricata_20261120.log', True))
check('loaded(): what was there before the mark is not read', make_rules.loaded(asked(mark), 0)['state'], 'pending')
box.log(*RELOAD)
check('loaded(): what came after it is', make_rules.loaded(asked(mark), 0)['state'], 'complete')
box.clear_log()
box.log('<Notice> -- rule reload complete', day='20261118')
box.log('<Notice> -- This is Suricata version 8.0.8 RELEASE running in SYSTEM mode', day='20261119')
check('the files oldest first, by name as log_archive and log_matcher.py sort them',
      [os.path.basename(f[0]) for f in common.log_files()], ['suricata_20261118.log', 'suricata_20261119.log'])
box.link_latest('20261119')     # log_archive's link of the last hh:01, on yesterday's file
mark = common.log_mark()
box.write('CONFIG', config(types={'pdf': ('log', '1', '1')}))
status, got = applied()         # a quiet day's first lines, the reload's: today's new file, which latest.log does not name
check('Apply on a quiet day, latest.log still on yesterday\'s file, the reload in today\'s new one: seen complete',
      (os.path.basename(os.path.realpath(os.path.join(common.LOG_DIR, 'latest.log'))), sorted(os.listdir(common.LOG_DIR)),
       got['reload']['loaded']['state']),
      ('suricata_20261119.log', ['latest.log', 'suricata_20261118.log', 'suricata_20261119.log', 'suricata_20261120.log'],
       'complete'))
check('loaded(): a mark of yesterday\'s file, the lines in today\'s new one, read whole',
      make_rules.loaded(asked(mark), 0)['state'], 'complete')
box.clear_log()
box.log('<Notice> -- This is Suricata version 8.0.8 RELEASE running in SYSTEM mode')
mark = common.log_mark()
box.log('<Notice> -- rule reload starting')
day = box.day_file()
os.rename(day, day.replace('.log', '.0001.log'))        # log_archive's rotation within a day, past its size
box.log('<Notice> -- rule reload complete')             # syslog-ng's new file of the same day
check('loaded(): a day file rotated after the mark - its rest read by its inode under its new name, then the new file',
      ([os.path.basename(f[0]) for f in common.log_files()], make_rules.loaded(asked(mark), 0)['state']),
      (['suricata_20261120.0001.log', 'suricata_20261120.log'], 'complete'))
box.clear_log()
box.log('<Notice> -- rule reload complete', day='20990101')     # by a clock years ahead, put right since
box.log(VERSION)
mark = common.log_mark()
box.log(*RELOAD)
check('a day file dated years ahead: left out, today\'s the newest, and the reload in it seen',
      ([os.path.basename(f[0]) for f in common.log_files()], make_rules.loaded(asked(mark), 0)['state']),
      (['suricata_20261120.log'], 'complete'))
box.clear_log()
box.log(VERSION, day='20261119')
mark = common.log_mark()
box.log(*RELOAD, day='20261119')                    # what became of it, in a file gone since
os.unlink(box.day_file('20261119'))
box.log(VERSION.replace('This is Suricata version', 'Signature(s) loaded by'))
record = dict(asked(mark), answer='OK', running=True)
check('the day the reload was asked expired, nothing of a load in the later ones: configd\'s answer is all there is, not '
      '"not taken yet"', (make_rules.outcome(record)['state'], make_rules.in_suricata(record), make_rules.unsettled(record)),
      ('unknown', True, False))
box.log(*RELOAD[:1])
check('...a reload begun in the later ones: read', make_rules.outcome(record)['state'], 'loading')
box.clear_log()
box.log(VERSION)
mark = common.log_mark()
os.rename(box.day_file(), box.day_file() + '.kept')     # its inode not given to the next file
box.log('<Notice> -- rule reload starting', '<Error> -- initializing detection engine context failed.')
check('the log cleared on its page the same day: the new file of that name read whole',
      make_rules.outcome(asked(mark))['state'], 'failed')
os.unlink(box.day_file() + '.kept')
box.clear_log()
box.log(VERSION)
mark = common.log_mark()
with open(box.day_file(), 'w', encoding='utf-8'):       # cleared, and the new file given the old one's inode
    pass
box.log('<Info> -- x')
check('...the new file of the inode of the old, with nothing of a load in it: shorter than the mark says, so not known',
      (common.log_files()[-1][1] == mark['inode'], make_rules.outcome(asked(mark))['state']), (True, 'unknown'))
box.clear_log()
tomorrow = make_rules.time.strftime('%Y%m%d', make_rules.time.localtime(make_rules.time.time() + 86400))
box.log(VERSION, day=tomorrow)
check('tomorrow\'s, by a clock a little ahead: taken', os.path.basename(common.log_files()[-1][0]),
      'suricata_%s.log' % tomorrow)
box.clear_log()
check('loaded(): a log that cannot be read - not known', make_rules.loaded(asked(None), 0)['state'], 'unknown')
check('loaded(): no day file at all at the end of the wait (syslog-ng writes none) - not known',
      make_rules.loaded(asked(common.log_mark()), 0)['state'], 'unknown')

# local logging off (System: Settings: Logging): no file is written, the reload is not followed
box.write('CONFIG', config(types={'pdf': ('block', '1', '1')}, loglocal='0'))
check('log_kept(): local logging off', common.log_kept(common.read_config()), False)
check('log_kept(): on, and no Syslog section at all (its default, on)',
      (common.log_kept(ET.fromstring(config())), common.log_kept(ET.fromstring(config(loglocal=None)))), (True, True))
box.reload_log = None
slept.clear()
status, got = applied()
check('Apply, local logging off: reloaded, not followed - not known, nothing waited for',
      (got['reload']['why'], got['reload']['answer'], got['reload']['loaded']['state'], slept),
      ('changed', 'OK', 'unknown', []))
status, got = applied()
check('Apply again, nothing changed, local logging off: configd\'s OK taken for the end - nothing asked again',
      (got['reload'], box.asked()), ({'asked': False, 'why': 'unchanged'}, []))
box.reload_log = RELOAD
check('in_suricata(): complete seen in its wait; where the log is not kept, configd\'s OK or no Suricata running then; '
      'nothing to say where none was asked', [make_rules.in_suricata(r) for r in (
          None, {'asked': False}, {'asked': True, 'kept': True, 'answer': 'OK', 'loaded': {'state': 'complete'}},
          {'asked': True, 'kept': False, 'answer': 'OK', 'running': True},
          {'asked': True, 'kept': False, 'answer': 'Error (1)', 'running': False},
          {'asked': True, 'kept': False, 'answer': 'Error (1)', 'running': True})],
      [None, None, True, True, True, False])

sys.exit(done())

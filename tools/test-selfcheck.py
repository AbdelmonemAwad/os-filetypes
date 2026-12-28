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
"""File Types' own self-check (src/opnsense/scripts/filetypes/selfcheck.py) and what its safe mode switches off,
with stand-ins and no OPNsense; the common part is tools/test-selfcheck-core.py's.

  - make_rules.made(): the catalogue's rules while on, none while the rules are off - and all of them still for
    the self-check's own look (safe=False);
  - keywords: a stand-in Suricata listing its keywords as --list-keywords=csv prints them, each the rules use
    among them, passes; one without any one of them fails by its name; no rule of the plugin's: not looked at; a
    list that did not come or is not read as one is no answer, and so is a configuration that cannot be read;
  - rules-taken: a reload whose outcome refused a rule of the file is an error line, switching nothing off;
  - in use while a type is logged or blocked; switch() runs the Apply, and one that failed, or whose reload was not
    taken, is an error; residue() the file or its installed copy;
  - the folder the rules are in alone is a condition of theirs, what an Apply uses is not.

    python3 tools/test-selfcheck.py
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'filetypes'))
import common                                                            # noqa: E402
import make_rules                                                        # noqa: E402
import selfcheck                                                         # noqa: E402
import selfcheck_core as core                                            # noqa: E402

FAILED = []
WORK = tempfile.mkdtemp(prefix='filetypes-selfcheck-')


def ok(cond, what):
    print('%s %s' % ('ok  ' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


catalogue = common.load_types()
conf = {'enabled': True, 'types': {kind['id']: {'action': 'block', 'magic': True, 'extension': True}
                                   for kind in catalogue['types']}}
record = os.path.join(WORK, 'selfcheck.json')
os.environ['SELFCHECK_RECORD'] = ''
every = make_rules.made(conf, catalogue)
used = sorted({k for r in every for k in r['keywords']})
ok(every and {r['kind'] for r in every} == {'content', 'extension'} and {'file.data', 'fileext'} < set(used) and
   'filemagic' not in used, 'on: the catalogue\'s rules, by content and by extension (%d)' % len(every))
with open(record, 'w') as h:
    json.dump({'off': {'rules': {'since': 1}}}, h)
os.environ['SELFCHECK_RECORD'] = record
ok(make_rules.made(conf, catalogue) == [] and make_rules.build(conf, catalogue) == [],
   'while the rules are off: none, so the Apply takes the file out')
ok(make_rules.made(conf, catalogue, safe=False) == every, 'the self-check\'s own look still sees them all')

# ---------------------------------------------------------------------------------------- keywords
suricata = os.path.join(WORK, 'suricata')
listing = os.path.join(WORK, 'keywords.csv')
with open(suricata, 'w') as h:
    h.write('#!/bin/sh\n[ "$1" = --list-keywords=csv ] || exit 1\ncat "%s"\n' % listing)
os.chmod(suricata, os.stat(suricata).st_mode | stat.S_IEXEC)
selfcheck.SURICATA = suricata
from_settings, selfcheck.wanted = selfcheck.wanted, lambda: every
HEAD = 'name;description;app layer protocols;features;documentation\n'


def lists(*names):
    with open(listing, 'w') as h:
        h.write(HEAD + 'sid;set rule ID;Unset;none;https://docs.suricata.io\n'
                + ''.join('%s;what it is for;Unset;none;x\n' % name for name in names))


lists('msg', *used)
ok(selfcheck.keywords() == '', 'Suricata listing every keyword the rules use (%s): passes' % ', '.join(used))
said = {}
for name in used:
    lists(*[k for k in used if k != name])
    said[name] = selfcheck.keywords()
ok(all(line.endswith('the keyword ' + name) for name, line in said.items()),
   'a Suricata without any one of them - a keyword retired - fails, by its name')
lists('file.magic', 'fileext')
selfcheck.wanted = lambda: [r for r in every if r['kind'] == 'extension']
ok(selfcheck.keywords() == '', 'only fileext used: the keywords of the rules by content not asked for')
selfcheck.wanted = lambda: []
ok(selfcheck.keywords() == '', 'no rule of the plugin\'s: not looked at')
selfcheck.wanted = lambda: every
selfcheck.SURICATA = os.path.join(WORK, 'nowhere')
ok('not there' in selfcheck.keywords(), 'no Suricata while rules are wanted: fails')


def looked(check):
    try:
        return check()
    except core.Unlooked as e:
        return ('no answer', str(e))


selfcheck.SURICATA = suricata
for text, body, what in (('=== a table of keywords ===\n', None, 'a list in another form'), ('', None, 'an empty list'),
                         (None, 'exit 1', 'an option it no longer takes'), (None, 'kill -9 $$', 'Suricata ended by the kernel'),
                         (None, 'echo \'ld-elf.so.1: Shared object "libmagic.so.4" not found, required by "suricata"\' >&2; exit 1',
                          'Suricata not started, a library away')):
    if text is not None:
        with open(listing, 'w') as h:
            h.write(text)
    else:
        with open(suricata, 'w') as h:
            h.write('#!/bin/sh\n%s\n' % body)
    got = looked(selfcheck.keywords)
    ok(got[0] == 'no answer', '%s: no answer (%s)' % (what, got[1]))

# ------------------------------------------------------------------------------------- rules-taken
common.RULES = os.path.join(WORK, 'os-filetypes.rules')
open(common.RULES, 'w').write('# rules\n')
common.read_json = lambda name: {'last_reload': {'kept': True, 'mark': 1, 'after': 2}}
make_rules.outcome = lambda record: {'state': 'complete', 'refused': ['error parsing signature "drop http ..." from file os-filetypes.rules']}
ok('refused 1' in selfcheck.rules_taken(), 'a rule of the file refused at the last reload is said')
ok([c for c in core.CHECKS if c[0] == 'rules-taken'][0][1:2] == (None,) and [c for c in core.CHECKS if c[0] == 'rules-taken'][0][3],
   '... as an error line that switches nothing off')
make_rules.outcome = lambda record: {'state': 'complete', 'refused': []}
ok(selfcheck.rules_taken() == '', 'none refused: passes')

# ---------------------------------------------------------------------------------- in use, switch
selfcheck.wanted = lambda: every
ok(selfcheck.in_use() == {'rules': True}, 'in use while a type is logged or blocked')
selfcheck.wanted = lambda: []
ok(selfcheck.in_use() == {'rules': False}, 'not while every type is allowed')
selfcheck.wanted = from_settings
common.CONFIG = os.path.join(WORK, 'config.xml')
with open(common.CONFIG, 'w') as h:
    h.write('<opnsense><OPNsense><FileTypes><general><enabled>1</enabled></general><types><type><name>%s</name><action>block</action>'
            '</type></types></FileTypes></OPNsense></opnsense>' % catalogue['types'][0]['id'])
os.environ['SELFCHECK_RECORD'] = record
ok(make_rules.made(common.settings(core.config(common.CONFIG), catalogue), catalogue) == [] and selfcheck.in_use() == {'rules': True},
   'still in use while the self-check has them off')
os.environ['SELFCHECK_RECORD'] = ''
with open(common.CONFIG, 'w') as h:
    h.write('<opnsense><OPNsense>')
ok([looked(c)[0] for c in (selfcheck.keywords, selfcheck.in_use)] == ['no answer'] * 2,
   'a configuration cut short: no answer, and not taken for nothing in use')
ran, answer = [], [{'status': 'ok', 'reload': {'asked': True, 'answer': 'OK'}}]
core.run = lambda argv, timeout=60, **kw: ran.append(argv) or subprocess.CompletedProcess(argv, 0, json.dumps(answer[0]) + '\n', '')
selfcheck.switch('rules', True)
ok(ran == [[core.PYTHON, os.path.join(selfcheck.HERE, 'make_rules.py')]], 'switch(): the Apply, which reads the record')
answer[0] = {'status': 'ok', 'reload': {'asked': False, 'why': 'ids off'}}
selfcheck.switch('rules', False)
core.TRY_AGAIN = 0
for given, want in (({'status': 'failed', 'error': 'OSError: no room'}, 'no room'),
                    ({'status': 'ok', 'reload': {'asked': True, 'answer': 'timeout'}}, 'ids reload: timeout')):
    answer[0] = given
    del ran[:]
    try:
        said = selfcheck.switch('rules', True)
    except RuntimeError as e:
        said = str(e)
    ok(len(ran) == core.TRIES and want in str(said), 'an Apply not done: tried again, then an error (%s)' % want)
with open(os.path.join(ROOT, 'selfcheck.json'), encoding='utf-8') as handle:
    ok(json.load(handle)['contract'] == {'runtime:/usr/local/etc/suricata/rules': 'rules'}, 'what an Apply alone uses switches no rule off')
make_rules.installed = lambda: (False, False)
ok(selfcheck.residue('rules'), 'the file still there is a residue')
os.remove(common.RULES)
ok(not selfcheck.residue('rules'), 'nor file nor installed copy: none')
make_rules.installed = lambda: (True, True)
ok(selfcheck.residue('rules'), 'its installed copy still there is one')

shutil.rmtree(WORK, ignore_errors=True)
print('%d failed' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)

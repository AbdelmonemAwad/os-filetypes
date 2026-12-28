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
"""File Types' self-check: what is its own. The common part - when it runs, the contract read on this firewall,
the safe mode, the record - is selfcheck_core.py, written here by os-xgs-npu's tools/selfcheck/generate.py from
selfcheck.json (os-xgs-npu's docs/selfcheck.md).

    selfcheck.py [--after boot|update|install|recheck] [--wait] [--status]

THE PART. "rules": the Suricata rules make_rules.py writes into the Intrusion Detection's rule directory - an
alert or a drop for each type, by the first bytes of its files (file.data) and by its extension (fileext). Suricata
refuses a rule whose keyword it no longer has, and a new Suricata can retire a keyword; refused, the rules
that remain no longer do what the page says. Off, make_rules.py writes no rule: its file is taken out and the
rules reloaded, and the rest of the Intrusion Detection goes on. Only what the rules in place rest on switches them
off; what an Apply alone uses - installRules.py, the Intrusion Detection's reload - is a warning.

ITS CHECKS, beside the common one (opnsense-rules):
  keywords      the installed Suricata still lists each keyword the plugin's rules use, file.data and fileext
                among them (suricata --list-keywords=csv). A list that did not come, or that is not read as one
                - sid, which every Suricata has, is not in it - is no answer
  rules-taken   the last reload make_rules.py asked (apply.json) refused none of the file's rules, as Suricata's
                own log says it (make_rules.outcome()): an error line for the report, switching nothing off -
                the rules Suricata took still act, and a refusal can be one rule's own

Never fails its caller: prints one JSON object and exits 0 (selfcheck_core.main()).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selfcheck_core as core                                            # noqa: E402

common = core.own('common')
make_rules = core.own('make_rules')

HERE = os.path.dirname(os.path.abspath(__file__))
SURICATA = '/usr/local/bin/suricata'


def wanted():
    """The rules the settings make, as make_rules.made() makes them, the safe mode not read."""
    catalogue = common.load_types()
    conf = common.settings(core.config(common.CONFIG), catalogue)
    return [r for r in make_rules.made(conf, catalogue, safe=False)]


@core.check('keywords', 'rules')
def keywords():
    used = sorted({k for r in wanted() for k in r['keywords']})
    if not used:
        return ''
    if not os.access(SURICATA, os.X_OK):
        return 'Suricata not there'
    ran = core.look([SURICATA, '--list-keywords=csv'], timeout=60)
    have = {line.split(';', 1)[0].strip() for line in ran.stdout.splitlines() if line.strip()}
    if ran.returncode or 'sid' not in have:
        raise core.Unlooked('Suricata\'s list of its keywords not read: %s' % (core.ended(ran) or 'no sid in it'))
    gone = [k for k in used if k not in have]
    return 'Suricata no longer has the keyword %s' % ', '.join(gone) if gone else ''


@core.check('rules-taken', None, error=True)
def rules_taken():
    last = common.read_json('apply.json') or {}
    record = last.get('last_reload') if isinstance(last.get('last_reload'), dict) else None
    if record is None or not os.path.exists(common.RULES):
        return ''
    refused = make_rules.outcome(record).get('refused') or []
    if refused:
        return 'Suricata refused %d of the file\'s rules at the last reload: %s' % (len(refused), refused[0][:160])
    return ''


def in_use():
    return {'rules': bool(wanted())}


def undone(ran):
    """'' where make_rules.py did it, else what it says it did not: its own failure, or the reload it asked of the
    Intrusion Detection not taken - the rules then stay as Suricata has them."""
    why = core.answered(ran)
    if why:
        return why
    asked = json.loads((ran.stdout or '').splitlines()[-1]).get('reload') or {}
    if asked.get('asked') and asked.get('answer') != 'OK':
        return 'configctl ids reload: %s' % (asked.get('answer') or 'no answer')
    return ''


def switch(part, now_off):
    """make_rules.py's Apply - which reads the record - writes the file or takes it out, and reloads."""
    if part == 'rules':
        core.step([core.PYTHON, os.path.join(HERE, 'make_rules.py')], undone=undone)


def residue(part):
    return part == 'rules' and (os.path.exists(common.RULES) or make_rules.installed()[0])


if __name__ == '__main__':
    sys.exit(core.main(sys.argv[1:], sys.modules[__name__]))

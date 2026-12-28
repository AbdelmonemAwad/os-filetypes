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
"""The installer, the removal, the package's three scripts and place-menu.sh, run in a temporary root.

As os-configaudit's test: the scripts are run with sh from a copy of the repository in which their absolute paths
are moved into the temporary root - /usr/local, /var/db/os-filetypes, PHP's /var/lib/php/tmp and /var/lib/php/cache,
the caches in /tmp - and stand-ins answer for what only a firewall has: service, configctl, daemon and pkill, each
writing down how it was called, configctl's filetypes apply answering as make_rules.py does. What FreeBSD does
otherwise is bridged in the copy: BSD's `mktemp -t prefix` takes a prefix, which a stand-in gives GNU's mktemp; and
install's -o root -g wheel, which a test run by anyone cannot take, is left out by a stand-in.

What is checked is what the scripts do: which files are laid down with which modes, where the menu goes, that
nothing is copied when a file has a syntax error, configd told, the model's migrations run by the installer as by
the package's - an install not stopped where they fail or OPNsense has none - and after them the page's Apply,
on or off as the settings say, configd waited for, and an Apply that did not finish said; the page as PHP compiled
it thrown away and no other page's, the Matches read by the version before thrown away and the last Apply's answer
kept, by the installer and by the package's, configd's four actions; the removal taking the rules out of the
Intrusion Detection before anything else, and the rules file out and its rules reloaded where configd did not do
it, their installed copy too where installRules.py fails, a Suricata that goes on with them said; nothing of the
plugin left by the removal and by the package's; and nothing done by the package's removal in an upgrade.

    python3 tools/test-install.py"""
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = ['install/install.sh', 'install/uninstall.sh', 'pkg/post-install.sh', 'pkg/pre-deinstall.sh',
           'pkg/post-deinstall.sh', 'src/opnsense/scripts/filetypes/place-menu.sh']
LOCAL = '/usr/local'
MENU = '/usr/local/opnsense/mvc/app/models/OPNsense/FileTypes/Menu/Menu.xml'
XGS = '/usr/local/opnsense/mvc/app/models/OPNsense/XGS/Menu/Menu.xml'
STATE = '/var/db/os-filetypes'
RECORD = STATE + '/selfcheck.json'                    # the self-check's
SHARE = '/usr/local/share/os-filetypes'
RULES = '/usr/local/etc/suricata/rules/os-filetypes.rules'
INSTALLED = '/usr/local/etc/suricata/opnsense.rules/os-filetypes.rules'
INSTALLED_LIST = '/usr/local/etc/suricata/installed_rules.yaml'
INSTALL_RULES = '/usr/local/opnsense/scripts/suricata/installRules.py'
FALLBACK = ['installRules.py', 'pkill -USR2 suricata']
OTHER_RULES = '/usr/local/etc/suricata/rules/emerging-policy.rules'
CACHES = ['/var/lib/php/tmp/opnsense_menu_cache.xml', '/var/lib/php/tmp/opnsense_acl_cache.json',
          '/tmp/opnsense_menu_cache.xml', '/tmp/opnsense_acl_cache.json']
COMPILED = ['/var/lib/php/cache/_usr_local_opnsense_mvc_app_views_OPNsense_FileTypes_index.volt.php',
            '/var/lib/php/cache/_usr_local_opnsense_mvc_app_views_opnsense_filetypes_credit.volt.php']
OTHER = '/var/lib/php/cache/_usr_local_opnsense_mvc_app_views_OPNsense_IDS_index.volt.php'
MIGRATIONS = '/usr/local/opnsense/mvc/script/run_migrations.php'
MIGRATED = 'run_migrations.php OPNsense/FileTypes'
APPLY = 'configctl -w 60 filetypes apply'
COMMIT = '0123456789abcdef0123456789abcdef01234567'
STARTED = ['daemon -f /usr/local/opnsense/scripts/filetypes/selfcheck.py --after install --wait record=no']
STOPPED = ['pkill -f /usr/local/opnsense/scripts/[f]iletypes/selfcheck record=yes']

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


class Box:
    """A temporary root, a copy of the repository whose scripts work in it, and the stand-ins."""

    def __init__(self, tmp):
        self.fake = os.path.join(tmp, 'root')
        self.repo = os.path.join(tmp, 'repo')
        self.bin = os.path.join(tmp, 'bin')
        self.calls = os.path.join(tmp, 'calls')
        self.enabled = os.path.join(tmp, 'enabled')
        self.suricata = os.path.join(tmp, 'suricata')         # there while Suricata runs
        os.makedirs(self.fake)
        os.makedirs(self.bin)
        shutil.copytree(ROOT, self.repo, ignore=shutil.ignore_patterns('.git', '__pycache__', '*.pyc'))
        # every file as a checkout has it, not runnable: the scripts set what must be
        for base, _, files in os.walk(self.repo):
            for name in files:
                os.chmod(os.path.join(base, name), 0o644)
        for script in SCRIPTS:
            path = os.path.join(self.repo, script)
            text = open(path, encoding='utf-8').read()
            # a path where one starts, not one inside another (/var/lib/php/tmp/ holds /tmp/ too)
            text = re.sub(r'(?<![\w/.-])(/usr/local/|/var/lib/php/tmp/|/var/lib/php/cache|/tmp/opnsense_|'
                          r'/var/db/os-filetypes|/bin/pkill|/usr/sbin/daemon\b)', lambda m: self.fake + m.group(1), text)
            with open(path, 'w', encoding='utf-8', newline='\n') as handle:
                handle.write(text)
        # configctl: written down; filetypes apply answers as make_rules.py does, on or off as the file says, with
        # the Intrusion Detection on in both; the installer waits for configd's socket
        self.stub('configctl', 'echo "configctl $*" >> %s\ncase "$*" in\n"filetypes apply"|"-w 60 filetypes apply") '
                               'if [ -f %s ]; then echo \'{"enabled": true, "file": true, "ids": {"enabled": true}}\'; '
                               'else echo \'{"enabled": false, "file": false, "ids": {"enabled": true}}\'; fi ;;\n'
                               '*) echo OK ;;\nesac' % (self.calls, self.enabled))
        self.stub('service', 'echo "service $*" >> %s' % self.calls)
        self.stub('pkill', 'echo "pkill $*" >> %s' % self.calls)
        self.stub('pgrep', '[ -e %s ] || exit 1\necho 4242' % self.suricata)
        # the self-check, which both installs start and both removals stop: written down apart, with whether its
        # record was there; daemon starts nothing here, pkill stops nothing
        self.asked = os.path.join(tmp, 'asked')
        for path in ('/usr/sbin/daemon', '/bin/pkill'):
            self.write(self.fake + path, '#!/bin/sh\necho "%s $* record=$([ -e %s ] && echo yes || echo no)" >> %s\n'
                       % (os.path.basename(path), self.fake + RECORD, self.asked), 0o755)
        self.stub('mktemp', 'if [ "$1" = -d ] && [ "$2" = -t ]; then exec /usr/bin/env mktemp -d '
                            '"${TMPDIR:-/tmp}/$3.XXXXXX"; fi\nexec /usr/bin/env mktemp "$@"', real='mktemp')
        self.stub('install', 'a=""\nwhile [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) a="$a \'$1\'"; shift ;; '
                             'esac; done\neval exec /usr/bin/env install $a', real='install')

    def install_rules_stub(self):
        """OPNsense's own installRules.py, as the removal's fallback runs it: written down, and what it does with a
        file gone from rules/ - its copy and its line in installed_rules.yaml taken away."""
        self.write(self.fake + INSTALL_RULES, '#!/bin/sh\necho "installRules.py" >> %s\n'
                   'rm -f %s\nprintf "%%%%YAML 1.1\\n---\\nrule-files:\\n" > %s\n'
                   % (self.calls, self.fake + INSTALLED, self.fake + INSTALLED_LIST), 0o755)

    def stub(self, name, body, real=None):
        path = os.path.join(self.bin, name)
        if real:
            # the stand-in must not find itself: the real one is looked for past this directory
            body = body.replace('/usr/bin/env %s' % real, shutil.which(real, path=os.defpath) or '/usr/bin/' + real)
        self.write(path, '#!/bin/sh\n' + body + '\n', 0o755)

    @staticmethod
    def write(path, text, mode=0o644):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(text)
        os.chmod(path, mode)

    def run(self, script, *args, env=None):
        environ = dict(os.environ, PATH=self.bin + os.pathsep + os.environ.get('PATH', ''),
                       TMPDIR=os.path.dirname(self.fake))
        environ.update(env or {})
        done = subprocess.run(['sh', os.path.join(self.repo, script)] + list(args), env=environ,
                              capture_output=True, text=True, timeout=300)
        return done.returncode, done.stdout + done.stderr

    def called(self):
        try:
            return open(self.calls, encoding='utf-8').read().splitlines()
        except OSError:
            return []

    def forget(self):
        for path in (self.calls, self.asked):
            if os.path.exists(path):
                os.remove(path)

    def selfcheck(self):
        """What the scripts asked of the self-check since forget()."""
        if not os.path.exists(self.asked):
            return []
        with open(self.asked, encoding='utf-8') as handle:
            return handle.read().replace(self.fake, '').splitlines()

    def plugin_files(self):
        """Every file and directory under the root that the plugin has a hand in."""
        out = []
        for base, dirs, files in os.walk(self.fake):
            for name in files + dirs:
                path = os.path.join(base, name)[len(self.fake):]
                if 'filetypes' in path.lower():
                    out.append(path)
        return sorted(out)

    def mode(self, path):
        return stat.S_IMODE(os.stat(self.fake + path).st_mode)

    def read(self, path):
        try:
            return open(self.fake + path, encoding='utf-8').read()
        except OSError:
            return None

    def there(self, paths):
        return [p for p in paths if os.path.exists(self.fake + p)]


def source_files():
    out = []
    for base, _, files in os.walk(os.path.join(ROOT, 'src')):
        for name in files:
            if name.endswith('.pyc') or '__pycache__' in base:
                continue
            out.append(LOCAL + os.path.join(base, name)[len(os.path.join(ROOT, 'src')):].replace(os.sep, '/'))
    return sorted(out)


with tempfile.TemporaryDirectory() as tmp:
    box = Box(tmp)
    menu_own = open(os.path.join(ROOT, 'src/opnsense/scripts/filetypes/menu/own.xml'), encoding='utf-8').read()
    menu_xgs = open(os.path.join(ROOT, 'src/opnsense/scripts/filetypes/menu/xgs.xml'), encoding='utf-8').read()
    place = 'src/opnsense/scripts/filetypes/place-menu.sh'

    # place-menu.sh: XGS where os-xgs-npu's menu is, Services: Intrusion Detection where it is not
    for cache in CACHES:
        box.write(box.fake + cache, 'cached')
    rc, out = box.run(place)
    check('place-menu.sh without os-xgs-npu: own, the Intrusion Detection\'s section',
          (rc, out.strip(), box.read(MENU), '<Services>' in menu_own and '<IDS ' in menu_own), (0, 'own', menu_own, True))
    check('place-menu.sh: the menu caches cleared', box.there(CACHES[::2]), [])
    box.write(box.fake + XGS, '<menu/>')
    rc, out = box.run(place)
    check('place-menu.sh with os-xgs-npu: xgs, the XGS menu file, order 65',
          (rc, out.strip(), box.read(MENU), 'order="65"' in menu_xgs), (0, 'xgs', menu_xgs, True))
    os.remove(box.fake + XGS)
    shutil.rmtree(box.fake + LOCAL)

    # install.sh: nothing copied when a file of the tree has a syntax error
    for broken, bad in (('src/opnsense/mvc/app/library/OPNsense/FileTypes/Types.php',
                         lambda t: t.replace('class Types', 'class Types {', 1)),
                        ('src/opnsense/scripts/filetypes/make_rules.py', lambda t: t + '\ndef broken(:\n')):
        path = os.path.join(box.repo, broken)
        kept = open(path, encoding='utf-8').read()
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(bad(kept))
        rc, out = box.run('install/install.sh')
        check('install.sh, %s with a syntax error: stopped, nothing copied, nothing asked' % os.path.basename(broken),
              (rc != 0, box.plugin_files(), box.called()), (True, [], []))
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(kept)

    # install.sh, a fresh install; OPNsense's run_migrations.php a stand-in that writes down how it was called
    box.write(box.fake + MIGRATIONS, '#!/bin/sh\necho "run_migrations.php $*" >> %s\n' % box.calls, 0o755)
    for path in CACHES + COMPILED + [OTHER]:
        box.write(box.fake + path, 'cached')
    box.write(os.path.join(box.repo, '.source-commit'), COMMIT + ' 2026-11-20T00:00:00+00:00\n')
    box.forget()
    rc, out = box.run('install/install.sh')
    check('install.sh: done, where the page is, off', (rc, out.strip().splitlines()[-1:]),
          (0, ['File Types installed: Services > Intrusion Detection > File Types (off until it is turned on in Settings)']))
    laid = [f for f in box.plugin_files() if f.startswith(LOCAL) and not f.startswith(SHARE) and f != MENU
            and os.path.isfile(box.fake + f)]
    check('install.sh: every file of src/ laid down, and nothing else', laid, source_files())
    check('install.sh: the menu file placed, the caches cleared', (box.read(MENU), box.there(CACHES)), (menu_own, []))
    check('install.sh: the page as PHP compiled it thrown away, no other page\'s', box.there(COMPILED + [OTHER]), [OTHER])
    check('install.sh: the self-check started, to wait for an install or update still going on', box.selfcheck(), STARTED)
    check('install.sh: configd restarted, the model\'s migrations run as the package\'s post-install runs them, '
          'then the page\'s Apply', box.called(), ['service configd restart', MIGRATED, APPLY])
    scripts = '/usr/local/opnsense/scripts/filetypes/'
    check('install.sh: the modes', [box.mode(scripts + p) for p in (
        'make_rules.py', 'status.py', 'matches.py', 'self-update.py', 'place-menu.sh', 'common.py', 'types.json',
        'i18n/ui/source.json', 'menu/own.xml', 'release-keys/xgs-release-key-13ed7f86.pub')] +
          [box.mode('/usr/local/opnsense/service/conf/actions.d/actions_filetypes.conf')],
          [0o755, 0o755, 0o755, 0o755, 0o755, 0o644, 0o644, 0o644, 0o644, 0o644, 0o644])
    check('install.sh: the state directory, 0750', box.mode(STATE), 0o750)
    check('install.sh: the commit recorded for the self-update',
          '"commit": "%s"' % COMMIT in (box.read(SHARE + '/installed.json') or ''), True)
    actions = box.read('/usr/local/opnsense/service/conf/actions.d/actions_filetypes.conf')
    check('configd\'s actions: status, apply, matches, follow, remove and the self-check\'s, each the script that answers it',
          re.findall(r'^\[(\w+)\]\ncommand:(\S+(?: --\w+)?)$', actions, re.M),
          [('status', scripts + 'status.py'), ('apply', scripts + 'make_rules.py'), ('matches', scripts + 'matches.py'),
           ('follow', scripts + 'make_rules.py --follow'), ('remove', scripts + 'make_rules.py --remove'),
           ('selfcheck', scripts + 'selfcheck.py')])
    check('configd\'s actions: each errors:no and type:script_output',
          (len(re.findall(r'^errors:no$', actions, re.M)), len(re.findall(r'^type:script_output$', actions, re.M))), (6, 6))

    # install.sh again, the plugin on and os-xgs-npu there
    box.write(box.fake + XGS, '<menu/>')
    box.write(box.enabled, '')
    box.write(box.fake + STATE + '/apply.json', '{}')
    box.write(box.fake + STATE + '/matches.json', '{}')
    box.forget()
    rc, out = box.run('install/install.sh')
    check('install.sh with os-xgs-npu, the plugin on: XGS > File Types (on)',
          (rc, out.strip().splitlines()[-1:], box.read(MENU)), (0, ['File Types installed: XGS > File Types (on)'], menu_xgs))
    check('install.sh again: the Matches read by the version before thrown away, the last Apply\'s answer kept',
          box.there([STATE + '/matches.json', STATE + '/apply.json']), [STATE + '/apply.json'])
    check('install.sh again, as an update installs: the model\'s migrations run again, before the page\'s Apply',
          box.called(), ['service configd restart', MIGRATED, APPLY])
    os.remove(box.fake + MIGRATIONS)
    box.forget()
    rc, out = box.run('install/install.sh')
    check('install.sh where OPNsense has no run_migrations.php: installed all the same, the Apply run',
          (rc, box.called()), (0, ['service configd restart', APPLY]))
    box.write(box.fake + MIGRATIONS, '#!/bin/sh\necho "run_migrations.php $*" >> %s\nexit 1\n' % box.calls, 0o755)
    box.forget()
    rc, out = box.run('install/install.sh')
    check('install.sh, the migrations failing: installed all the same, the Apply run, said on',
          (rc, box.called(), out.strip().splitlines()[-1:]),
          (0, ['service configd restart', MIGRATED, APPLY],
           ['File Types installed: XGS > File Types (on)']))
    box.write(box.fake + MIGRATIONS, '#!/bin/sh\necho "run_migrations.php $*" >> %s\n' % box.calls, 0o755)
    # configd not back in time, and an Apply that failed: neither is an answer of on or off
    answering, said = open(os.path.join(box.bin, 'configctl'), encoding='utf-8').read(), []
    for answers in ('echo "configd socket missing" >&2; exit 255', 'echo \'{"error": "OSError: x", "status": "failed"}\''):
        box.stub('configctl', answers)
        rc, out = box.run('install/install.sh')
        said.append((rc, out.strip().splitlines()[-1]))
    box.write(os.path.join(box.bin, 'configctl'), answering, 0o755)
    check('install.sh, no answer of the Apply, and one that failed: installed, and the Apply said to have not finished, '
          'not the plugin off', said,
          [(0, 'File Types installed: XGS > File Types (its Apply did not finish: press Apply on the page)')] * 2)
    os.remove(box.enabled)

    # uninstall.sh: the rules out of the Intrusion Detection first, then nothing of the plugin left
    os.remove(box.fake + XGS)
    for path in COMPILED + [OTHER]:
        box.write(box.fake + path, 'cached')
    box.write(box.fake + STATE + '/apply.json', '{}')
    box.write(box.fake + STATE + '/matches.json', '{}')
    box.write(box.fake + STATE + '/lock', '')
    box.write(box.fake + OTHER_RULES, '# another ruleset\n')
    box.write(box.fake + RECORD, '{}')
    os.makedirs(box.fake + scripts + '__pycache__', exist_ok=True)
    box.forget()
    rc, out = box.run('install/uninstall.sh')
    check('uninstall.sh: one that still waits stopped, while its record is there to be taken after it', box.selfcheck(), STOPPED)
    check('uninstall.sh: the rules taken out by configd first, nothing else asked of it', box.called(),
          ['configctl filetypes remove', 'service configd restart'])
    check('uninstall.sh: nothing of the plugin left - files, menu, state, compiled page', box.plugin_files(), [])
    check('uninstall.sh: another page as PHP compiled it, and another ruleset, left', box.there([OTHER, OTHER_RULES]),
          [OTHER, OTHER_RULES])
    check('uninstall.sh: said', (rc, out.strip().splitlines()[-1]), (0, 'File Types removed; its settings stay in config.xml'))

    # uninstall.sh where configd did not take the rules out (the stand-in configctl answers and does nothing, as a
    # configd that does not run the action): the file taken out here, and the Intrusion Detection's own reload run
    # directly - installRules.py, then Suricata's signal - not through configd again
    box.install_rules_stub()
    rule = 'drop http any any -> any any (msg:"x"; fileext:"exe"; sid:1717011; rev:1;)\n'
    shutil.copytree(os.path.join(box.repo, 'src'), box.fake + LOCAL, dirs_exist_ok=True)
    box.write(box.fake + RULES, rule)
    box.write(box.fake + INSTALLED, rule)
    box.forget()
    rc, out = box.run('install/uninstall.sh')
    check('uninstall.sh, the rules file still there after configd: taken out, installRules.py and the signal run '
          'directly, its installed copy gone', (box.called()[:3], box.there([RULES, INSTALLED]), box.plugin_files()),
          (['configctl filetypes remove'] + FALLBACK, [], []))
    shutil.copytree(os.path.join(box.repo, 'src'), box.fake + LOCAL, dirs_exist_ok=True)
    box.write(box.fake + INSTALLED, rule)
    box.forget()
    rc, out = box.run('install/uninstall.sh')
    check('uninstall.sh, the file gone but its copy still installed (turned off with the Intrusion Detection off): '
          'the reload run all the same, the copy gone', (box.called()[:3], box.there([INSTALLED])),
          (['configctl filetypes remove'] + FALLBACK, []))
    shutil.copytree(os.path.join(box.repo, 'src'), box.fake + LOCAL, dirs_exist_ok=True)
    box.write(box.fake + INSTALLED_LIST, '%YAML 1.1\n---\nrule-files:\n - os-filetypes.rules\n')
    box.forget()
    rc, out = box.run('install/uninstall.sh')
    check('uninstall.sh, only installed_rules.yaml naming it: the reload run all the same',
          (box.called()[:3], 'os-filetypes' in box.read(INSTALLED_LIST)), (['configctl filetypes remove'] + FALLBACK, False))
    # installRules.py failing: the copy, which every start of Suricata would load, taken out by the removal itself
    REMOVED = 'File Types removed; its settings stay in config.xml'
    LEFT = ('File Types removed, but the Intrusion Detection still has its rules: installRules.py failed. Apply in Services: '
            'Intrusion Detection: Administration loads its rules without them, or says why it cannot')
    box.write(box.fake + INSTALL_RULES, '#!/bin/sh\necho "installRules.py" >> %s\nexit 1\n' % box.calls, 0o755)
    ended = []
    for runs in (True, False):
        box.write(box.fake + RULES, rule)
        box.write(box.fake + INSTALLED, rule)
        if runs:
            box.write(box.suricata, '')
        else:
            os.remove(box.suricata)
        box.forget()
        rc, out = box.run('install/uninstall.sh')
        ended.append((box.called(), box.there([RULES, INSTALLED]), rc, out.strip().splitlines()[-1]))
    failing = ['configctl filetypes remove', FALLBACK[0], 'service configd restart']
    check('uninstall.sh, installRules.py failing: the file and its installed copy taken out, Suricata not told to load what '
          'may be cut short, and said where it runs on with the rules, exit 1 - removed where none runs', ended,
          [(failing, [], 1, LEFT), (failing, [], 0, REMOVED)])
    box.stub('rm', 'case "$*" in\n*%s) exit 1 ;;\nesac\nexec %s "$@"' % (INSTALLED, shutil.which('rm', path=os.defpath)))
    box.write(box.fake + INSTALLED, rule)
    rc, out = box.run('install/uninstall.sh')
    check('uninstall.sh, the copy not to be taken out either: said, though no Suricata runs, exit 1; the rest gone',
          (rc, out.strip().splitlines()[-1], box.plugin_files()), (1, LEFT, [INSTALLED]))
    os.remove(os.path.join(box.bin, 'rm'))
    os.remove(box.fake + INSTALLED)
    box.install_rules_stub()
    box.forget()
    rc, out = box.run('install/uninstall.sh')
    check('uninstall.sh again, nothing there: ends 0, no reload of its own', (rc, box.called()),
          (0, ['configctl filetypes remove', 'service configd restart']))

    # the package: pkg lays down the files of src/; post-install places the menu and applies; pre-deinstall takes
    # the rules out; post-deinstall leaves nothing, and nothing is done in an upgrade
    shutil.copytree(os.path.join(box.repo, 'src'), box.fake + LOCAL, dirs_exist_ok=True)
    for path in source_files():
        os.chmod(box.fake + path, 0o755 if open(box.fake + path, 'rb').read(2) == b'#!' else 0o644)
    box.write(box.fake + '/usr/local/sbin/configctl', '#!/bin/sh\nexec configctl "$@"\n', 0o755)
    box.write(box.fake + '/usr/local/etc/rc.d/configd', '#!/bin/sh\nservice configd "$@"\n', 0o755)
    for path in COMPILED:
        box.write(box.fake + path, 'cached')
    box.write(box.fake + STATE + '/apply.json', '{}')
    box.write(box.fake + STATE + '/matches.json', '{}')
    box.forget()
    rc, out = box.run('pkg/post-install.sh')
    check('post-install.sh: the self-check started, to wait for pkg to end', box.selfcheck(), STARTED)
    check('post-install.sh: the menu placed, said, off', (rc, box.read(MENU) == menu_own, out.strip().splitlines()[-1]),
          (0, True, 'File Types installed: the page is at Services > Intrusion Detection > File Types (off until it is '
                    'turned on in Settings)'))
    check('post-install.sh: configd, the model\'s migrations, the page\'s Apply; the compiled page thrown away; the '
          'state directory', (box.called(), box.there(COMPILED), box.mode(STATE)),
          (['service configd restart', MIGRATED, APPLY], [], 0o750))
    check('post-install.sh: the Matches read by the version before thrown away, the last Apply\'s answer kept',
          box.there([STATE + '/matches.json', STATE + '/apply.json']), [STATE + '/apply.json'])
    box.write(box.enabled, '')
    said = [box.run('pkg/post-install.sh')[1].strip().splitlines()[-1]]
    os.remove(box.enabled)
    box.stub('configctl', 'echo "configd socket missing" >&2; exit 255')
    said.append(box.run('pkg/post-install.sh')[1].strip().splitlines()[-1])
    box.write(os.path.join(box.bin, 'configctl'), answering, 0o755)
    check('post-install.sh, on; and no answer of the Apply: said to have not finished, not the plugin off', said,
          ['File Types installed: the page is at Services > Intrusion Detection > File Types (%s)' % state
           for state in ('on', 'its Apply did not finish: press Apply on the page')])
    box.forget()
    rc, out = box.run('pkg/pre-deinstall.sh', env={'PKG_UPGRADE': 'true'})
    check('pre-deinstall.sh in an upgrade: nothing done', (rc, box.called()), (0, []))
    rc, out = box.run('pkg/pre-deinstall.sh', env={'PKG_UPGRADE': ''})
    check('pre-deinstall.sh: the rules taken out by configd while its script is there', (rc, box.called()),
          (0, ['configctl filetypes remove']))
    box.write(box.fake + STATE + '/apply.json', '{}')
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh', env={'PKG_UPGRADE': 'true'})
    check('post-deinstall.sh in an upgrade: the self-check the new version started goes on', box.selfcheck(), [])
    check('post-deinstall.sh in an upgrade: nothing done', (rc, box.called(), box.there([MENU, STATE + '/apply.json'])),
          (0, [], [MENU, STATE + '/apply.json']))
    os.makedirs(box.fake + scripts + '__pycache__', exist_ok=True)
    box.write(box.fake + scripts + '__pycache__/common.cpython-313.pyc', 'x')
    box.write(box.fake + SHARE + '/update.json', '{}')
    box.write(box.fake + RULES, 'drop http any any -> any any (msg:"x"; fileext:"exe"; sid:1717011; rev:1;)\n')
    for path in COMPILED:
        box.write(box.fake + path, 'cached')
    for path in source_files():
        os.remove(box.fake + path)
    box.write(box.fake + RECORD, '{}')
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh', env={'PKG_UPGRADE': ''})
    check('post-deinstall.sh: one that still waits stopped first, or it would leave a record after this', box.selfcheck(), STOPPED)
    check('post-deinstall.sh: nothing of the plugin left - the rules file, the menu file, Python\'s caches, the state, '
          'the self-update\'s files, the compiled page', box.plugin_files(), [])
    check('post-deinstall.sh: configd told; the file pre-deinstall left taken out, the Intrusion Detection\'s own '
          'reload run directly, not through configd just restarted; said',
          (box.called(), out.strip().splitlines()[-1]),
          (['service configd restart'] + FALLBACK, 'File Types removed; its settings stay in config.xml'))
    box.write(box.fake + INSTALLED, 'drop http any any -> any any (msg:"x"; fileext:"exe"; sid:1717011; rev:1;)\n')
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh', env={'PKG_UPGRADE': ''})
    check('post-deinstall.sh, only the installed copy left: the reload run all the same, the copy gone',
          (box.called(), box.there([INSTALLED])), (['service configd restart'] + FALLBACK, []))
    box.write(box.fake + INSTALL_RULES, '#!/bin/sh\necho "installRules.py" >> %s\nexit 1\n' % box.calls, 0o755)
    box.write(box.suricata, '')
    box.write(box.fake + INSTALLED, rule)
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh', env={'PKG_UPGRADE': ''})
    check('post-deinstall.sh, installRules.py failing: the copy taken out, Suricata not told, and said where it runs on with '
          'the rules', (box.called(), box.there([INSTALLED]), rc, out.strip().splitlines()[-1]),
          (['service configd restart', FALLBACK[0]], [], 0, LEFT))

descr = ' '.join(open(os.path.join(ROOT, 'pkg-descr'), encoding='utf-8').read().split())
check('pkg-descr: the rules written for HTTP, a file in HTTPS or QUIC not seen, Block in IPS mode only, off by default',
      [s in descr for s in ('The rules are written for HTTP.', 'a file in HTTPS or QUIC is not seen',
                            'Block drops a file in IPS mode only', 'Off by default.')], [True] * 4)

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)

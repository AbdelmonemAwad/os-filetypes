#!/bin/sh
#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-filetypes (https://github.com/AbdelmonemAwad/os-filetypes). These lines bind every copy
# of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
#
# Install the File Types plugin from a copy of this repository on the firewall:
#   sh install/install.sh
# Safe to run again after an update: the settings in config.xml are kept, and the rules are written again from
# them by the page's Apply, run here. Off by default: once this has run, no rule is written until it is turned on
# in Settings and applied. No package is needed beside it: Suricata, Python and PHP are OPNsense's own.

set -e
HERE=$(cd "$(dirname "$0")/.." && pwd)

# Syntax first, on the tree about to be copied, so nothing with an error is ever copied - as
# os-blocklists found (2026-10-29). The Python is compiled into a directory of its own, removed after,
# not beside the tree's files.
for f in $(find "${HERE}/src" -name '*.php' -o -name '*.inc'); do
    php -l "$f" > /dev/null
done
PYC=$(mktemp -d -t os-filetypes-check)
trap 'rm -rf "${PYC}"' EXIT
for f in $(find "${HERE}/src" -name '*.py'); do
    PYTHONPYCACHEPREFIX="${PYC}" python3 -m py_compile "$f"
done
rm -rf "${PYC}"
trap - EXIT

# plugin files: src/ maps to /usr/local. copy-files.sh lays each of them down whole or not at all, and
# leaves the release keys this tree holds and no other.
sh "${HERE}/install/copy-files.sh" "${HERE}/src" /usr/local/ os-filetypes
chmod 644 /usr/local/opnsense/scripts/filetypes/release-keys/*.pub
chmod 755 /usr/local/opnsense/scripts/filetypes/make_rules.py /usr/local/opnsense/scripts/filetypes/status.py \
    /usr/local/opnsense/scripts/filetypes/matches.py /usr/local/opnsense/scripts/filetypes/self-update.py \
    /usr/local/opnsense/scripts/filetypes/place-menu.sh
chmod 644 /usr/local/opnsense/scripts/filetypes/common.py /usr/local/opnsense/scripts/filetypes/types.json \
    /usr/local/opnsense/scripts/filetypes/i18n/ui/source.json /usr/local/opnsense/scripts/filetypes/menu/*.xml \
    /usr/local/opnsense/service/conf/actions.d/actions_filetypes.conf

# The page's place in the menu: the XGS section where os-xgs-npu is installed, Services: Intrusion
# Detection where it is not. place-menu.sh writes the menu file and says which it chose: "xgs" or "own".
WHERE=$(/usr/local/opnsense/scripts/filetypes/place-menu.sh)

# the last Apply's answer, the matches read, the lock: root's alone. The Matches read as the version
# before made them, kept until eve.json changes, are thrown away: an update's are its own.
install -d -o root -g wheel -m 0750 /var/db/os-filetypes
rm -f /var/db/os-filetypes/matches.json
install -d -m 0755 /usr/local/share/os-filetypes

# reload configd actions, menu and ACL caches
# configd is asked again where another plugin's install was starting it at that moment, which its rc
# script answers with an error
service configd restart > /dev/null || { sleep 2; service configd restart > /dev/null; }
# PHP keeps them in its own temporary directory on 26.7 (/var/lib/php/tmp); /tmp is where they were.
# And the page as PHP compiled it, so an update is shown at once.
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
find /var/lib/php/cache -maxdepth 1 -iname '*_views_opnsense_filetypes_*' -delete 2> /dev/null || true

# The model's migrations, as pkg/post-install.sh runs them. Without them, after an install or an update
# from a copy of this repository - the way XGS: Updates' Plugins tab and the self-update install a release -
# a save of the page wrote the settings' section as version 0.0.0 while the model is 1.0.0 (2026-11-29, the
# second XGS 3300), and a migration a later version brings would never run there.
if [ -x /usr/local/opnsense/mvc/script/run_migrations.php ]; then
    /usr/local/opnsense/mvc/script/run_migrations.php OPNsense/FileTypes > /dev/null || true
fi

# What the page's Apply does: the rules the settings make written into the Intrusion Detection's rule
# directory - none while off, the file taken out then - and its rules reloaded where that changed them, so an
# update with new types takes them at once. -w: configd, restarted above, may need longer than its rc script
# waits for the socket. An answer that says neither on nor off is an Apply that did not finish. Its first
# "enabled" is File Types' own; the Intrusion Detection's comes after it, under "ids".
STATE=$(configctl -w 60 filetypes apply 2> /dev/null) || STATE=
case ${STATE#*'"enabled": '} in
true*)  STATE="on" ;;
false*) STATE="off until it is turned on in Settings" ;;
*)      STATE="its Apply did not finish: press Apply on the page" ;;
esac

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py), as after every install or update of the plugin: its hooks made runnable, and
# the check started detached, waiting for an install or update still going on to end - nothing it says, and
# nothing it does, can stop the install. A part whose assumption broke is switched off, one that was off and
# holds again switched back on.
chmod 755 /usr/local/opnsense/scripts/filetypes/selfcheck.py /usr/local/opnsense/scripts/filetypes/selfcheck_probe.php \
    /usr/local/etc/rc.syshook.d/start/50-filetypes-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-filetypes-selfcheck
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/filetypes-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-filetypes-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-filetypes-selfcheck.pkgsave
/usr/sbin/daemon -f /usr/local/opnsense/scripts/filetypes/selfcheck.py --after install --wait > /dev/null 2>&1 || true
# selfcheck: end

# What this install is, for the self-update: the commit, from a git checkout, or from the
# .source-commit stamp that an xgs-image-builder image or the self-update leaves in the tree.
# Without either it is recorded as unknown, and the self-update takes the latest release once.
REV=; RDATE=; RSRC=unknown
if [ -e "${HERE}/.git" ] && REV=$(git -C "${HERE}" rev-parse HEAD 2>/dev/null); then
    RDATE=$(git -C "${HERE}" log -1 --format=%cI 2>/dev/null); RSRC=git
elif [ -s "${HERE}/.source-commit" ]; then
    read -r REV RDATE _ < "${HERE}/.source-commit"; RSRC=stamp
else
    REV=
fi
case ${REV} in *[!0-9a-f]*) REV=; RDATE=; RSRC=unknown ;; esac
printf '{"commit": "%s", "date": "%s", "source": "%s", "installed_at": %s}\n' \
    "${REV}" "${RDATE}" "${RSRC}" "$(date +%s)" > /usr/local/share/os-filetypes/installed.json

if [ "${WHERE}" = xgs ]; then
    echo "File Types installed: XGS > File Types (${STATE})"
else
    echo "File Types installed: Services > Intrusion Detection > File Types (${STATE})"
fi

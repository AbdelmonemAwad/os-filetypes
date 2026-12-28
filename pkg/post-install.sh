#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-filetypes (https://github.com/AbdelmonemAwad/os-filetypes). These lines bind every copy
# of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
#
# Run by pkg(8) after the files of os-filetypes are in place, on install and on upgrade alike.
# tools/make-package.sh inlines it into the package manifest. The first blocks and the registration
# are what every OPNsense plugin runs; the chmod lines and syntax checks of install/install.sh are
# not repeated, for the reasons os-netreport's post-install gives. No package is needed beside it:
# Suricata, Python and PHP are OPNsense's own.

if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

install -d -o root -g wheel -m 0750 /var/db/os-filetypes
# the Matches read as the version before made them, kept until eve.json changes: an upgrade's are its own
rm -f /var/db/os-filetypes/matches.json

if [ -f /usr/local/opnsense/mvc/script/run_migrations.php ]; then
	/usr/local/opnsense/mvc/script/run_migrations.php OPNsense/FileTypes
fi

if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php install os-filetypes > /dev/null 2>&1 || true
fi

if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_INSTALL
fi

# The page's place in the menu: the XGS section where os-xgs-npu is installed, Services: Intrusion
# Detection where it is not. The menu file is not one of the package's files; place-menu.sh writes it
# and says which it chose.
WHERE=
if [ -x /usr/local/opnsense/scripts/filetypes/place-menu.sh ]; then
	WHERE=$(/usr/local/opnsense/scripts/filetypes/place-menu.sh) || WHERE=
fi

# The page as PHP compiled it, so an upgrade is shown at once; and the page's Apply, as install/install.sh
# runs it: off by default, so a first install writes no rule; an upgrade with the plugin on writes the rules
# again from the new types, and the Intrusion Detection's rules are reloaded where that changed them. -w: configd,
# restarted above, may need longer than its rc script waits for the socket. An answer that says neither on nor off
# is an Apply that did not finish. Its first "enabled" is File Types' own; the Intrusion Detection's comes after it.
find /var/lib/php/cache -maxdepth 1 -iname '*_views_opnsense_filetypes_*' -delete 2> /dev/null || true
STATE=
if [ -f /usr/local/sbin/configctl ]; then
	STATE=$(/usr/local/sbin/configctl -w 60 filetypes apply 2> /dev/null) || STATE=
	case ${STATE#*'"enabled": '} in
	true*)	STATE=" (on)" ;;
	false*)	STATE=" (off until it is turned on in Settings)" ;;
	*)	STATE=" (its Apply did not finish: press Apply on the page)" ;;
	esac
fi

case "${WHERE}" in
xgs)	echo "File Types installed: the page is at XGS > File Types${STATE}" ;;
own)	echo "File Types installed: the page is at Services > Intrusion Detection > File Types${STATE}" ;;
*)	echo "File Types installed${STATE}; its menu file was not written: run /usr/local/opnsense/scripts/filetypes/place-menu.sh" ;;
esac

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/filetypes-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-filetypes-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-filetypes-selfcheck.pkgsave
# The self-check (selfcheck.py), as after every install or update of the plugin. pkg is still in its
# transaction here, so it is started detached and waits (--wait) until pkg and OPNsense's firmware run have
# ended. install/install.sh runs the same.
if [ -x /usr/local/opnsense/scripts/filetypes/selfcheck.py ]; then
	/usr/sbin/daemon -f /usr/local/opnsense/scripts/filetypes/selfcheck.py --after install --wait > /dev/null 2>&1 || true
fi
# selfcheck: end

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
# Run by pkg(8) after the files of os-filetypes have been removed. The rules file was taken out and the
# Intrusion Detection's rules reloaded without it in pre-deinstall, while the script that does it was there.
# Kept: the settings in config.xml.
#
# Should pkg run it in an upgrade, where nothing is to go, PKG_UPGRADE is set: the rules, the last Apply and the
# menu stay, and the new package's post-install writes them again.
if [ -n "${PKG_UPGRADE}" ]; then
	exit 0
fi

if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php remove os-filetypes > /dev/null 2>&1 || true
fi

if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_DEINSTALL
fi

# The rules file is not one of the package's files: make_rules.py writes it. Should pre-deinstall not have taken
# it out - configd not answering - the file, its installed copy or its line in installed_rules.yaml is still
# there: the file goes here, and the Intrusion Detection's own reload is run as configd runs it (actions_ids.conf
# [reload]) - not through configd, which the restart above may not have brought up yet - so no drop rule of the
# plugin outlives it.
if [ -f /usr/local/etc/suricata/rules/os-filetypes.rules ] || \
    [ -f /usr/local/etc/suricata/opnsense.rules/os-filetypes.rules ] || \
    grep -qs 'os-filetypes\.rules' /usr/local/etc/suricata/installed_rules.yaml; then
	rm -f /usr/local/etc/suricata/rules/os-filetypes.rules
	if [ -x /usr/local/opnsense/scripts/suricata/installRules.py ]; then
		/usr/local/opnsense/scripts/suricata/installRules.py > /dev/null 2>&1 && pkill -USR2 suricata > /dev/null 2>&1 || true
	fi
fi

# The menu file place-menu.sh wrote is not one of the package's files, so pkg left it, and the
# model's directory with it. The menu is cached by PHP in /var/lib/php/tmp on 26.7, in /tmp before;
# the page as PHP compiled it, in /var/lib/php/cache.
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/FileTypes/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/FileTypes/Menu /usr/local/opnsense/mvc/app/models/OPNsense/FileTypes 2>/dev/null || true
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /tmp/opnsense_menu_cache.xml
find /var/lib/php/cache -maxdepth 1 -iname '*_views_opnsense_filetypes_*' -delete 2> /dev/null || true

# Nor what Python compiles beside a script it imports, which would keep the scripts' directory; nor the last
# Apply, the matches read and the lock in /var/db; nor what the self-update keeps. The plugin's own directories
# go once empty: pkg removes the files it laid down, and not every directory.
rm -rf /usr/local/opnsense/scripts/filetypes/__pycache__ /var/db/os-filetypes /usr/local/share/os-filetypes
for d in /usr/local/opnsense/scripts/filetypes /usr/local/opnsense/mvc/app/library/OPNsense/FileTypes \
    /usr/local/opnsense/mvc/app/controllers/OPNsense/FileTypes /usr/local/opnsense/mvc/app/models/OPNsense/FileTypes \
    /usr/local/opnsense/mvc/app/views/OPNsense/FileTypes; do
	[ -d "${d}" ] && find "${d}" -depth -type d -empty -delete 2> /dev/null
done

echo "File Types removed; its settings stay in config.xml"

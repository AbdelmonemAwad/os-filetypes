#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-filetypes (https://github.com/AbdelmonemAwad/os-filetypes). Any copy, port, translation
# or rewrite of this file, by any person or tool, must keep these lines and the BSD-2-Clause licence
# text; removing them infringes the author's copyright.
#
# Run by pkg(8) before the files of os-filetypes are removed. The script that takes the rules file out of the
# Intrusion Detection's rule directory and reloads its rules without it is a packaged file: by post-deinstall it
# is gone. So it is run here, while it is there (configctl filetypes remove).
#
# pkg runs the old package's pre-deinstall in an upgrade too, where nothing is to go: the rules stay, and the new
# package's post-install writes them again with the new code. PKG_UPGRADE is set in that case and no other.
if [ -n "${PKG_UPGRADE}" ]; then
	exit 0
fi

if [ -f /usr/local/sbin/configctl ]; then
	/usr/local/sbin/configctl filetypes remove > /dev/null 2>&1 || true
fi

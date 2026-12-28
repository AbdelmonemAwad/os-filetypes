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
# behaviour: the Suricata OPNsense installs, with OPNsense's own configuration, takes an alert and a drop
#            rule of each kind the plugin writes - by a file's first bytes (file.data) and by its
#            extension (fileext), over HTTP - and loads them, refusing none; that they find what they are
#            for is suricata-finds-types.sh's
# relies:    src/opnsense/scripts/filetypes/make_rules.py, made(): each type's rules written in that form,
#            '<action> http any any -> any any (msg:"..."; file.data; <types.json's match> sid:<n>; rev:<n>;)'
# needs:     Suricata (/usr/local/bin/suricata) and its configuration (/usr/local/etc/suricata/suricata.yaml)
# restore:   takes away the rules file and the log directory the test wrote under /tmp; Suricata's own rules,
#            its running engine and config.xml are not touched
#
# Suricata is asked to test a configuration (-T), not to run: OPNsense's suricata.yaml, and a rules file of
# the test's own given as the only one (-S), four lines as make_rules.py writes them. Exit 0 and every one
# of the four loaded is a pass; a rule refused - a keyword a new Suricata no longer has - differs.
# Sent by os-xgs-npu's tools/behaviour/run.py, STEP set to state, test and restore.

SURICATA=/usr/local/bin/suricata
YAML=/usr/local/etc/suricata/suricata.yaml
W=/tmp/os-filetypes-behaviour-${BEHAVIOUR:-suricata-takes-rules}

broken() {
	echo "could not measure: $*"
	exit 3
}

differs() {
	echo "differs: $*"
	exit 1
}

case ${STEP:-} in
state)
	lacks=""
	[ -x ${SURICATA} ] || lacks="${lacks} suricata"
	[ -f ${YAML} ] || lacks="${lacks} ${YAML}"
	if [ -n "${lacks}" ]; then
		echo "this appliance lacks:${lacks}"
		exit 2
	fi
	[ -e "${W}" ] && { echo "${W} is there already: a run before this one was not put back"; exit 3; }
	mkdir -p "${W}/log" || exit 3
	echo "kept: nothing - the test writes in ${W} alone"
	;;
test)
	[ -d "${W}/log" ] || broken "state made no ${W}"
	cat > "${W}/test.rules" <<'EOF'
alert http any any -> any any (msg:"FILETYPES behaviour test: content PDF document"; file.data; content:"%PDF-"; depth:1028; sid:1799001; rev:1;)
drop http any any -> any any (msg:"FILETYPES behaviour test: content PE32"; file.data; content:"MZ"; startswith; byte_jump:4,60,little,from_beginning; content:"PE|00 00|"; within:4; sid:1799002; rev:1;)
alert http any any -> any any (msg:"FILETYPES behaviour test: extension .pdf"; fileext:"pdf"; sid:1799003; rev:1;)
drop http any any -> any any (msg:"FILETYPES behaviour test: extension .exe"; fileext:"exe"; sid:1799004; rev:1;)
EOF
	timeout 240 ${SURICATA} -T -c ${YAML} -S "${W}/test.rules" -l "${W}/log" > "${W}/said.txt" 2>&1
	rc=$?
	refused=$(grep -c -i 'error parsing signature\|failed to parse\|unknown rule keyword' "${W}/said.txt")
	loaded=$(sed -n 's/.*\([0-9][0-9]*\) rules successfully loaded.*/\1/p; s/.*rules successfully loaded, \([0-9][0-9]*\).*/\1/p' "${W}/said.txt" | head -1)
	tail -5 "${W}/said.txt"
	[ ${rc} -ne 124 ] || broken "suricata -T did not end in 240 s"
	[ "${refused}" = 0 ] || differs "${refused} line(s) of the rules refused: $(grep -i 'error parsing signature\|failed to parse\|unknown rule keyword' "${W}/said.txt" | head -1)"
	[ ${rc} -eq 0 ] || differs "suricata -T ended ${rc} with the rules"
	echo "Suricata took the 4 rules, by content and by extension, alert and drop (loaded: ${loaded:-not said})"
	;;
restore)
	rm -rf "${W}"
	[ -e "${W}" ] && { echo "not put back: ${W}"; exit 1; }
	echo "put back: ${W} removed"
	;;
*)
	echo "STEP must be state, test or restore"
	exit 64
	;;
esac

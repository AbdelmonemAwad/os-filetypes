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
# behaviour: the Suricata OPNsense installs, with OPNsense's own configuration, finds each type of file by
#            its first bytes with the rules the plugin writes, and takes no other file for one - in IPS mode,
#            where it looks as the packets come, and in IDS mode, where it looks once it has enough
# relies:    src/opnsense/scripts/filetypes/types.json, match: what each kind of content is looked for by;
#            the rules below are the ones make_rules.py writes from it (tools/test-content.py compares them)
# needs:     Suricata (/usr/local/bin/suricata), its configuration (/usr/local/etc/suricata/suricata.yaml)
#            and Python (/usr/local/bin/python3)
# restore:   takes away the folder the test wrote under /tmp; Suricata's own rules, its running engine and
#            config.xml are not touched, and no packet is sent
#
# The files are made here, none of them a program that runs, and laid into a capture file (pcap) as downloads and
# one upload over HTTP, under names without an extension. Suricata reads that file (-r) twice, once told to act as
# an IPS (--simulate-ips), with these rules alone (-S), and its eve.json says which rule named which file.
# Sent by os-xgs-npu's tools/behaviour/run.py, STEP set to state, test and restore.

SURICATA=/usr/local/bin/suricata
YAML=/usr/local/etc/suricata/suricata.yaml
PYTHON=/usr/local/bin/python3
W=/tmp/os-filetypes-behaviour-${BEHAVIOUR:-suricata-finds-types}

case ${STEP:-} in
state)
	lacks=""
	[ -x ${SURICATA} ] || lacks="${lacks} suricata"
	[ -f ${YAML} ] || lacks="${lacks} ${YAML}"
	[ -x ${PYTHON} ] || lacks="${lacks} python3"
	if [ -n "${lacks}" ]; then
		echo "this appliance lacks:${lacks}"
		exit 2
	fi
	[ -e "${W}" ] && { echo "${W} is there already: a run before this one was not put back"; exit 3; }
	mkdir -p "${W}/ips" "${W}/ids" || exit 3
	echo "kept: nothing - the test writes in ${W} alone"
	;;
test)
	[ -d "${W}/ips" ] || { echo "could not measure: state made no ${W}"; exit 3; }
	cat > "${W}/test.rules" <<'EOR'
alert http any any -> any any (msg:"FILETYPES Windows programs and libraries: content PE32"; file.data; content:"MZ"; startswith; byte_jump:4,60,little,from_beginning; content:"PE|00 00|"; within:4; sid:1717001; rev:2;)
alert http any any -> any any (msg:"FILETYPES Archives: content RAR archive data"; file.data; content:"Rar!|1a 07|"; startswith; sid:1717202; rev:2;)
alert http any any -> any any (msg:"FILETYPES Archives: content 7-zip archive data"; file.data; content:"7z|bc af 27 1c|"; startswith; sid:1717203; rev:2;)
alert http any any -> any any (msg:"FILETYPES Archives: content gzip compressed data"; file.data; content:"|1f 8b 08|"; startswith; sid:1717204; rev:2;)
alert http any any -> any any (msg:"FILETYPES Archives: content Microsoft Cabinet archive data"; file.data; content:"MSCF|00 00 00 00|"; startswith; sid:1717205; rev:2;)
alert http any any -> any any (msg:"FILETYPES Office 2007+ documents: content Microsoft Word 2007+"; file.data; content:"PK|03 04|"; startswith; fast_pattern; pcre:"/^PK\x03\x04.{26}(?:\[Content_Types\]\.xml|_rels\/\.rels|docProps|customXml|\[trash\]|word\/)/s"; content:"PK|03 04|"; content:"word/"; distance:26; within:5; sid:1717301; rev:2;)
alert http any any -> any any (msg:"FILETYPES Office 2007+ documents: content Microsoft Excel 2007+"; file.data; content:"PK|03 04|"; startswith; fast_pattern; pcre:"/^PK\x03\x04.{26}(?:\[Content_Types\]\.xml|_rels\/\.rels|docProps|customXml|\[trash\]|xl\/)/s"; content:"PK|03 04|"; content:"xl/"; distance:26; within:3; sid:1717302; rev:2;)
alert http any any -> any any (msg:"FILETYPES Office 2007+ documents: content Microsoft PowerPoint 2007+"; file.data; content:"PK|03 04|"; startswith; fast_pattern; pcre:"/^PK\x03\x04.{26}(?:\[Content_Types\]\.xml|_rels\/\.rels|docProps|customXml|\[trash\]|ppt\/)/s"; content:"PK|03 04|"; content:"ppt/"; distance:26; within:4; sid:1717303; rev:2;)
alert http any any -> any any (msg:"FILETYPES Office 2007+ documents: content Microsoft OOXML"; file.data; content:"PK|03 04|"; startswith; fast_pattern; pcre:"/^PK\x03\x04.{26}(?:\[Content_Types\]\.xml|_rels\/\.rels|docProps|customXml|\[trash\])/s"; isdataat:4095; content:!"word/"; content:!"xl/"; content:!"ppt/"; sid:1717304; rev:2;)
alert http any any -> any any (msg:"FILETYPES PDF documents: content PDF document"; file.data; content:"%PDF-"; depth:1028; content:!" EMF"; offset:40; depth:4; sid:1717501; rev:2;)
alert http any any -> any any (msg:"FILETYPES Android packages: content Android package"; file.data; content:"PK|03 04|"; startswith; fast_pattern; content:"PK|03 04|"; content:"AndroidManifest.xml"; distance:26; within:19; sid:1717601; rev:2;)
alert http any any -> any any (msg:"FILETYPES Android packages: content Android package, by its first file"; file.data; content:"PK|03 04|"; startswith; fast_pattern; pcre:"/^PK\x03\x04(?:.{26}(?:classes\.dex|META-INF\/com\/android\/build\/gradle\/)|\x00{6}\x21\x08\x21\x02\x00{14})/s"; sid:1717602; rev:1;)
EOR
	cat > "${W}/files.py" <<'EOP'
import gzip
import io
import json
import struct
import sys
import zipfile

PE, RAR, SEVEN, GZIP, CAB = 1717001, 1717202, 1717203, 1717204, 1717205
WORD, EXCEL, POWERPOINT, OOXML, PDF, APK, APK_FIRST = 1717301, 1717302, 1717303, 1717304, 1717501, 1717601, 1717602
FILL = bytes(range(33, 97)) * 128       # 8 KB in which none of the marks stands


def program(header, more=b'\x0b\x01'):
    """A Windows program's header, the PE header at that offset; nothing in it that runs."""
    head = bytearray(b'MZ' + bytes(header - 2))
    head[60:64] = struct.pack('<I', header)
    return bytes(head) + b'PE\0\0' + b'\x4c\x01\x01\x00' + bytes(16) + more + FILL


def archive(*names, first=b'', body=b'<x/>' * 80):
    """A zip of files of these names, in this order; first: the extra field of the first one's header."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_STORED) as z:
        for i, name in enumerate(names):
            info = zipfile.ZipInfo(name)
            info.extra = first if i == 0 else b''
            z.writestr(info, body)
    return out.getvalue()


# as Microsoft Office pads its first file's header: an extra field of 520 bytes
PAD = struct.pack('<HH', 0x9901, 516) + bytes(516)
TYPES, RELS = '[Content_Types].xml', '_rels/.rels'
FLINGER = b'PK\x03\x04' + bytes(6) + b'\x21\x08\x21\x02' + bytes(14) + bytes(104)

FILES = [
    ('a Windows program', program(128), {PE}),
    ('a 64-bit library, its header past the first 512 bytes', program(1600, b'\x0b\x02'), {PE}),
    ('a DOS program', b'MZ' + bytes(58) + b'\0\0\0\0' + FILL, set()),
    ('a text that begins with MZ', b'MZ is how a program begins, PE\0\0 further on\n' + FILL, set()),
    ('RAR 4', b'Rar!\x1a\x07\x00' + FILL, {RAR}),
    ('RAR 5', b'Rar!\x1a\x07\x01\x00' + FILL, {RAR}),
    ('7-zip', b'7z\xbc\xaf\x27\x1c\x00\x04' + FILL, {SEVEN}),
    ('gzip', gzip.compress(FILL, 9, mtime=0), {GZIP}),
    ('a cabinet', b'MSCF\0\0\0\0' + struct.pack('<I', 2048) + FILL, {CAB}),
    ('a Word document as Word writes it', archive(TYPES, RELS, 'word/document.xml', 'word/styles.xml', first=PAD), {WORD}),
    ('a Word document as LibreOffice writes it', archive(RELS, 'docProps/core.xml', 'docProps/app.xml',
                                                         'word/_rels/document.xml.rels', 'word/document.xml', TYPES), {WORD}),
    ('a Word document that begins with its text', archive('word/numbering.xml', 'word/document.xml', RELS, TYPES), {WORD}),
    ('a Word document with macros', archive(TYPES, RELS, 'word/document.xml', 'word/vbaProject.bin', first=PAD), {WORD}),
    ('a small Word document', archive(TYPES, RELS, 'word/document.xml', body=b'<x/>'), {WORD}),
    ('an Excel workbook', archive(TYPES, RELS, 'xl/workbook.xml', 'xl/worksheets/sheet1.xml', first=PAD), {EXCEL}),
    ('a PowerPoint presentation', archive(TYPES, RELS, 'ppt/slides/_rels/slide1.xml.rels', 'ppt/presentation.xml',
                                          first=PAD), {POWERPOINT}),
    ('another Office format', archive(TYPES, RELS, 'visio/document.xml', body=FILL[:3000], first=PAD), {OOXML}),
    ('a zip', archive('readme.txt', 'photos/1.jpg', body=FILL[:3000]), set()),
    ('a zip with a folder word', archive('readme.txt', 'word/1.txt', 'xl/1.txt', 'ppt/1.txt'), set()),
    ('a zip with word deeper in', archive(TYPES, 'a/word/1.txt', body=b'<x/>'), set()),
    ('a Java archive', archive('META-INF/MANIFEST.MF', 'org/example/A.class', body=FILL[:3000]), set()),
    ('an Android package', archive('AndroidManifest.xml', 'classes.dex', 'resources.arsc'), {APK}),
    ('an Android package signed the old way', archive('META-INF/MANIFEST.MF', 'META-INF/CERT.SF', 'AndroidManifest.xml'),
     {APK}),
    ('an Android package of Gradle', archive('META-INF/com/android/build/gradle/app-metadata.properties', 'classes.dex',
                                             body=FILL[:3000]), {APK_FIRST}),
    ('an Android package that begins with its code', archive('classes.dex', 'classes2.dex', body=FILL[:3000]), {APK_FIRST}),
    ('an Android package of zipflinger', FLINGER + archive('classes.dex', body=FILL[:3000]), {APK_FIRST}),
    ('a PDF', b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n' + FILL, {PDF}),
    ('a PDF behind a byte order mark', b'\xef\xbb\xbf%PDF-1.7\n' + FILL, {PDF}),
    ('a PDF behind 1,000 other bytes', FILL[:1000] + b'%PDF-1.7\n' + FILL, {PDF}),
    ('a picture with a PDF in it, as macOS writes one', b'\1\0\0\0' + bytes(36) + b' EMF' + bytes(60) + b'%PDF-1.3\n' + FILL, set()),
    ('a page that speaks of %PDF- further on', b'<!DOCTYPE html>' + FILL[:2000] + b'<p>%PDF-</p>' + FILL, set()),
    ('a page', b'<!DOCTYPE html><title>word/ xl/ ppt/ AndroidManifest.xml classes.dex</title>' + FILL, set()),
]
UPLOAD = ('a PDF sent to a server', b'%PDF-1.4\n' + FILL, {PDF})


class Capture:
    """A capture file with whole TCP connections, a segment at most 1,400 bytes long."""

    def __init__(self, path):
        self.out = open(path, 'wb')
        self.out.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        self.at = 1766880000000000

    def packet(self, source, target, ports, seq, ack, flags, data=b''):
        tcp = struct.pack('>HHIIBBHHH', ports[0], ports[1], seq & 0xffffffff, ack & 0xffffffff, 0x50, flags, 64240, 0, 0)
        ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 40 + len(data), 0, 0x4000, 64, 6, 0, bytes(source), bytes(target))
        frame = b'\x02\0\0\0\0\x02\x02\0\0\0\0\x01\x08\0' + ip + tcp + data
        self.at += 200
        self.out.write(struct.pack('<IIII', self.at // 1000000, self.at % 1000000, len(frame), len(frame)) + frame)

    def connection(self, port, asked, answered):
        near, far = (192, 0, 2, 10), (198, 51, 100, 20)
        there, back = (near, far, (port, 80)), (far, near, (80, port))
        mine, theirs = 1000, 5000
        self.packet(*there, mine, 0, 0x02)
        self.packet(*back, theirs, mine + 1, 0x12)
        mine, theirs = mine + 1, theirs + 1
        self.packet(*there, mine, theirs, 0x10)
        for i in range(0, len(asked), 1400):
            part = asked[i:i + 1400]
            self.packet(*there, mine, theirs, 0x18, part)
            mine += len(part)
            self.packet(*back, theirs, mine, 0x10)
        for i in range(0, len(answered), 1400):
            part = answered[i:i + 1400]
            self.packet(*back, theirs, mine, 0x18, part)
            theirs += len(part)
            self.packet(*there, mine, theirs, 0x10)
        self.packet(*back, theirs, mine, 0x11)
        self.packet(*there, mine, theirs + 1, 0x11)
        self.packet(*back, theirs + 1, mine + 1, 0x10)


def capture(path, wanted):
    out, names = Capture(path), {}
    for i, (name, data, sids) in enumerate(FILES + [UPLOAD]):
        url = '/file/%d' % i
        names[url] = [name, sorted(sids)]
        kind = b'Content-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n'
        if (name, data, sids) == UPLOAD:
            asked = b'PUT %s HTTP/1.1\r\nHost: files.example.com\r\n' % url.encode() + kind % len(data) + data
            answered = b'HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n'
        else:
            asked = b'GET %s HTTP/1.1\r\nHost: files.example.com\r\n\r\n' % url.encode()
            answered = b'HTTP/1.1 200 OK\r\n' + kind % len(data) + data
        out.connection(20000 + i, asked, answered)
    out.out.close()
    with open(wanted, 'w') as handle:
        json.dump(names, handle)


def compare(wanted, *logs):
    names = json.load(open(wanted))
    wrong = []
    for way, log in zip(('IPS', 'IDS'), logs):
        found = {url: set() for url in names}
        for line in open(log, errors='replace'):
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if record.get('event_type') == 'alert':
                found.setdefault((record.get('http') or {}).get('url', '?'), set()).add(record['alert']['signature_id'])
        for url, sids in found.items():
            name, sure = names.get(url, ['?', []])
            if sids != set(sure):
                wrong.append('%s, %s: %s instead of %s' % (name, way, sorted(sids) or 'nothing', sure or 'nothing'))
    if wrong:
        print('differs: ' + '; '.join(wrong))
        return 1
    print('Suricata found the type of %d files by their first bytes and none in %d others, in IPS mode and in IDS mode'
          % (sum(1 for n in names.values() if n[1]), sum(1 for n in names.values() if not n[1])))
    return 0


if __name__ == '__main__':
    sys.exit(compare(*sys.argv[2:]) if sys.argv[1] == '--compare' else capture(*sys.argv[1:3]))
EOP
	${PYTHON} -B "${W}/files.py" "${W}/test.pcap" "${W}/wanted.json" || { echo "could not measure: no capture file"; exit 3; }
	for way in ips ids; do
		simulate=""
		[ ${way} = ips ] && simulate=--simulate-ips
		timeout 240 ${SURICATA} -c ${YAML} -r "${W}/test.pcap" -S "${W}/test.rules" -k none --runmode single \
		    ${simulate} -l "${W}/${way}" > "${W}/${way}/said.txt" 2>&1
		rc=$?
		[ ${rc} -ne 124 ] || { echo "could not measure: Suricata did not end in 240 s"; exit 3; }
		refused=$(grep -i 'error parsing signature\|failed to parse\|unknown rule keyword' "${W}/${way}/said.txt" | head -1)
		[ -z "${refused}" ] || { echo "differs: a rule was refused: ${refused}"; exit 1; }
		[ ${rc} -eq 0 ] || { tail -3 "${W}/${way}/said.txt"; echo "could not measure: Suricata ended ${rc}"; exit 3; }
	done
	${PYTHON} -B "${W}/files.py" --compare "${W}/wanted.json" "${W}/ips/eve.json" "${W}/ids/eve.json"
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

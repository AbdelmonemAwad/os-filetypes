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
"""matches.py: the alerts of the plugin's rules, read as Services: Intrusion Detection: Alerts reads them, one row a
file - in a temporary root (tools/fakebox.py), with `configctl ids query alerts` answered as OPNsense's
queryAlertLog.py answers it: eve.json's alerts with the alert's sid, action and signature made fields of their own,
the newest first, LIMIT at the most, total_rows past the limit when there were more; from 26.7.11 on those that hold
the words asked for, before it those a field/regular expression matches, a word alone passed over and the filters
taken named in the answer.

What is checked: the query as configd is asked it - the limit, the offset, the word every rule's message begins
with, the current log; by an OPNsense before 26.7.11 the newest alerts of every rule taken where they are all there
are, else a second query, by the filter on alert_sid that holds the block's ids alone, in what is left of the time;
an answer with none of these alerts while the end of eve.json holds one taken as no answer, and as none where it
holds none, or another file's of such an id; the lab's three cases (2026-11-19): a file matched by its content and
its extension in one row, a document with macros matched by Office's content and its own extension in one row of two
types, a blocked file Blocked and its drop record not counted again; another file's alert in the answer left out;
the network's text kept as text, its control characters out and its length bounded; libhtp's placeholder for the URI
of a request Suricata did not see given as no URL and no file's name (the lab's row, 2026-11-29); today and blocked
today by the firewall's clock, pinned to noon of the runner's day so that no row crosses midnight under the test,
and at the firewall's midnight itself the rows of its new day, not those of the last 24 hours; more when the answer
had more, and the day's count said to be a part of it where every row read is of today; the answer kept and read
again while eve.json has not changed, and asked again once it has, or where an earlier version kept it by another
filter; and every answer that is no object - an empty list, nothing, an error text, a timeout - said, with no row.

    python3 tools/test-matches.py"""
import io
import json
import os
import sys
import time
import types

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakebox import Box, check, done                                    # noqa: E402
import common                                                            # noqa: E402
import matches                                                           # noqa: E402

catalogue = common.load_types()
box = Box()


def noon():
    """Noon of the runner's own day, by its own clock."""
    day = time.localtime()
    return int(time.mktime((day.tm_year, day.tm_mon, day.tm_mday, 12, 0, 0, 0, 0, -1)))


# The moment the rows are dated from, and the clock matches.py counts the firewall's day by, are one:
# noon of the runner's day, hours from either midnight. Taken from time.time() instead, a run in the
# first minute after midnight dated the xlsm row, at NOW - 60, the day before, and today came to one
# row and not two (a run of pull request 8 at 00:00:52 UTC); a run that crossed midnight while it ran
# would count by the next day. matches.py reads only time() and localtime() of time, and monotonic(),
# which times the query and is no date.
NOW = noon()
matches.time = types.SimpleNamespace(time=lambda: float(NOW), localtime=time.localtime, monotonic=time.monotonic)


def day_start(at):
    """The first second of the day `at` falls on, by the runner's clock: found by halving the two days before `at`
    down to one second, not taken as 00:00:00, since a daylight-saving change at midnight starts its day at 01:00."""
    day, before, start = time.localtime(at)[:3], at - 2 * 86400, at
    while start - before > 1:
        middle = (before + start) // 2
        if time.localtime(middle)[:3] == day:
            start = middle
        else:
            before = middle
    return start


def stamp(at):
    return time.strftime('%Y-%m-%dT%H:%M:%S.123456+0000', time.gmtime(at))


def alert(sid, action='allowed', flow=1, tx=0, at=NOW, url='/sample.exe', event='alert', **extra):
    record = {'timestamp': stamp(at), 'flow_id': flow, 'tx_id': tx, 'in_iface': 'igc1', 'event_type': event,
              'src_ip': '192.0.2.2', 'src_port': 8000, 'dest_ip': '198.51.100.20', 'dest_port': 50001, 'proto': 'TCP',
              'app_proto': 'http', 'direction': 'to_client', 'alert': 'FILETYPES x', 'alert_sid': sid,
              'alert_action': action, 'http': {'hostname': '192.0.2.2', 'url': url, 'status': 200},
              'filepos': 1000 + sid % 1000, 'fileid': ''}
    record.update(extra)
    return record


def answer(rows, total=None, **older):
    """queryAlertLog.py's answer; up to 26.7.10 with the filters it took (filters={...})."""
    return dict({'rows': rows, 'total_rows': len(rows) if total is None else total, 'origin': 'eve.json'}, **older)


def run(argv=()):
    out = io.StringIO()
    real = sys.stdout
    sys.stdout = out
    try:
        status = matches.main(list(argv))
    finally:
        sys.stdout = real
    return status, json.loads(out.getvalue())


def eve(text):
    box.write('EVE', text)
    st = os.stat(common.EVE)
    os.utime(common.EVE, ns=(st.st_atime_ns, st.st_mtime_ns + 1000000000))


check('the filter up to 26.7.10: alert_sid, the block\'s first four digits and any three', matches.sid_filter(catalogue),
      'alert_sid/1717[0-9][0-9][0-9]$')
import re                                                                # noqa: E402
pattern = re.compile(matches.sid_filter(catalogue).split('/', 1)[1])
check('the filter as queryAlertLog.py uses it (re.match on the sid as text): the block\'s ids, no other',
      [s for s in (1717000, 1717001, 1717999, 17170000, 171700000, 1718000, 2717001, 1716999) if pattern.match(str(s))],
      [1717000, 1717001, 1717999])

WORD, SIDS = 'ids query alerts 500 0 FILETYPES ', 'ids query alerts 500 0 alert_sid/1717[0-9][0-9][0-9]$ '
eve('{"event_type": "alert"}\n')
box.answers[('ids', 'query', 'alerts')] = answer([
    alert(1717011, 'blocked', flow=7, at=NOW - 5),                          # exe by extension
    alert(1717001, 'blocked', flow=7, at=NOW - 5),                          # exe by content
    alert(1717001, 'blocked', flow=7, tx=None, at=NOW - 5, event='drop', url=None),  # its drop record, no tx
    alert(1717413, 'allowed', flow=8, at=NOW - 60, url='/report.xlsm'),     # xlsm by its extension (macros)
    alert(1717302, 'allowed', flow=8, at=NOW - 60, url='/report.xlsm'),     # and by Excel's content (office)
    alert(2013504, 'allowed', flow=9, at=NOW - 61),                         # another file's rule
    alert(1717511, 'allowed', flow=10, at=NOW - 86400 * 2, url='/old.pdf'),  # two days ago
])
status, got = run()
check('the query: configd asked once, as Alerts asks it - 500, from 0, the rules\' word, the current log',
      box.asked(), [WORD])
check('exit 0, read', (status, got['read'], 'error' in got), (0, True, False))
check('three rows: one a file, the newest first; the drop record and another file\'s alert left out',
      [(r['types'], r['action']) for r in got['rows']],
      [(['programs'], 'blocked'), (['macros', 'office'], 'logged'), (['pdf'], 'logged')])
first = got['rows'][0]
check('a file matched by its extension and its content: both in its row',
      [(m['kind'], m['value']) for m in first['matched']], [('extension', 'exe'), ('content', 'PE32')])
check('its row: the time, the ends, the address, the file\'s name',
      (first['time'], first['src'], first['src_port'], first['dest'], first['dest_port'], first['host'], first['url'],
       first['file'], first['direction']),
      (NOW - 5, '192.0.2.2', 8000, '198.51.100.20', 50001, '192.0.2.2', '/sample.exe', 'sample.exe', 'to_client'))
check('a document with macros: Office\'s content and the macros\' extension, one row of two types',
      [(m['type'], m['kind'], m['value']) for m in got['rows'][1]['matched']],
      [('macros', 'extension', 'xlsm'), ('office', 'content', 'Microsoft Excel 2007+')])
check('today and blocked today, by the firewall\'s clock, the whole of them',
      (got['today'], got['blocked_today'], got['more'], got['today_more']), (2, 1, False, False))

box.forget()
status, got = run(['--summary'])
check('--summary, eve.json unchanged: the kept answer, configd not asked, no rows',
      (box.asked(), 'rows' in got, got['today'], got['blocked_today']), ([], False, 2, 1))
eve('{"event_type": "alert"}\n{"event_type": "stats"}\n')
box.answers[('ids', 'query', 'alerts')] = answer([alert(1717611, 'allowed', flow=11, url='/app.apk')], total=501)
box.forget()
status, got = run()
check('eve.json grown: asked again', (len(box.asked()), [r['types'] for r in got['rows']]), (1, [['android']]))
check('more: the answer had more than its rows, all of today - the day\'s count is a part of it', (got['more'], got['today'],
                                                                                                    got['today_more']),
      (True, 1, True))
box.write(os.path.join(common.STATE, 'matches.json'), json.dumps({
    'key': matches.eve_key(), 'filter': matches.sid_filter(catalogue), 'rows': [], 'more': False}))
box.forget()
status, got = run()
check('an answer an earlier version kept by its own filter: not taken, asked again', (box.asked(), len(got['rows'])), ([WORD], 1))
eve('{"event_type": "alert"}\n' * 2)
box.answers[('ids', 'query', 'alerts')] = answer([alert(1717611, flow=11, url='/app.apk'),
                                                  alert(1717611, flow=12, url='/app.apk', at=NOW - 86400)], total=501)
status, got = run(['--summary'])
check('more, the oldest of the rows of yesterday: the day\'s count is whole', (got['more'], got['today'], got['today_more']),
      (True, 1, False))

# OPNsense up to 26.7.10: the word passed over, the filters it took named
box.answers.clear()
eve('{"event_type": "alert"}\n' * 3)
box.answers[('ids', 'query', 'alerts')] = answer([alert(2013504, flow=9), alert(1717001, flow=10)], filters={})
box.forget()
status, got = run()
check('up to 26.7.10, no more alerts than the answer holds: asked once, the plugin\'s row taken from them',
      (box.asked(), [r['types'] for r in got['rows']], got['more']), ([WORD], [['programs']], False))
eve('{"event_type": "alert"}\n' * 4)
box.answers.clear()
box.answers[('ids', 'query', 'alerts', '500', '0', 'FILETYPES')] = answer([alert(2013504, flow=9)], total=501, filters={})
box.answers[('ids', 'query', 'alerts', '500', '0', matches.sid_filter(catalogue))] = answer(
    [alert(1717501, flow=10, url='/a.pdf')], filters={'alert_sid': '1717[0-9][0-9][0-9]$'})
asked_for = []
real_run = common.run
common.run = lambda argv, timeout, stdin=None: (asked_for.append(timeout), real_run(argv, timeout, stdin))[1]
ticks = iter((0.0, 30.5))
matches.time.monotonic = lambda: next(ticks)
box.forget()
status, got = run()
common.run, matches.time.monotonic = real_run, time.monotonic
check('up to 26.7.10, more alerts than the answer holds: asked again by the signature ids, in what is left of the time',
      (box.asked(), [r['types'] for r in got['rows']], asked_for), ([WORD, SIDS], [['pdf']], [40, 10]))
box.answers.clear()


# an answer with none of these alerts, and the log
def logged(sid, signature, event='alert'):
    """An alert as Suricata writes it to eve.json."""
    return '{"timestamp":"%s","flow_id":1,"event_type":"%s","alert":{"action":"allowed","gid":1,"signature_id":%d,' \
           '"rev":1,"signature":"%s","category":"","severity":3}}\n' % (stamp(NOW), event, sid, signature)


box.answers[('ids', 'query', 'alerts')] = answer([])
OURS, OTHER = logged(1717001, 'FILETYPES Windows programs and libraries: content PE32'), logged(2013504, 'ET POLICY x')
found = []
for text in (OTHER + OURS + OTHER, OTHER, logged(1717001, 'my own rule'), logged(1717201, 'FILETYPES Archives: content Zip'),
             logged(1717001, 'FILETYPES x', 'drop'), OTHER + OURS.rstrip('\n'),
             OURS + OTHER * (matches.LOG_END // len(OTHER) + 1)):
    eve(text)
    status, got = run()
    found.append((status, got['read'], got['rows'], 'error' in got))
check('no alert of these rules in the answer: no answer where eve.json holds one - and none matched where it holds '
      'another rule\'s, one of another file with such an id, one of an id no longer written, a drop record, half a line, '
      'or one further back than is read', found, [(0, False, [], True)] + [(0, True, [], False)] * 6)
eve(OURS)
key = matches.eve_key()
check('eve.json rotated since the query, or gone: nothing said of it',
      (matches.in_log(catalogue, key), matches.in_log(catalogue, [key[0] + 1] + key[1:]),
       (box.remove('EVE'), matches.in_log(catalogue, key))[1]), (True, False, False))

hostile = '/x.exe?<img src=x onerror=alert(1)>\x01\x1b' + 'a' * 400
eve('{"event_type": "alert"}\n' * 3)
box.answers[('ids', 'query', 'alerts')] = answer([alert(1717011, url=hostile, flow=12,
                                                       files=[{'filename': 'résumé\x07.exe'}])])
status, got = run()
row = got['rows'][0]
check('what the network sent kept as text: control characters out, at most 300 characters, the file\'s own name',
      (len(row['url']) <= 300, '\x01' in row['url'] or '\x1b' in row['url'], row['url'].startswith('/x.exe?<img'),
       row['file']), (True, False, True, 'résumé .exe'))

# the lab's row (2026-11-29, the second XGS 3300): a docx in a connection already open when Suricata started, its
# request not seen - libhtp's placeholder for its URI logged as the URL and as the file's name
NOT_SEEN = '/libhtp::request_uri_not_seen'
eve('{"event_type": "alert"}\n' * 4)
box.answers[('ids', 'query', 'alerts')] = answer([
    alert(1717301, flow=13, url=NOT_SEEN, files=[{'filename': NOT_SEEN}]),
    alert(1717301, flow=14, url=NOT_SEEN),
    alert(1717311, flow=15, url='/libhtp::request_uri_not_seen.docx'),
])
status, got = run()
check('a request Suricata did not see: no URL and no file\'s name, not libhtp\'s placeholder for them; the host kept, '
      'and a name that only holds its text kept as it is',
      [(r['url'], r['file'], r['host']) for r in got['rows']],
      [('', '', '192.0.2.2'), ('', '', '192.0.2.2'),
       ('/libhtp::request_uri_not_seen.docx', 'libhtp::request_uri_not_seen.docx', '192.0.2.2')])

for name, given in (('an empty list', []), ('nothing', ''), ('an error text', 'Action not found'),
                    ('an object without rows', {'error': 'x'}), ('a timeout', None)):
    eve('{"event_type": "alert"}\n' * (5 + len(name)))
    box.answers[('ids', 'query', 'alerts')] = given
    status, got = run()
    check('the query answered %s: said, no row, exit 0' % name, (status, got['read'], got['rows'], 'error' in got),
          (0, False, [], True))

box.remove('EVE')
box.answers[('ids', 'query', 'alerts')] = answer([])
box.forget()
status, got = run()
check('no eve.json (the Intrusion Detection never ran): asked, read, nothing', (len(box.asked()), got['read'], got['rows']),
      (1, True, []))

check('epoch(): Suricata\'s stamp with its offset', (matches.epoch('2026-11-19T20:42:17.123456+0000'),
      matches.epoch('2026-11-19T23:42:17.1+0300'), matches.epoch('garbage')), (1795120937, 1795120937, None))
check('counts(): only the firewall\'s day', matches.counts([{'time': NOW, 'action': 'blocked'},
                                                          {'time': NOW - 86400 * 3, 'action': 'blocked'},
                                                          {'time': None, 'action': 'blocked'}]), (1, 1))
# The day's boundary, which the pinned clock keeps the rows above away from: half a minute past the firewall's
# midnight, a row half a minute before it is the day before's, and the two after it are today's.
MIDNIGHT = day_start(NOW)
check('counts() at the firewall\'s midnight: the rows of its new day, not those of the last 24 hours',
      matches.counts([{'time': MIDNIGHT - 30, 'action': 'blocked'}, {'time': MIDNIGHT + 5, 'action': 'blocked'},
                      {'time': MIDNIGHT + 20, 'action': 'logged'}], when=MIDNIGHT + 30), (2, 1))

sys.exit(done())

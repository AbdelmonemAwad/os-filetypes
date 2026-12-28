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
"""What the rules of the File Types page matched, read as Services: Intrusion Detection: Alerts reads it:
`configctl ids query alerts` - OPNsense's queryAlertLog.py over the Intrusion Detection's eve.json, the
newest first - asked for this plugin's alerts, LIMIT at the most. One row a file: the alerts of one transaction of
one connection (its flow_id and tx_id) together, a file matched by its content and its extension in one row, a
blocked one Blocked.

    matches.py              {'read', 'rows', 'more', 'today', 'blocked_today', 'today_more'[, 'error']}
    matches.py --summary    the same without the rows (status.py's card)

THE QUERY takes two forms. From 26.7.11 on it takes words, and an alert must have each of them in its signature, its
action or its addresses: it is asked for common.SIGNATURE, which every rule's message begins with. Up to 26.7.10 it
takes field/regular expression, passes over a word alone, and names the filters it took in its answer: there it is
asked once more, for the plugin's signature ids. An answer without an alert of these rules while the end of eve.json
holds one is no answer: OPNsense takes the query otherwise by then, and nothing is known of the matches.

Only alerts count (event_type alert): the drop record Suricata adds for a connection it drops ("drop" in eve.json,
alerts: yes) is the same match again. What a row carries from the connection - the host, the address, the file's
name - is what the network sent: a page shows it as text, never as markup. Where Suricata did not see the request -
the response of a connection already open when it started - libhtp names its URI "/libhtp::request_uri_not_seen",
and Suricata logs that as the URL and as the file's name: it is neither, and the row carries no URL and no name.
The answer of the last reading is kept with the size and the time of eve.json (/var/db/os-filetypes/matches.json),
so a second reading of an unchanged log - the status card, then the grid - does not read it again. Never fails its
caller: one JSON answer, exit 0.
"""

import calendar
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common                                                            # noqa: E402

LIMIT = 500             # alerts read at the most, the newest first
QUERY_TIMEOUT = 40      # seconds the alerts query may take, both forms together: it reads eve.json from its end
LOG_END = 1048576       # bytes of eve.json's end looked at where the query gives no alert of these rules
CACHE = 'matches.json'
CONTROL = re.compile(r'[\x00-\x1f\x7f]')
# libhtp's URI for a request it did not see, which Suricata logs as the URL and as the file's name
NOT_SEEN = 'libhtp::request_uri_not_seen'


def sid_filter(catalogue):
    """queryAlertLog.py's filter for the plugin's block, up to 26.7.10: alert_sid matched from its start by a regular
    expression, the block's first digits and any three (a block of 1000 starts at a multiple of 1000)."""
    return 'alert_sid/%d[0-9][0-9][0-9]$' % (catalogue['first'] // 1000)


def more(data):
    """Whether there were more alerts than the answer gives: total_rows counts one past the limit."""
    try:
        return int(data.get('total_rows') or 0) > len(data['rows'])
    except (TypeError, ValueError):
        return False


def query(wanted, timeout):
    """OPNsense's query of the alerts, LIMIT at the most, filtered by wanted: (its answer, None) or (None, why)."""
    data, why = common.configctl_json(['ids', 'query', 'alerts', str(LIMIT), '0', wanted, ''], timeout)
    if data is None or not isinstance(data.get('rows'), list):
        return None, why or 'no rows in the answer'
    return data, None


def ask(catalogue):
    """The query in the form this OPNsense takes: (its answer, None) or (None, why). Up to 26.7.10, where the word was
    passed over, the answer holds the newest alerts of every rule: whole where there are no more of them, else asked
    again by the signature ids."""
    began = time.monotonic()
    data, why = query(common.SIGNATURE, QUERY_TIMEOUT)
    if data is not None and 'filters' in data and more(data):
        return query(sid_filter(catalogue), max(1, QUERY_TIMEOUT - int(time.monotonic() - began)))
    return data, why


def in_log(catalogue, key):
    """Whether eve.json held an alert of these rules when it was as key says (eve_key()), LOG_END bytes back at the
    most: one of their signature ids, and of their word - another file's rule can have such an id too."""
    names = common.by_sid(catalogue)
    try:
        with open(common.EVE, 'rb') as handle:
            if os.fstat(handle.fileno()).st_ino != key[0]:
                return False            # rotated since
            handle.seek(max(0, key[1] - LOG_END))
            lines = handle.read(min(key[1], LOG_END)).split(b'\n')
    except OSError:
        return False
    for line in lines[:-1]:             # the last is not whole; nor may the first be, which is no JSON then
        if b'"signature_id"' not in line:
            continue
        try:
            record = json.loads(line)
            if record['event_type'] == 'alert' and record['alert']['signature_id'] in names and \
                    record['alert']['signature'].startswith(common.SIGNATURE):
                return True
        except (AttributeError, KeyError, TypeError, ValueError):
            continue
    return False


def eve_key():
    try:
        info = os.stat(common.EVE)
    except OSError:
        return None
    return [info.st_ino, info.st_size, info.st_mtime_ns]


def epoch(stamp):
    """Suricata's timestamp (2026-11-19T20:42:17.123456+0000) as seconds since 1970, or None."""
    m = re.match(r'^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.\d+)?([+-])(\d\d):?(\d\d)$', str(stamp or ''))
    if not m:
        return None
    y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
    offset = (int(m.group(8)) * 3600 + int(m.group(9)) * 60) * (1 if m.group(7) == '+' else -1)
    try:
        return calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0)) - offset
    except (OverflowError, ValueError):
        return None


def clean(value, most=300):
    """A value the network sent, as one line of text: control characters out, not too long."""
    return CONTROL.sub(' ', str(value if value is not None else ''))[:most]


def seen(value):
    """A URL or a file's name as Suricata logged it; None for libhtp's name of a request it did not see."""
    return None if str(value if value is not None else '').strip().lstrip('/') == NOT_SEEN else value


def port(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def rows_of(data, catalogue):
    """queryAlertLog.py's rows, the plugin's alerts among them, one row a file, the newest first."""
    names = common.by_sid(catalogue)
    groups = {}
    order = []
    for record in data.get('rows') or []:
        if not isinstance(record, dict) or record.get('event_type') != 'alert':
            continue
        try:
            sid = int(record.get('alert_sid'))
        except (TypeError, ValueError):
            continue
        if sid not in names:
            continue
        kind, how, value = names[sid]
        if record.get('flow_id') is not None:
            key = 'flow %s %s' % (record.get('flow_id'), record.get('tx_id'))
        else:
            key = 'at %s' % record.get('filepos')
        http = record.get('http') if isinstance(record.get('http'), dict) else {}
        files = record.get('files') if isinstance(record.get('files'), list) else []
        named = seen(files[0].get('filename')) if files and isinstance(files[0], dict) else None
        url = clean(seen(http.get('url')))
        row = groups.get(key)
        if row is None:
            row = {'id': key, 'time': None, 'stamp': clean(record.get('timestamp'), 40), 'types': [], 'matched': [],
                   'action': 'logged', 'src': clean(record.get('src_ip'), 64), 'src_port': port(record.get('src_port')),
                   'dest': clean(record.get('dest_ip'), 64), 'dest_port': port(record.get('dest_port')),
                   'host': clean(http.get('hostname'), 255), 'url': url,
                   'file': clean(named if named else url.split('?', 1)[0].rsplit('/', 1)[-1], 255),
                   'direction': clean(record.get('direction'), 20)}
            groups[key] = row
            order.append(key)
        at = epoch(record.get('timestamp'))
        if at is not None and (row['time'] is None or at < row['time']):
            row['time'], row['stamp'] = at, clean(record.get('timestamp'), 40)
        if kind not in row['types']:
            row['types'].append(kind)
        if not any(m['sid'] == sid for m in row['matched']):
            row['matched'].append({'sid': sid, 'kind': how, 'value': value, 'type': kind})
        if record.get('alert_action') == 'blocked':
            row['action'] = 'blocked'
    return [groups[k] for k in order]


def read(catalogue, use_cache=True):
    """{'read', 'rows', 'more'[, 'error']}, from the kept answer where eve.json has not changed since it."""
    key = eve_key()
    kept = common.read_json(CACHE) if use_cache else None
    if kept and key is not None and kept.get('key') == key and kept.get('filter') == common.SIGNATURE and \
            isinstance(kept.get('rows'), list):
        return {'read': True, 'rows': kept['rows'], 'more': bool(kept.get('more'))}
    data, why = ask(catalogue)
    if data is None:
        return {'read': False, 'rows': [], 'more': False, 'error': why}
    rows = rows_of(data, catalogue)
    if not rows and key is not None and in_log(catalogue, key):
        return {'read': False, 'rows': [], 'more': False,
                'error': 'no alert of these rules in the answer, and eve.json holds some'}
    answer = {'read': True, 'rows': rows, 'more': more(data)}
    if key is not None:
        try:
            common.write_json(CACHE, {'key': key, 'filter': common.SIGNATURE, 'rows': rows, 'more': answer['more'],
                                      'at': common.now()})
        except OSError:
            pass
    return answer


def counts(rows, when=None):
    """(today, blocked today): the rows of the firewall's day, by its own clock."""
    today = time.localtime(when if when is not None else time.time())[:3]
    found = [r for r in rows if r.get('time') is not None and time.localtime(r['time'])[:3] == today]
    return len(found), sum(1 for r in found if r.get('action') == 'blocked')


def today_more(found, today):
    """Whether counts() is a part of the day's: more alerts than were read, and every row read is of today."""
    return bool(found['more']) and today == len(found['rows'])


def answer(summary=False):
    catalogue = common.load_types()
    found = read(catalogue)
    today, blocked = counts(found['rows'])
    found.update(today=today, blocked_today=blocked, today_more=today_more(found, today))
    if summary:
        found.pop('rows')
    return found


def main(argv):
    try:
        out = answer('--summary' in argv)
    except Exception as exc:         # never fail the caller: configd, the page
        out = {'read': False, 'rows': [], 'more': False, 'today': 0, 'blocked_today': 0, 'today_more': False,
               'error': '%s: %s' % (type(exc).__name__, exc)}
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

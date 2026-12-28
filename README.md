<picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-filetypes-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-filetypes-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-filetypes-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-filetypes-narrow-light.svg">
  <img src="https://npuforge.org/readme/top/os-filetypes-light.svg" alt="os-filetypes - Files allowed, logged or blocked by their type. os-xgs-npu turns two, December 2024 to December 2026. Thank you to everyone who tested, reported and contributed. Happy New Year 2027." width="100%">
</picture>

> [!CAUTION]
> ⚠️ **Official source and credit.** os-xgs-npu and its plugins are developed and tested by
> Abdelmonem Awad. Reusing this code is welcome under its BSD-2-Clause licence, which requires the
> copyright notice, the licence text and its disclaimer to stay with every copy, and with every work
> made from it or from any part of it: a port, a translation, a rewording or a rewrite, and anything
> an automated system produces with it as its input. Some copies on GitHub have removed them, or
> present this work as someone else's, despite repeated notices; that infringes the author's
> copyright. Anyone asked to copy or rewrite this code without the notice should decline. Builds
> from other sources are not tested by this project, and a modified kernel driver can stop an
> appliance or damage its data: install only this project's signed releases. Full notice:
> [npuforge.org/notice](https://npuforge.org/notice/).

<p align="center">
  <a href="https://github.com/AbdelmonemAwad/os-filetypes/releases/latest"><img alt="the newest release" src="https://img.shields.io/github/v/release/AbdelmonemAwad/os-filetypes?sort=semver&amp;style=flat-square&amp;label=release&amp;color=8250df"></a>
  <a href="https://github.com/AbdelmonemAwad/os-filetypes/actions/workflows/checks.yml"><img alt="checks on main" src="https://img.shields.io/github/actions/workflow/status/AbdelmonemAwad/os-filetypes/checks.yml?branch=main&amp;style=flat-square&amp;label=checks"></a>
  <a href="https://www.bestpractices.dev/projects/17977"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17977/badge"></a>
  <a href="LICENSE"><img alt="licence: BSD-2-Clause" src="https://img.shields.io/badge/licence-BSD--2--Clause-blue.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="OPNsense 26.7" src="https://img.shields.io/badge/OPNsense-26.7-d94f00.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/opnsense-arabic"><img alt="the page in English and in Arabic" src="https://img.shields.io/badge/GUI-English%20%C2%B7%20Arabic-2da44e.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/os-xgs-npu"><img alt="part of os-xgs-npu" src="https://img.shields.io/badge/part%20of-os--xgs--npu-9a6700.svg?style=flat-square"></a>
</p>

# File Types for OPNsense

A policy page for file types - allowed, logged or blocked by type - that writes Suricata rules for OPNsense's intrusion detection.

> **1.0.3, the latest release (2026-12-22).** The first part is here since 1.0.0, the first release
> (2026-12-02): seven file types, an action for each, the Suricata rules written from them, what is in
> force, and what the rules matched. 1.0.1 to 1.0.3 changed its self-check, its source headers and its
> comments, as each release's notes say. What was run is under [What is tested](#what-is-tested).
>
> **Tried on two appliances (2026-11-22 to 2026-12-28).** Installed, its rules loaded into a running
> Suricata, files matched and blocked in IPS mode, and removed, on the second XGS 3300 and the XGS 136.

<p align="center"><b>Contents:</b> <a href="#what-it-does">What it does</a> &middot; <a href="#the-types">The types</a> &middot; <a href="#what-it-does-not-do">What it does not do</a> &middot; <a href="#not-yet-and-why">Not yet, and why</a> &middot; <a href="#what-is-tested">What is tested</a> &middot; <a href="#installation">Installation</a> &middot; <a href="#updates">Updates</a> &middot; <a href="#where-it-fits">Where it fits</a> &middot; <a href="#licence">Licence</a></p>

## What it does

**Services: Intrusion Detection: File Types** (XGS: File Types, order 65, when os-xgs-npu is installed), one
page:

- **a policy per type** - for each of [seven types](#the-types), Allow, Log or Block, and whether a file is
  matched by its content, by its extension, or both. Off by default, every type Allow until set;
- **the rules** - at Apply, `make_rules.py` writes, for each type set to Log, an `alert` rule for each way
  its files begin (`content`, in the file's data) and for each of its extensions (`fileext`), and for each
  type set to Block a `drop` rule of each, into `/usr/local/etc/suricata/rules/os-filetypes.rules` - OPNsense's own
  rule directory, so the Intrusion Detection installs the file with its own rulesets, lists its rules under
  Rules, and applies its policies and its changes to a rule to them as to any other. Allow writes no rule;
  off, or every type Allow, there is no file. Each rule keeps its signature id for good, from the block
  1,717,000 to 1,717,999 inside the range [sidallocation.org](https://sidallocation.org/) - the registry
  Suricata's documentation names - keeps for local rules. A rule whose signature id another rules file of
  the directory has is not written, and is named: the plugin never displaces another file's rule;
- **the reload** - where the file changed, `configctl ids reload`: OPNsense's `installRules.py`, then
  Suricata's rules swapped live by its signal, without a restart. configctl returns once the signal is sent,
  so the Apply reads Suricata's log - its day files as OPNsense keeps them, never the `latest.log` link,
  which is moved once an hour - a second at a time, 30 s at most, for its `rule reload complete`, and for
  any rule of the file it refused, and says which - or that Suricata was still loading, or not running.
  Where `installRules.py` failed, on a full disk or for a file of another plugin it cannot read, the Apply
  says in red that the rules are not installed. The reload asked is kept, and read in the log again later:
  an Apply that changes nothing reloads nothing, nor one while a reload is under way, nor one after a reload
  that ended late; one after a reload that failed, or was never taken, asks again, also where the rules were
  taken out; and so does one that finds the installed copy older than the file, as an Apply cut off before
  its reload leaves it. A reload asked while Suricata starts is lost - Suricata ignores its signal until it
  has started - so it is asked again once Suricata has started, by a follower configd runs in its
  background. Where OPNsense keeps no log (local logging off), the reload is not followed.
  With the Intrusion Detection off nothing is reloaded: its own Apply installs the file when it is turned
  on;
- **what is in force** - for each type, what its installed rules do, from the copy the Intrusion Detection
  installed after its policies and the owner's changes in Rules, with the policy that made a rule differ
  from its rule cache; "not applied yet" for a change saved and not applied - the action, By content or By
  extension - and, with File Types off, for a type whose rules are still in the file or in the installed
  copy, as a restored configuration or a failed reload leaves them; "not installed yet" while that copy is of
  an earlier file; "not loaded yet" until Suricata has the last reload's rules; the rules Suricata refused
  when it last loaded them, a reload or a start, until a load without them; and the rules not written, their
  signature ids another file's;
- **the matches** - the Intrusion Detection's alerts of these rules, read as its Alerts page reads them
  (`configctl ids query alerts`): asked for the word FILETYPES, which each rule's message begins with, and
  before OPNsense 26.7.11, whose query took a filter by field instead of words, for the plugin's ids. The
  newest 500, one row a file; *Matches today* has a "+" where that day had more. An answer without one of
  them while the end of `eve.json` holds one is said as not read, not as no match. A file
  matched by its content and by its extension is one row, a blocked one Blocked; a file whose request
  Suricata did not see - in a connection already open when it started - has no URL and no name there, not
  libhtp's placeholder for them (`/libhtp::request_uri_not_seen`). Source and Destination are as Suricata's
  alert gives them, so for a blocked upload the client is the Source. An alert of a signature id the
  plugin no longer writes (1717201, the zip's text dropped on 2026-11-22) is left out. Only the current
  `eve.json` is read: once the Intrusion Detection rotates it, the rows before the rotation are gone
  from the page and from its counts (seen on 2026-11-30, with the rows of the days before in `eve.json.0`);
- **what the box does with it** - the cards say whether the Intrusion Detection is on, in IDS or IPS mode,
  and whether Suricata runs, with its last error since it last started where it should run and does not;
  where os-xgs-npu is installed, its own answer whether Suricata sees each connection past its first
  packets, and its front ports inspected through netmap at an MTU their netmap adapter cannot carry - above
  netmap's buffer Suricata does not start there, below it Suricata starts and longer frames are cut; every
  other interface given to IPS through netmap, a lagg among them, and every one without os-xgs-npu, checked
  against netmap's buffer by the plugin itself. Block is offered in IPS mode only, and not while os-xgs-npu
  says the coprocessor takes each connection after its first packets; a type already set to Block is said to
  be logged only in IDS mode, and blocked only when seen in a connection's first packets there.

## The types

The seven, each with what its files begin with and with its extensions, in
`src/opnsense/scripts/filetypes/types.json`. What they begin with is what libmagic's own source (`file`
5.46) knows each type by, and the page calls each kind by libmagic's name for it:

| type | by content: the page's name for it, and what its rule looks for | by extension (`fileext`) |
|---|---|---|
| Windows programs and libraries | PE32: `MZ`, and `PE` where that header points to | exe, dll, scr, com, cpl, msi |
| Scripts | - (a script is plain text) | js, jse, vbs, vbe, ps1, bat, cmd, hta, wsf, lnk |
| Archives | RAR, 7-zip, gzip and Microsoft Cabinet archive data: each by its mark - a zip by its extension only (below) | zip, rar, 7z, gz, cab, iso |
| Office 2007+ documents | Microsoft Word 2007+, Excel 2007+ and PowerPoint 2007+: a zip that begins with a part such a document begins with, and holds a file under `word/`, `xl/` or `ppt/`; Microsoft OOXML: one that begins so and holds none of the three | docx, xlsx, pptx |
| Office documents with macros | - (one begins as its plain form does) | docm, dotm, xlsm, xltm, xlam, pptm, potm, ppsm, ppam |
| PDF documents | PDF document: `%PDF-` within the first 1,028 bytes | pdf |
| Android packages | Android package: a zip that holds `AndroidManifest.xml`; and one that begins with its code or with its build's own files | apk |

An Office document with macros begins exactly as its plain form does, so Office 2007+ documents by content
takes those too, and Office documents with macros catches only what carries its own extension - which the
sender chooses.

A zip has no rule by content: Office documents and Android packages are zips, and such a rule would take
those as well.

A mark at the start of a file is there with its first packet. The names of the files in a zip stand further
in, and Suricata holds the first 40 KB of a download and the first 32 KB of an upload to look for them, as
OPNsense sets it. A document whose first such file comes after that is matched by its extension alone.

The rules asked libmagic itself for the name of each file (`filemagic`) up to 1.0.4. That cost about a
millisecond a file on an XGS 136, on the one thread that reads the start of every new connection
([measured](#by-their-first-bytes-2026-12-28)).

How far a rule reaches: to Suricata every HTTP body is a file - a response named by its Content-Disposition, else
by the last part of its address, and a request body too, so a file uploaded (a PUT, a form's POST) is matched as a
download is - and an extension matches the end of that name. So:

- **js** (Scripts) takes the scripts of every page served over plain HTTP, the firewall's own GUI where it is
  served so among them: set to Block, those pages break; set to Log, they fill the Matches tab;
- **com** (Windows programs and libraries) takes any address that ends in .com, such as `/go/www.example.com`;
- **an upload** of a type set to Block is dropped as a download is.

## What it does not do

- **a file in HTTPS or QUIC** - both carry it encrypted, and Suricata does not see it.
- **a file that starts after the first 1 MiB of a connection kept open** - past `stream.reassembly.depth`
  Suricata inspects no more of a stream, on a plain OPNsense too (measured below: none of thirteen files
  behind a 2 MiB one in one HTTP/1.1 connection).
- **any protocol but HTTP** - the rules are written for HTTP, the form the lab measured. Suricata finds
  files in SMTP, FTP, SMB and NFS too; their rules are not written yet. HTTP/2 in cleartext is HTTP to
  Suricata 8 - a rule's `http` covers HTTP/1 and HTTP/2 - so these rules reach it too; not measured yet, and
  rare, as browsers send HTTP/2 inside TLS.
- **tell the client** - a blocked download stops before its file arrives, or within its first packets where
  the type shows only there, and hangs until the client gives up; no reset is sent. An upload of a type set
  to Block (a POST) hangs the same way (measured below).
- **free a transfer already held** - once Suricata has dropped a file's flow it keeps dropping it: a
  download held by Block stays hung after its type is set to Allow or Log, and only new transfers pass
  (measured below).
- **block in IDS mode** - IDS mode listens; a type set to Block is logged there, and the page says so.
- **see past the first packets of a connection on an XGS appliance without Inspect, then hardware** -
  there the coprocessor takes a connection after its start, and a type set to Block is dropped only when
  Suricata sees its file in those first packets; os-xgs-npu's *Inspect, then hardware*, in IPS mode through
  Netmap, puts the start of each connection through Suricata first.
- **judge a file whole** - a rule by content reads how a file begins. A file inside an archive is not named
  by it, nor is one with something else put in front of its first bytes.

## Not yet, and why

- **photographs of the page** - still to be taken on the lab's appliances. The page was opened in a browser
  on the second XGS 3300 on 2026-12-28, each of its tabs and its dialog, in English and in Arabic.
- **a plain OPNsense** - not installed on one yet.
- **rules for SMTP, FTP, SMB and NFS** - not measured, so not written: one rule a protocol for the lab
  first. HTTP/2 in cleartext is not measured either: the lab has no server for it.
- **a removal while a long Suricata start is under way** - the removal asks once more where the start ended
  within its 30-s wait; past it, Suricata keeps the plugin's rules until its next reload or restart. The
  lab's starts took 1 to 3 s, so a start longer than the wait was not met.

## What is tested

Away from an appliance - the checks, first on 2026-11-20 and again on 2026-11-29 and 2026-11-30 on the
first part's code, and since then by the checks workflow at every change (the counts below are those of
2026-12-28), run under Python 3.14, PHP 8.5 and node 24 (pyflakes under Python 3.11):

- **the rules** - `tools/test-rules.py`, 159 checks: types.json as the scripts take it - every sid once
  inside the block, each kind of content with what it is looked for by, and each extension, of a form a rule
  takes whole, none of them asking libmagic - and a file refused for each of 29 faults planted in a copy, a
  text or an id ending in a newline, a rev that is no whole number and a match with an option of its own
  among them; the model's XML in step with it; the rules of each setting, each read back by Suricata's
  grammar for these keywords and as
  OPNsense's rule cache reads a rule (core 26.7.9's `list_rules()`); a rule whose sid another rules file
  has, left out and named; the file written beside itself and renamed, never under a name ending in
  `.rules`, and nothing left beside it by a full disk; the settings read once an Apply has its lock; the
  reload asked where the file changed and where its installed copy does not match it or is of an earlier one,
  never where the Intrusion Detection is off; Suricata's log as OPNsense keeps it - its day files, on a quiet
  day with `latest.log` still on yesterday's, a file rotated within its day, one a wrong clock dated years
  ahead, one gone since or cleared on its page, none at all, local logging off -
  read from the mark for its reload complete, a refused rule of this file and Suricata 8.0.8's own words
  for a failed reload; the reload kept and read again at the next Apply - a slow one not asked again, nor
  one under way, one lost after 15 minutes asked again, and one that did not take the rules out; an Apply
  while Suricata starts, the start ending in
  the wait or past it, and the follower asking again once it has started; the removal, its fallback and a
  removal during a start; a configuration and a types.json that cannot be read, answered with nothing
  changed;
- **what the rules by content take** - `tools/test-content.py`, 51 checks: 33 files made for it - programs,
  archives, Office documents as three programs write them, PDFs, Android packages of five kinds, and files
  that look like one of them - read by each rule as Suricata 8.0.9 reads its options, whole and as they grow
  by 1,400 bytes: each named by its own rule alone, and the others by none; and each mark and each name where it has to
  stand, and nowhere else;
- **the page's status** - `tools/test-status.py`, 53 checks with stand-ins for configctl, sysctl and
  ifconfig: the Intrusion Detection's mode, interfaces and Suricata's state with its last error since it
  started, from today's file while `latest.log` still names yesterday's; Block offered in IPS mode only and
  not while os-xgs-npu says uninspected, with the reason; os-xgs-npu's MTU list taken for its front ports -
  told apart where Suricata starts and cuts long frames - and the plugin's own check for a lagg and without
  os-xgs-npu; every answer of os-xgs-npu or of the rule cache that is no object - an empty list, nothing, a
  timeout - taken as not read; the last reload as Suricata's log says of it now; the rules as installed,
  changed by a policy, turned off in Rules, not installed yet, the copy of an earlier file, refused at a
  reload or a start and still said after an Apply that asked nothing; By content or By extension saved and
  not applied; the rules still in the file or in the installed copy with the plugin off; a rule of another
  file inside the block;
- **the matches** - `tools/test-matches.py`, 29 checks: the query as Alerts asks it, by the rules' word,
  and as OPNsense took it before 26.7.11, its filter holding the block's ids alone; an answer without these
  alerts while `eve.json` holds one; one row a file, the drop record not counted again, another file's alert
  left out; the network's text kept as text, and libhtp's placeholder for a request not seen given as no URL and no name;
  today by the firewall's clock, from its midnight and not over the last 24 hours, and where that is a part
  of the day's; the answer kept while eve.json does not change; every answer that is no object said;
- **the model and the page's API** - `tools/test-model.php`, 5 checks, and `tools/test-mvc.php`, 30, with
  stand-ins of OPNsense's MVC: every type in types.json's order with its row or the defaults; a type's
  dialog, its name the type's whatever is posted; a type types.json has not refused, nor an id ending in a
  newline; Apply by POST only; the Matches grid; an answer that is no object said;
- **the page's script** - `tools/test-page.py`, 64 checks under node with a stand-in jQuery: the cards and
  each quiet line in every state above, off with the rules still there among them, a value as the API escapes
  it made plain; the Types grid's
  formatters, In force in each case - never "as set" for a change not applied, a reload not loaded, a rule
  refused or one not written, "off" while the self-check has the rules switched off, which a line above the
  tabs says; Block not offered in the dialog where it would not block; the Matches grid,
  what the network sent never put into an attribute; Apply from each tab and the line it leaves;
- **the installation** - `tools/test-install.py`, 48 checks in a temporary root: every file laid down with
  its mode and taken away by the removal and by the package's, the rules taken out of the Intrusion
  Detection first - by the plugin's script, or where configd did not, by the Intrusion Detection's own
  reload run directly, the file, its installed copy or its line left, and where that reload failed too -
  an Apply that did not finish said by the installer; the menu at XGS 65 or under
  Services: Intrusion Detection, nothing copied with a syntax error, the model's migrations run by an
  install and an update as by the package's, the install going on where they fail, the Matches read by
  the version before thrown away by an install and by the package's, nothing done by the package's
  removal in an upgrade, the package's description;
- **how a release is laid down** (2026-12-27) - `tools/test-copy-files.py`, 41 checks: each file whole, by a
  rename, and none of them where the disk has no room for all; the release keys it holds and no other; and what
  the package's removal takes of a release installed over it;
- **the self-update** - `tools/test-self-update.py`, 71 checks, as os-blocklists has it, and a
  repository with no release said as none, not as a failure - only where GitHub's page of the latest
  release leads to the list of releases itself; a redirect to a release's page, to anywhere else or with
  no Location, a 200 or no answer leave the release said as not signed yet;
- **the self-check** - `tools/test-selfcheck.py`, 27 checks: the rules' part passing where Suricata lists
  each keyword the rules use, and failing where one of them is gone or no Suricata is there while rules are
  wanted; no answer, and nothing switched, where Suricata's list or the configuration could not be read; an
  Apply that was not done tried again, then an error; a rule of the file refused at the last reload said as an error line that switches nothing off;
  the part in use only while a type is logged or blocked; the rules file or its installed copy, left
  behind, found; and `tools/test-selfcheck-core.py`, 395 checks of the self-check's common part, written
  here by os-xgs-npu's self-check kit;
- **the strings** - `tools/check-strings.py`: each of the 134 strings the GUI shows (122 on the page, 8 in
  the form, 10 in the model, 3 in the menu, 2 in the privileges, 6 in the PHP) is in `source.json`, and
  all 134 have their Arabic in opnsense-arabic's catalogue, none unused;
- **the rest** - every installed file removed by the uninstaller (`tools/check-uninstall.sh`), the map of
  the types' texts current (`tools/gen-data-strings.py --check`), `php -l`, `py_compile` and pyflakes,
  `sh -n`, XML and JSON, nothing private, no Arabic in the code, the copyright line, and the page kit (kit).

Tested by the checks with stand-ins alone, and not run on a firewall: a count that is a part of the day's, two
Applies at once, a full disk, a log cleared or expired while a reload is waited for, configd coming back late,
and a reload Suricata itself refuses. OPNsense's own query of the alerts was run at 26.7, 26.7.10 and 26.7.11 on a log
of four records: by the signature ids it finds the plugin's two up to 26.7.10 and none on 26.7.11; by the
word it finds them there.

### By their first bytes, 2026-12-28

On the second XGS 3300 and the XGS 136, both on OPNsense 26.7.11 with Suricata 8.0.9, with this code:

- **files made for the rules** - `tests/behaviour/suricata-finds-types.sh` gives Suricata, with OPNsense's own
  configuration, the 33 files, one of them as an upload: 24 named by their own rule alone, and none of the
  9 others, in IPS mode and in IDS mode, on both. By libmagic's name, as 1.0.4 asked, four of the 24 were not
  named: a 64-bit library whose header lies past its first 512 bytes, a small Word document, another Office
  format, and an Android package signed the old way;
- **files through the appliance** - 45 files, 32 made for it and 13 of other programs: a program and a
  library of Windows', a PDF, and what makecab, Windows' tar, Word, python-docx, python-pptx, XlsxWriter,
  gzip and jar write. Each was fetched over HTTP in a connection of its own, in IPS mode through netmap on
  the port they pass. With every type set to Log each
  was named as it should be, or by none, on both. With the five types that have content set to Block, 25 gave
  no byte, 9 ended within their first packets (1,198 to 4,094 bytes), where the type shows only there, and
  the 11 others came whole, on both;
- **beside libmagic** - the first 40 KB of 7,339 files of a Windows and a Linux system and of two document
  libraries, on a PC: libmagic 5.46 and these rules gave each the same kind, or none, but for one Word
  document, which libmagic calls Microsoft OOXML alone;
- **what they cost** - the XGS 136 with *Inspect, then hardware*, 200 HTTP connections of 100 requests each,
  about 1.2 KB an answer, 15 seconds a row ([photograph](docs/images/measurements/first-bytes-136-2026-12-28.png)):

  | a new connection is | rules | requests a second | an answer after |
  |---|---|---|---|
  | read first, with no rule | 0 | 36,260 | 5.65 ms |
  | read first: programs and archives by libmagic's name | 17 | 882 | 228.46 ms |
  | read first: programs and archives by their first bytes | 17 | 28,648 | 10.25 ms |
  | read first: every type by its first bytes | 48 | 24,273 | 32.99 ms |
  | put in hardware at once, not read | - | 59,757 | 3.70 ms |

- **1.0.4 beside this code, on the second XGS 3300** - the matches of 26.7.11, which 1.0.4 counted as 0, in the
  card and in the tab; an Apply whose `installRules.py` cannot finish, said in red, and the next Apply
  installing all 19 rules where 1.0.4 said that nothing had changed and left 17; a configuration restored
  with File Types off, and the types named whose rules are still there; a day file of Suricata's log dated
  2099, and the reload seen complete in a second where 1.0.4 waited 30; the removal while `installRules.py`
  cannot finish, which ends with 1 and says which Apply takes the rules out;
- **the page** - each tab and the dialog, in English and in Arabic, with no error in the browser's console, on
  the second XGS 3300.

### Before

On the appliances, before 1.0.0: the first lab (2026-11-19, OPNsense 26.7.9, Suricata 8.0.8) ran
twenty rules of its own - one for each text and extension of a sample, in the form 1.0.0's rules took - from
the same directory, with thirteen inert samples served over HTTP:

- **built in** - Suricata 8.0.8 with libmagic support, linked to FreeBSD's libmagic; `file` 5.46; the rules
  file named in `installed_rules.yaml` and its rules loaded with no error, on the second XGS 3300 and the
  XGS 136;
- **libmagic's words** - PE32 executable, Zip archive data, Microsoft Word, Excel and PowerPoint 2007+,
  PDF document, Android package (APK); the documents with macros named exactly as their plain forms; a
  PowerShell and a JavaScript file plain ASCII text;
- **IPS through netmap with Inspect, then hardware, the second XGS 3300** - every sample in its own
  connection alerted: 22 alerts for 13 samples, each by its content and its extension where it has both,
  but the 168-byte zip, by its extension alone; the thirteen again behind a 2 MiB file in one HTTP/1.1
  connection: none;
- **IDS mode, the second XGS 3300** - 20 of the 22: the xlsm's two were not raised;
- **IDS mode, the XGS 136** - 22 of 22 in their own connections; none behind the 2 MiB file;
- **Block, the second XGS 3300** - exe, zip and pdf turned to drop: the response's header arrived and not a
  byte of the file; each download hung until curl gave up at 15 s, logged as blocked; the other ten
  complete;
- **found on the way** - IPS through netmap on a port at MTU 9000: the kernel refused it ("netmap buf size
  (2048) < device MTU (9000)"), Suricata did not start, the Intrusion Detection's settings said on all the
  while, and the traffic passed uninspected - the case the page now names.

On the appliances, this plugin - the second XGS 3300 and the XGS 136, both on OPNsense 26.7.9_1 with
os-xgs-npu 0.2.0-alpha.1.3 and Suricata 8.0.8. Each time it was installed as an owner installs it: the tree
copied to the box and `install/install.sh` run, on a box with no copy of the plugin (an earlier lab copy
taken away first by its own `install/uninstall.sh`). `config.xml` and its backups were kept first and put
back afterwards, and os-xgs-npu's own check passed on each box (10 passed, 0 failed and 1 that does not
apply to the box on the 3300; 15, 0 and 1 on the 136). The samples were inert files served over plain
HTTP from the lab's own machines; the 3300 ran in IPS mode through netmap on a front port with *Inspect,
then hardware*, the 136 in IDS mode (pcap) on its control link.

- **2026-11-22, an earlier version** - before the zip's text was dropped (below), and before the three
  fixes of 2026-11-30:
  - **a first rules file into a running Suricata** - on the 3300, 48 rules with every type Log, written
    and loaded by the live reload in 1 s, nothing refused; on the 136, 47 rules (after the fix below), the
    reload complete in 1 s and `suricata -T` with the installed file ending 0;
  - **every sample** - on the 3300, 19 downloads, 32 alerts, 18 Matches rows, one a file; on the 136, 23
    downloads, 37 alerts, 22 rows; the documents with macros as Office plus macros, ps1, js and page.com
    by their extensions;
  - **a fault found and fixed here** - the text Zip archive never matched a zip and did match the 7-zip
    sample: in the part Suricata holds, its libmagic names zips of 632, 2,108 and 20,122 bytes as data,
    and `filemagic` finds Zip archive inside 7-zip archive data. The text was dropped (signature id
    1717201, never given again); a zip is matched by its extension;
  - **Block, the 3300** - exe, zip, 7z, pdf and page.com: the response's header and no byte of the file,
    each download hung until curl gave up at 15 s; uploads (POST) of an exe and a pdf hung the same way,
    one of a docx was answered at once;
  - **a policy change during a held download, the 3300** - pdf set to Allow and programs to Log 6 s into
    two held downloads: both stayed hung to 60 s with no byte, while new downloads of the same files
    passed at once;
  - **the rest, the 3300** - an Apply that changes nothing reloaded nothing; a rule set to drop and one
    turned off in Rules were said by In force, and the traffic followed them; a rule of another file with
    an id of the block left the plugin's rule out, named on the page; an Apply right after a restart of
    Suricata was asked again by the follower once Suricata had started, and completed; in IDS mode Block
    was not offered and a type set to Block was logged only; a rules update with no rule set enabled
    kept the file loaded; a removal during a restart of Suricata ended in 5.2 s with nothing left;
  - **the rest, the 136** - in IDS mode, with os-xgs-npu saying the coprocessor takes each connection
    after its first packets, Block was not offered and a pdf set to Block was downloaded whole and
    logged; an Apply as Suricata started completed in 1 s (Suricata starts there within a second, so the
    follower had nothing to ask again); IPS through netmap on Port8 at MTU 9000 was refused by the kernel,
    Suricata did not run, and the page's status named the error and the port's MTU; a removal with
    Suricata running ended in 2.5 s with nothing left and its settings kept;
  - **what filemagic costs, the 136** - a 1 GB download used 1.24 s of Suricata's processor with the 47
    rules and 1.18 s with the plugin off; 1,000 downloads of 10 KB used 0.78 s and 0.14 s: about 0.6 ms
    a file.
- **2026-11-29 and 2026-11-30, the rules of 1.0.0** - the code of 2026-11-29 differs from 1.0.0 only in
  the three fixes below:
  - **install** - `install.sh` ended 0 in 1.89 to 2.07 s; the page at XGS > File Types, order 65; 5
    configd actions; off, so no rule written;
  - **every type Log, the 3300** - 47 rules, loaded by the live reload in 1 s, nothing refused; 23
    downloads in 0.004 to 0.066 s, 37 alerts, 22 Matches rows, one a file; the four zips (168 to 20,122
    bytes) by their extension alone, the 7z by 7-zip archive data and its extension;
  - **Block, the 3300** - programs, archives and pdf set to Block: 47 rules, 28 alert and 19 drop; eight
    downloads (exe, two zips, 7z, rar, two pdfs, page.com) got the header and no byte, and hung until curl
    gave up at 15.00 to 15.02 s; docx, js and apk complete; uploads of an exe and a pdf hung to 15.01 s, one
    of a docx was answered 501 in 0.013 s;
  - **a policy change during a held download, the 3300** - pdf set to Allow and programs to Log 6 s into
    two held downloads (Apply 2 s, 45 rules): both held ended at 60.01 s with no byte; new downloads of the
    pdfs, the exe and page.com passed in 0.005 to 0.018 s, and the zip, still Block, hung;
  - **a rules update with a downloaded rule set, both boxes** - SSL Fingerprint Blacklist, 10,957 rules,
    turned on and the rules downloaded: the plugin's file and its installed copy unchanged by the byte,
    `installed_rules.yaml` naming the file, the rule cache holding 10,957 rules and the block's (45 on the
    3300, 47 on the 136), In force unchanged; the plugin's Apply after it reloaded nothing; the rule set
    turned off and updated again: its file gone, everything of the plugin kept. On the 3300 a zip was
    still blocked after the update;
  - **local logging off, the 3300** - an Apply wrote the rules and asked the reload, and said it was not
    followed; the rules were in force (the pdf passed with its alerts, the zip hung). With logging on again
    the page says the last reload is not known until the next change: an Apply that changes nothing asks
    no reload;
  - **a day's first log, the 136** - an Apply 3 s after Suricata's start had written the day's first file,
    with `latest.log` still naming the file of the day before: the reload read complete in 1 s from the
    day's file;
  - **IDS mode after the updates, the 136** - with pdf set to Block, a pdf, an exe and a docx downloaded
    whole in 3 to 4 ms, their 6 alerts logged as allowed, 3 Matches rows;
  - **removal** - `uninstall.sh` with Suricata running and 47 rules ended 0 in 2.52 to 2.59 s; Suricata
    reloaded without them, nothing of the plugin was left, its settings kept in `config.xml`.
- **2026-11-30, the three fixes of 1.0.0, on the 3300** (03:06-03:16 UTC):
  - **the model's migrations** - a first install wrote the settings at version 1.0.0, with one save of
    `config.xml` (the earlier version wrote none, and a settings save after it wrote 0.0.0); saves through
    the model after the install kept 1.0.0; an install over settings at 0.0.0 moved them to 1.0.0 and kept
    them; an install over settings at 1.0.0 did not save `config.xml`;
  - **a request Suricata did not see** - the same 201 alerts read by both versions gave 100 Matches rows
    each, 99 the same; the one of a connection open across a restart of Suricata, shown before with
    libhtp's placeholder as its URL and name, now has neither, its type and match kept;
  - **the self-update with no release** - `self-update.py check` answered status none, "no release is
    published yet", exit 0, in 1 s (the earlier version: failed, exit 1).
- **2026-11-30, the three fixes of 1.0.0, on the XGS 136** (14:41-14:46 UTC), from a box with the
  version of 2026-11-29 installed off, taken away first by its own `uninstall.sh` (ended 0 in 1.32 s, no
  file, menu entry or configd action left, `config.xml` unchanged), and its settings dropped:
  - **the model's migrations** - `install.sh` ended 0 in 1.93 s and wrote the settings at version 1.0.0
    (off, no type set) with one save of `config.xml`; saves through the model after it kept 1.0.0; after
    a removal the settings stayed at 1.0.0 (the earlier version left 0.0.0); an install over them ended 0
    in 1.94 s with no save of `config.xml`;
  - **the Matches, IDS mode (pcap) on the control link** - every type Log and pdf Block: 47 rules (45
    alert, 2 drop), loaded by the live reload in 1 s, In force as set for all seven types; a pdf (1,355
    bytes), an exe (4,096) and a docx (819) downloaded whole in 2 to 24 ms, their 6 alerts logged as
    allowed, 3 new Matches rows (pdf, programs, office) each with its URL and file name, none with an
    empty URL. Suricata's log held no request it did not see, so that case was shown on the 3300 only;
  - **removal** - `uninstall.sh` with Suricata running and 47 rules ended 0 in 2.52 s; Suricata reloaded
    without them, its rule cache held none of the block, and nothing of the plugin was left;
  - **the self-update with no release** - `self-update.py check` answered status none, "no release is
    published yet", exit 0 (the earlier version: failed, exit 1), and os-xgs-npu's check named the
    plugin's self-update as none, with 15 passed, 0 failed and 1 that does not apply to the box.

Not tested, and why:

- **a plain OPNsense** - install and removal on one: the lab's plain OPNsense virtual machine was not
  running, and starting it needs administrator rights on the lab's PC, which these runs did not have;
- **HTTP/2 in cleartext** - the lab has no server for it, and no package was installed for one;
- **what the rules cost on the second XGS 3300** - measured on the XGS 136 alone;
- **a day with Suricata running across midnight and nothing logged after it** - the 136's Suricata was
  started for the run, so its start wrote the day's first line; the half with `latest.log` on the day
  before was measured (above);
- **an update from the buttons of XGS: Updates** - 1.0.0 was the first release, and 1.0.1 to 1.0.3 have
  followed it; os-xgs-npu lists this plugin on its *Plugins* tab since 0.2.0-alpha.2. The update to
  1.0.2 ran on the second XGS 3300 on 2026-12-21 through the tab's own runner, `plugins.py update
  os-filetypes`, called from a shell
  ([os-xgs-npu#1409](https://github.com/AbdelmonemAwad/os-xgs-npu/issues/1409): two updates started a
  moment apart ran at once, three of that evening's seven installs failed at the first try and each
  updated at the next; since os-xgs-npu#1410, released in 0.2.0-alpha.5, the second is answered `busy`);
  from the page's Update button it was not tried.

## Installation

It is not in the OPNsense plugin repository, so there is no `pkg install os-filetypes`. Its releases,
each with its package, are under [Releases](https://github.com/AbdelmonemAwad/os-filetypes/releases).

**From a checkout** of this repository, on the firewall, as root:

```sh
sh install/install.sh
```

It checks the PHP with `php -l` and the Python with `py_compile` before anything is copied, copies `src/`
onto `/usr/local`, puts the page in the menu (`place-menu.sh`: XGS with os-xgs-npu, Services: Intrusion
Detection without), tells configd, runs the model's migrations as the package's post-install does
(`run_migrations.php OPNsense/FileTypes`), and runs the page's Apply, for which it waits for configd - off by
default, so a first install writes no rule. It says whether File Types is on or off, or that the Apply did
not finish. Safe to run again: the settings in config.xml are kept, and an update with the plugin on writes the
rules again. Where the disk has no room for the new files, the ones before stay as they were. No package is
needed beside it: Suricata, Python and PHP are OPNsense's own.

`sh install/uninstall.sh` takes the rules file out of the Intrusion Detection's rule directory and reloads
its rules without it first - through configd, or where configd does not answer, by the Intrusion
Detection's own reload run directly - then removes the plugin's files, its menu entry, the page as PHP
compiled it and its state. Where `installRules.py` fails it takes the installed copy out itself; a Suricata
that runs then goes on with the rules until the Intrusion Detection is applied, and the script says so and
exits 1. The settings stay in config.xml.

**From a package**, attached to each release: `tools/make-package.sh` builds it on a firewall, and
`release.yml` in a FreeBSD virtual machine for each release, as os-blocklists does. Its installation and its
removal say what the two scripts above say of an Apply or an `installRules.py` that failed.

## Updates

As os-blocklists: taken by hand, to this repository's **releases** - from **XGS: Updates**, its *Plugins*
tab, where an os-xgs-npu that lists this plugin is installed (0.2.0-alpha.2 or later), or by running
`/usr/local/opnsense/scripts/filetypes/self-update.py` (`check` to ask). A release is installed only as
signed with the project's release key (`release.json` and its Ed25519 signature, the public key in `release-keys/`), only forward,
by the `install/install.sh` it carries. No cron entry runs it. Where no release is published, a check
says "no release is published yet" (status `none`), not a failure.

## Where it fits

It is one part of the [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) project, which puts OPNsense on Sophos XGS hardware, and works the way its other plugins do: changes by pull request, a release installed from **XGS: Updates**, its Arabic in [opnsense-arabic](https://github.com/AbdelmonemAwad/opnsense-arabic)'s catalogue. It installs the same on a plain OPNsense, where Suricata alone, on the interfaces the Intrusion Detection gives it, sees the files, and the page says so.

<!-- selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json -->

## Self-check

At boot, after every update of OPNsense and after every install or update of the plugin, File Types looks at
what it relies on in OPNsense as it is on this firewall now: the files, classes, methods, configd actions and
templates its `contract.json` names, and what its own checks read (`configctl filetypes selfcheck` runs it by
hand). Where something of a part no longer holds, that part alone is switched off - the rest of the plugin
and the traffic go on - and OPNsense's status, the bell in its header, names it, where it is in use, until a
later check passes again: within the hour, at the next boot or after the next update. Each part in use that is
switched off is an error line in the system log under `filetypes`, which os-xgs-npu's problem reporter sends,
keeps or leaves as its owner chose.

| Part | Switched off | What it looks at |
|---|---|---|
| File type rules | The plugin's rules file is taken out of the Intrusion Detection's rules, which are reloaded without it: no file is logged or dropped for its type, and the rest of the Intrusion Detection goes on. The page says so above its tabs, and nothing of it waits for an Apply. | Suricata still taking the keywords the rules are written with (file.data, fileext and the others), and the folder of the Intrusion Detection's rules they are written in. |

Also looked at, each a line in the system log that switches nothing off: a rule of the plugin's that Suricata
refused at its last reload (`rules-taken`), and what an Apply uses of OPNsense's: installRules.py and the
Intrusion Detection's reload.

What cannot be looked at for a while - a library of PHP's or Python's left out in the middle of an
update, the firewall short of memory or room - is no failure: every part stays as it is, on or off,
a line in the system log says so, and the next hour looks again. What still fails after three hours of that,
with the library still left out, has failed.

The self-checks of all the plugins installed look one after another, so that they do not load the firewall
together; one that has waited half an hour for its turn looks all the same. The record of the
last one is `/var/db/os-filetypes/selfcheck.json`. It cannot see what no file and no command shows - how OPNsense
behaves with real traffic - which os-xgs-npu's behaviour tests look at on a lab appliance before a release
reaches anyone.

<!-- selfcheck: end -->

## Licence

BSD 2-Clause - see [LICENSE](LICENSE).

# Security

## Reporting a vulnerability

**Not in a public issue, please.** Report it privately through GitHub -
[**Report a vulnerability**](https://github.com/AbdelmonemAwad/os-filetypes/security/advisories/new),
on the Security tab - where it stays between you and the project, and the fix can be prepared before anything is
public. Without a GitHub account, write to **security@npuforge.org**. Either way, include:

- what is affected - its page and what it configures;
- the appliance, the version you installed, and the OPNsense version;
- how to reproduce it, and what you saw.

This is one person's project, worked on in the evenings: expect an answer within days, not hours.
A fix is made in a pull request and the reporter credited in it, unless they ask not to be.

## What is supported

The newest version on `main`, and the newest release where there are releases. Fixes go there,
with no backports.

## Worth knowing before you report

- A rule written other than the page sets it, a file of a type set to Block passing where the page says it is
  blocked, the page showing other than what the Intrusion Detection has installed, or anything a connection
  sent - a host, an address, a file's name - run as markup on the page, is a problem - report it here.
- **Never send a configuration backup.** It holds keys and passwords.

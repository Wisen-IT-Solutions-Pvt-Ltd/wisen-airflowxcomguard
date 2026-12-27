# Security policy

## Supported versions

The latest release receives security fixes.

## Reporting a vulnerability

Please do not open a public issue. Use "Report a vulnerability" on the
[Security tab](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/security), or email
[info@wisenitsolutions.com](mailto:info@wisenitsolutions.com). Include the version, what happens,
and the steps to reproduce it. Do not send real credentials or payloads.

Especially relevant are:

- code of a payload that runs during an inspection, without an option that allows it
- a payload value that appears in a report, log or exception
- a payload or file that makes the inspection hang or use unlimited memory
- credentials of an audit that are sent to another address

How the package handles these is described in [docs/security.md](docs/security.md).

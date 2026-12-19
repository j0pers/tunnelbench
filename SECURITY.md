# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's private vulnerability reporting:
open the repository's **Security** tab and choose **Report a vulnerability**
(<https://github.com/j0pers/tunnelbench/security/advisories/new>). Do not open a public issue,
discussion or pull request for a vulnerability.

Include the tunnelbench version (`tunnelbench --version`), the OS, the command you ran, and the
smallest input that shows the problem. If the problem involves a report, do not send the real
values: describe their shape (for example "an IPv6 address with a zone ID inside a URL").

You will get an answer within a week. Fixes are released as soon as they are ready, and the
advisory credits the reporter unless they ask not to be named.

## What counts

- **Leaks from `tunnelbench redact`.** Its output is meant to be safe to publish. Any original
  host name, IP address, URL query, credential, label value, path or container ID that survives
  in a `.public` copy, in any textual form, is a security issue, even if it looks minor.
- Credentials (proxy username or password) appearing anywhere: console output, reports, logs or
  error messages.
- Anything that makes tunnelbench contact a host other than the proxy and the file server you
  gave it (and `--exit-ip-url` when you set it).
- `inspect` changing anything on the host it reads, or opening network connections.

## Supported versions

Only the latest release gets security fixes.

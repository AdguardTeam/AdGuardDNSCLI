# Security Policy

## <a href="#scope" id="scope" name="scope">Scope</a>

AdGuard DNS CLI is a cross-platform lightweight DNS client.  It runs a local DNS server as a system service and forwards DNS queries to the upstream and bootstrap servers specified in its configuration.  We assume that the operator controls the host, the configuration, the service account, and the upstream and bootstrap servers.

The attacker we design against is:

- an unprivileged device on the same network, including the same machine, that can send DNS queries to a listening address;
- a malicious or compromised upstream or bootstrap DNS server;
- an on-path attacker when plain DNS is used between the client and an upstream or bootstrap server.

We treat the configuration and everything the operator adds to it as trusted.

Problems with the contents of a filter list are out of scope: the lists are maintained separately from this client.

The closer a report matches the threat model above, the faster we act on it.  See [How we triage reports](#triage).

## <a href="#report" id="report" name="report">Reporting vulnerabilities</a>

Please report vulnerabilities through [GitHub Security Advisories][advisories].

> [!IMPORTANT]
> Please don’t open public issues for security vulnerabilities.

Please attach a minimal reproduction: a `dig` or `nslookup` command, the relevant part of the configuration with passwords, tokens, and other secrets removed, and, if the problem depends on the network setup, a short description of it.  Tell us what the attacker controls and what they need.

### <a href="#report-email" id="report-email" name="report-email">Email</a>

You can also send a copy of your report by email to <security@adguard.com>.  To make sure that your report reaches us, please:

1. Include the words “AdGuard DNS CLI” and “vulnerability” in the subject line as well as a short description of the vulnerability.  For example:

   > AdGuard DNS CLI vulnerability: spoofed client discovery

1. Make sure that the message body contains a clear description of the vulnerability.

1. Keep the report short: describe the problem and how to reproduce it.

If we have not replied within 7 days, send a follow-up to <security@adguard.com> with the word “vulnerability” in the subject line.

> [!TIP]
> See also AdGuard’s [Responsible Disclosure Program (PDF)][rdp].

[advisories]: https://github.com/AdguardTeam/AdGuardDNSCLI/security/advisories/new
[rdp]:        https://agrd.io/rdp

## <a href="#triage" id="triage" name="triage">How we triage reports</a>

We read every report and reply to each one that describes a concrete, reproducible problem.  If the report matches the threat model above, we aim for a fix in a regular release and credit you in the advisory.

If a similar report has already been submitted, we will inform you about that.

Some reports only make sense with an attacker who can reach the installation from a public network, who can send unlimited traffic, or who already controls the host, the configuration, or an upstream or bootstrap server.  For such reports, we may not publish an advisory.  If you are not sure where your report falls, write to <security@adguard.com> and describe the issue.

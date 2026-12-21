---
title: Triaging Reports of Security Vulnerabilities
category: Contributing
layout: default
SPDX-License-Identifier: LGPL-2.1-or-later
---

# Triaging Reports of Security Vulnerabilities

The procedures that project maintainers should follow when triaging security reports are documented here.

For reporters: the process defined here is not subject to negotiation, in any part, especially with regard
to publishing, assigning CVEs, etc. Repeatedly attempting to put undue pressure on the maintainers to
make exceptions to or otherwise change this process this process will be considered hostile behaviour, and
continued infringements after being warned may result in the offending account(s) being blocked, in order to
safeguard the wellbeing and productivity of the maintainers team.

For downstream publishers: a GitHub organization `Security` group exists to allow trusted partners to
receive notifications and view pending embargoed advisories, in order to receive advance notice, view
patches and coordinate disclosures. Partners may ask to be added to this group, and the maintainers team
will decide whether to accept the request, based on trust, need, history and other such criteria.

## Assessing the Report

The first step is to verify whether the issue is real, the provided reproducer works, and it still applies
to latest main. If not, reject the advisory.

If it is valid, it is up to the judgement of the maintainer(s) whether it qualifies as a security issue or
as a normal bug. When in doubt, consult with other maintainers in the appropriate private channels. In
general terms, a breach of a known and documented security boundary needs to be demonstrated. If an advisory
is deemed not to qualify, open a standard bug with the details and the reproducer so that it can be treated
as any other bug.

## Accepting the Report

If an issue is valid and qualifies, accept the report as draft.

NOTE: *never* click on the `Request CVE` button on the advisory page! We have our own CNA and we will assign
CVEs if needed, when needed. The button instead bypasses it and is an automated process owned by GitHub that
we cannot control.

Check that the advisory metadata is correct. Under the `Affected Products` section, the `Ecosystem` fields
should be `others` and `systemd`. The `Package name` should be the affected component
(e.g. `systemd-machined`, `systemd-mountfsd`, etc.).
The `Affected versions` field should list the original version that introduced the issue, with a `>=`, e.g.
`>= 252`. The `Patched versions` field can be left empty if it is not clear when the fix will land,
otherwise it can be pre-filled with the next major release. Stable releases will be handled separately and
can be omitted initially.

The CVSS assessment is left to the maintainer's judgement. Often reporters greatly inflate the severity of
the report, so check whether it needs to be adjusted. The CVSS assessment and severity are exclusively
decided by the maintainers team, and they are not to be negotiated by reporters.

Add the `systemd` and `security` groups to the list of `Collaborators` so that partner teams get a private
advance notice of the issue, and can follow the development.

## Fixing the Issue

For as long as the AI-pocalypse continues, we simply cannot afford to develop and distribute patches
privately under embargo, nor to use a private repository as the free CI minutes are extremely limited.
When the fix is ready simply open a normal pull request so that the changes can be reviewed normally,
validated by CI, etc. Keep the commit message focused on the change being implemented, and do not mention
the security advisory, as that will be published separately later.

Add the `needs-stable-backport` label to the PR so that stable maintainers will pick it up automatically for
stable branches. Try to find the original commit that introduced the issue, and include a
`Follow-up for <hash>` trailer in the commit message, so that it is clear how far the backport needs to go.

After the fix is merged in main, edit the advisory with links to the commit(s). Add ``Patches`` and
``Original Report`` markdown headers at the top of the report, e.g.

```
## Patches

vXYZ (https://github.com/systemd/systemd/commit/abc123 https://github.com/systemd/systemd/commit/def456 ...)

## Original Report
<leave original text as-is>
```

List pre-requisite commits where needed. This allows observers to know exactly which commits fix the issues
for internal backports.

## Publishing the Advisory

The maintainers team periodically reviews the pending advisories and decides when to publish them.
All advisories will be handled as part of this fixed process, with no exceptions or special handling
allowed under any circumstances, to keep the process predictable, rational and manageable due to the
constant influx of new issues from AI tools.

Once the fix is released in a major version, and it also has been backported to all affected and maintained
stable branches, and corresponding stable releases have been published, the advisory with the details of the
security boundary being breached can be published. Post a comment first giving advance notice to the
observers, and pick an appropriate time in the future (rule of thumb: a month should be enough) for the
disclosure.

### Assigning a CVE

Only the most severe advisories get assigned a CVE, at the sole and non-negotiable discretion of the
maintainers team. CVEs trigger a huge amount of automated downstream work that takes a lot of time and
effort from all our partners, and needs to be reserved for serious issues.

If the maintainers team believes a CVE is necessary, it will be assigned through the systemd CNA.
The decision will be made as part of the periodic process that decides when to publish the advisory,
as defined above. Again, no exceptions or special handling are allowed under any circumstance.

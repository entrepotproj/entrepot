# Security policy

Entrepot sits between your builds and the packages they install, so we take
reports about it seriously.

## Reporting a vulnerability

Please **don't open a public issue** for a security problem. Report it
privately through GitHub:
[**Report a vulnerability**](https://github.com/entrepotproj/entrepot/security/advisories/new)
(the repository's *Security* tab, then *Report a vulnerability*).

Include what you can of:

* the affected version (shown at the bottom of the UI's sidebar and at
  `/api/v1/system/info`) and how it is deployed (Helm chart, compose, binary);
* the steps to reproduce, or a proof of concept;
* the impact as you see it, such as an authentication bypass, a quarantine
  bypass, a secret disclosure or cross-repository access.

We aim to acknowledge a report within a few working days, to agree a fix
and disclosure date with you, and to credit you in the advisory unless you
prefer otherwise.

## Supported versions

Fixes are released as a new patch of the latest minor version (see
[releases](https://github.com/entrepotproj/entrepot/releases)); upgrade to
it to get them. The same applies to the
[Terraform provider](https://github.com/entrepotproj/terraform-provider-entrepot)
and the [Crossplane provider](https://github.com/entrepotproj/Crossplane-provider).

## Scope

In scope: the server and scan workers, the web UI, the Helm chart and the
published images. Vulnerabilities in the packages Entrepot stores or
proxies are not, unless Entrepot's scanning or quarantine fails to handle
them as documented. Findings in Entrepot's own dependencies are welcome too:
Renovate keeps them current, but tell us if one is exploitable through
Entrepot.

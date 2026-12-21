"""Remediation guidance for ``certready explain``: plain text, it never changes anything."""

from __future__ import annotations

import textwrap
from collections.abc import Sequence
from dataclasses import dataclass

from certready.analyze import (
    EXPIRED,
    EXPIRING_SOON,
    LIFETIME_TOO_LONG,
    MANUAL_RENEWAL,
    NAME_MISMATCH,
    SELF_SIGNED,
    SHARED_CERT,
    UNTRUSTED_CA,
    WEAK_KEY,
    WEAK_SIGNATURE,
    WILDCARD,
)


@dataclass(frozen=True)
class Guidance:
    title: str
    text: str


#: Finding codes (see ``certready.analyze``) and general topics, in display order.
GUIDANCE: dict[str, Guidance] = {
    LIFETIME_TOO_LONG: Guidance(
        "Certificate lifetime longer than the coming limit",
        """
        Public CAs may not issue certificates valid for more than 200 days from
        2026-03-15, 100 days from 2027-03-15 and 47 days from 2029-03-15. A
        long-lived certificate keeps working until it expires, but its like-for-like
        replacement cannot be bought: plan for renewals every few weeks, which only
        works when renewal is automated. See 'certready explain acme' and, for
        servers that cannot run a client, 'certready explain iis' and
        'certready explain appliances'. For a private CA the limit is not enforced;
        see 'certready explain internal-ca' and 'certready explain shorten'.
        """,
    ),
    EXPIRED: Guidance(
        "Certificate expired",
        """
        Clients that verify certificates already fail against this endpoint. Renew
        or replace it now, then automate the next renewal so it does not happen
        again ('certready explain acme'). If the endpoint is no longer used, retire
        it instead. Check that the new certificate is actually served: a renewed
        file on disk does nothing until the service reloads it.
        """,
    ),
    EXPIRING_SOON: Guidance(
        "Certificate expiring soon",
        """
        Renew before the expiry date and make sure the service reloads the new
        certificate. If an ACME client is supposed to renew it, check its logs and
        scheduled task or timer: ACME clients renew about 30 days (or one third of
        the lifetime) before expiry, so a certificate this close to expiry usually
        means automation is broken or missing.
        """,
    ),
    WEAK_KEY: Guidance(
        "Weak public key",
        """
        RSA keys under 2048 bits, DSA keys and EC keys under 256 bits are no longer
        accepted by public CAs or modern clients. Generate a new key (RSA 2048/3072
        or ECDSA P-256) when reissuing; ACME clients do this by default. Old
        appliances may only support RSA: RSA 2048 is fine.
        """,
    ),
    WEAK_SIGNATURE: Guidance(
        "Weak signature algorithm",
        """
        SHA-1 and MD5 signatures are rejected by current browsers and TLS
        libraries. Reissue the certificate with SHA-256. If it comes from an
        internal CA, the CA itself may need its signing hash changed (on AD CS:
        the CNGHashAlgorithm setting) and possibly a new CA certificate.
        """,
    ),
    SELF_SIGNED: Guidance(
        "Self-signed certificate",
        """
        Every client must trust this certificate individually, so users learn to
        click through warnings. Replace it with one from a public ACME CA if the
        name is public, or from an internal CA that clients already trust
        ('certready explain internal-ca'). Appliance defaults (iLO/iDRAC, switches,
        printers, NAS) are the usual source: see 'certready explain appliances'.
        """,
    ),
    UNTRUSTED_CA: Guidance(
        "Chain not trusted",
        """
        Either the certificate comes from a private CA (expected for internal
        services: rescan with --ca-file pointing at your root to confirm), or the
        server does not send its intermediate certificate. A missing intermediate
        works in some browsers but breaks curl, Java, Python and other clients:
        configure the full chain (e.g. fullchain.pem with certbot, the
        intermediate in the local computer store on Windows).
        """,
    ),
    NAME_MISMATCH: Guidance(
        "Name not covered by the certificate",
        """
        The host name (or SNI) you scanned is not among the certificate's subject
        alternative names, so verifying clients reject it. Either the server
        serves a default certificate for this name (check SNI bindings, e.g. IIS
        "Require Server Name Indication"), or the certificate needs this name
        added at the next issuance. Scanning by IP address without --sni often
        shows the default certificate rather than the real one.
        """,
    ),
    MANUAL_RENEWAL: Guidance(
        "Renewal looks manual",
        """
        The lifetime is longer than any ACME CA issues, so this certificate was most
        likely bought, requested and installed by hand. At 47 days that is about
        eight renewals a year per certificate. Move it to ACME: most public CAs,
        including commercial ones (DigiCert, Sectigo, GlobalSign, SSL.com), offer
        ACME with External Account Binding, so you can keep your vendor and still
        automate. See 'certready explain acme'.
        """,
    ),
    WILDCARD: Guidance(
        "Wildcard certificate",
        """
        A wildcard is often copied by hand to many servers, and each copy must be
        replaced at every renewal. ACME can issue wildcards (DNS-01 validation
        only), but distributing them still needs a deployment step. Prefer
        per-host certificates obtained by each server's own ACME client, or
        terminate TLS on a load balancer or reverse proxy that renews centrally.
        """,
    ),
    SHARED_CERT: Guidance(
        "Same certificate on several hosts",
        """
        One certificate (and private key) served by several hosts means every one
        of them must be updated at each renewal, and one leaked key affects them
        all. Issue a certificate per host, or automate distribution from a single
        place (configuration management, cert-manager, a central ACME client with
        deploy hooks).
        """,
    ),
    "acme": Guidance(
        "ACME clients",
        """
        certbot (Linux, Apache/nginx plugins): 'certbot --nginx -d example.com';
        renewal runs from a systemd timer or cron job; test it with
        'certbot renew --dry-run'.
        acme.sh (shell, many DNS APIs, deploy hooks for appliances):
        'acme.sh --issue --dns dns_cf -d example.com'.
        win-acme (Windows/IIS): 'wacs.exe' finds IIS sites, installs the
        certificate, updates the bindings and creates a scheduled task.
        Posh-ACME (PowerShell) suits scripted Windows renewals.
        cert-manager (Kubernetes): an Issuer or ClusterIssuer plus a Certificate
        resource or Ingress annotation; it renews and updates Secrets.
        Caddy and Traefik obtain and renew certificates by themselves.
        Use DNS-01 validation for internal names or hosts not reachable from the
        internet; HTTP-01 needs port 80 reachable by the CA. Monitor renewals:
        run 'certready scan --baseline FILE --fail-on attention' on a schedule.
        """,
    ),
    "iis": Guidance(
        "IIS and Windows servers",
        """
        win-acme is the usual choice: it reads the IIS bindings, installs the
        certificate in the local computer store, updates HTTPS bindings (including
        SNI and centralized certificate store setups) and renews from a scheduled
        task. Posh-ACME works for scripted setups and other Windows services. For
        RDP, Exchange, SQL Server or ADFS, use win-acme or Posh-ACME installation
        scripts to bind the new certificate to the service and restart it if
        needed. On a domain, AD CS autoenrollment can renew internal certificates
        automatically.
        """,
    ),
    "appliances": Guidance(
        "Appliances, BMCs and devices without an ACME client",
        """
        Firewalls, load balancers, BMCs (iLO, iDRAC, IPMI), NAS boxes, printers and
        hypervisors rarely run an ACME client. Options, best first: use the
        vendor's built-in ACME support if the firmware has it (several firewalls,
        NAS and load balancers do); renew on another host with acme.sh or certbot
        and push the certificate with the vendor's API or CLI from a deploy hook
        (acme.sh ships hooks for many devices); put the management interface
        behind a reverse proxy that renews itself; or, for internal-only
        interfaces, issue from an internal CA where the 47-day limit does not
        apply. Budget for firmware upgrades on devices with no import API.
        """,
    ),
    "internal-ca": Guidance(
        "Internal CA automation",
        """
        The CA/B Forum limits apply to publicly trusted CAs only; a private CA can
        keep longer lifetimes, but short-lived automated certificates are still
        safer. smallstep step-ca is a small private CA with an ACME endpoint, so
        certbot, acme.sh, win-acme and cert-manager work against it unchanged.
        AD CS supports autoenrollment for domain members; HashiCorp Vault PKI and
        EJBCA also offer ACME. Distribute the root to clients once (GPO, MDM,
        configuration management), then rescan with --ca-file to separate
        private-CA endpoints from genuinely untrusted ones.
        """,
    ),
    "shorten": Guidance(
        "When to shorten lifetimes",
        """
        Shorten once renewal is automated and monitored, not before: a 47-day
        certificate renewed by hand is eight outages waiting to happen each year.
        Public certificates must be at most 200 days from 2026-03-15, 100 days
        from 2027-03-15 and 47 days from 2029-03-15, so automate those first,
        starting with the hosts 'certready scan' grades BLOCKER. For private CAs,
        shorten after the endpoint renews automatically; 90 days or less is a good
        default. Use --target-lifetime 200, 100 or 47 to grade against the step
        you are preparing for.
        """,
    ),
}


class UnknownTopicError(ValueError):
    """Raised for a topic that has no guidance."""


def explain(topics: Sequence[str] = ()) -> str:
    """Guidance for the given finding codes or topics (all of them when none given)."""
    unknown = [t for t in topics if t not in GUIDANCE]
    if unknown:
        raise UnknownTopicError(
            f"no guidance for {', '.join(unknown)}; choose from: {', '.join(GUIDANCE)}"
        )
    blocks = []
    for topic in topics or GUIDANCE:
        guidance = GUIDANCE[topic]
        body = textwrap.dedent(guidance.text).strip()
        blocks.append(f"{topic}: {guidance.title}\n{textwrap.indent(body, '  ')}\n")
    return "\n".join(blocks)

# Subdomain Takeover

A subdomain takeover happens when a DNS record for `sub.example.com` points to a third-party service (CNAME, A, NS, or MX) that no longer has an owner for that name. If an attacker can claim the dangling resource on that provider, they control content served on the victim's subdomain.

Typical setup:

```text
shop.example.com    CNAME   old-store.herokuapp.com
old-store.herokuapp.com     -> app deleted, name unclaimed
Result: anyone who registers that Heroku app name controls shop.example.com
```

## Find Dangling Records

Collect subdomains first, then resolve and inspect CNAME chains:

```bash
subfinder -d example.com -all -silent | tee subs.txt
amass enum -passive -d example.com | sort -u | tee -a subs.txt
curl -s 'https://crt.sh/?q=%25.example.com&output=json' \
  | jq -r '.[].name_value' | sort -u | tee -a subs.txt

dnsx -l subs.txt -cname -resp -silent
for s in $(sort -u subs.txt); do
  echo "== $s"
  dig +short CNAME "$s"
  dig +short A "$s"
done
```

High-value record types:

```text
CNAME   -> SaaS/PaaS app, bucket, CDN, status page, docs host
A/AAAA  -> cloud IP that is now unallocated or reused by another tenant
NS      -> delegated subdomain hosted at a provider with unclaimed zone
MX/TXT  -> dangling mail/verification records (email takeover/phishing, not web)
```

Also check:

- CNAME chains where the final target returns NXDOMAIN or a provider "not found" page.
- Wildcard DNS (`*.example.com`) that hides missing records; compare subdomains that are explicitly listed vs wildcard answers.
- Old/staging subdomains in certificate transparency, Wayback Machine, JavaScript, GitHub commits, and docs.
- Case where the CNAME points to an apex/root domain that expires or resolves elsewhere.

Wildcard check:

```bash
dig +short 'random-does-not-exist-12345.example.com'
```

If a wildcard answers, you need to find the exact target's ownership status, not just a non-200 response.

## Fingerprint The Provider

Fetch each candidate with `curl -si` or `httpx` and inspect title, body, and headers:

```bash
while read -r s; do
  code=$(curl -s -o "/tmp/body.$$" -w '%{http_code}' "http://$s/" || true)
  echo "=== $s ($code)"
  head -c 300 "/tmp/body.$$" | tr '\n' ' '
  echo
done < subs.txt
```

Common unclaimed-service fingerprints (verify the current wording; providers change their error pages):

```text
GitHub Pages       "There isn't a GitHub Pages site here."
Heroku             "No such app" / "heroku | no such app"
AWS S3             "NoSuchBucket" / "The specified bucket does not exist"
CloudFront         "ERROR: The request could not be satisfied" (also check alternate-domain/cert rules)
Azure App Service  "404 Web Site not found" / "Error 404 - Web app not found"
Azure Traffic Mgr  "This Azure Traffic Manager profile is not found"
Netlify            "Not found - Request ID" or "Site not found"
Vercel             "DEPLOYMENT_NOT_FOUND" / "The deployment could not be found"
Fastly             "Fastly error: unknown domain"
Shopify            "Sorry, this shop is currently unavailable."
Tumblr             "Whatever you were looking for, it's not here."
WordPress          "Do you want to register" / "Site not found"
Ghost              "Site not found" / "Failed to lookup view"
Zendesk            "Help Center Closed"
Surge              "project not found"
Bitbucket          "Repository not found"
Readme             "The requested page could not be found"
Intercom           "This page is reserved"
Cargo              "404 Not Found" / "The requested URL was not found"
```

Also check DNS CNAME targets directly:

```bash
dig +short shop.example.com CNAME
dig +short old-store.herokuapp.com
```

A provider error page alone does not prove takeover. Confirm that the specific resource (app name, bucket name, site name, deployment) is available to claim.

## Verify Takeover

Once a candidate is found, confirm you can create the resource under the same provider and name and serve unique content. In authorized tests:

1. Claim the dangling app/bucket/site/repo name on the provider.
2. Publish a harmless unique marker (for example a unique string in an HTML page or HTTP header).
3. Request `https://sub.example.com/` and confirm the marker is served.
4. For NS delegation takeover, create the missing DNS zone on the provider and add a TXT/HTTP marker; use DNS-01 or HTTP-01 to obtain a certificate if testing TLS impact.
5. Remove the claimed resource and report the dangling record after verification.

Do not claim resources outside the program's rules or keep a takeover active longer than needed.

## Impact

- **Shared cookies:** if cookies are set with `Domain=.example.com`, they are sent to `sub.example.com`. An attacker on the subdomain receives them in server logs/requests. Even `HttpOnly` cookies are sent; it only blocks JS reads in the victim origin.
- **Cookie tossing / fixation:** a controlled subdomain can set `Domain=.example.com` cookies, possibly causing duplicate cookie confusion or overwriting values if the app does not distinguish host-only cookies.
- **SameSite bypass:** `SameSite` is site-based, not origin-based. `sub.example.com` and `www.example.com` are same-site, so sibling-subdomain CSRF requests may carry `SameSite=Lax`/`Strict` cookies.
- **CORS trust:** APIs allowing `https://*.example.com` with credentials can be read from the taken-over origin.
- **OAuth / SSO:** a `redirect_uri` allowlist accepting `*.example.com` or a subdomain path can leak codes/tokens.
- **CSP / script trust:** CSP `script-src` allowlists including `*.example.com` can execute attacker JS in the main site's pages if the script loads from the taken-over host.
- **postMessage:** listeners checking only `event.origin.endsWith(".example.com")` or loose regexes accept the taken-over origin.
- **Phishing and TLS:** valid content on a trusted subdomain plus a certificate (some providers auto-provision one) makes phishing and credential capture much more convincing.
- **Mail:** a dangling `MX` or verification record can enable mail interception or sender spoofing depending on SPF/DKIM/DMARC configuration.

## Workflow

1. Enumerate subdomains and DNS records (`CNAME`, `A`, `NS`, `MX`, `TXT`).
2. Resolve CNAME chains and flag targets that return NXDOMAIN or provider-specific "unclaimed" pages.
3. Confirm the target resource is actually claimable on the provider.
4. Claim a harmless marker in-scope, verify traffic reaches it, then remove it and report.
5. Check whether the parent site sets `Domain=.example.com` cookies, allows the subdomain in CORS/OAuth/CSP, or treats it as same-site for CSRF protections.
6. If takeover is not possible, look for related issues: expired domains, dangling cloud buckets, exposed S3/Blob storage, dangling NS delegations, and stale `TXT` verification tokens.

## Tools

- [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) — fingerprint list and provider status
- `nuclei -t http/takeovers/` and `nuclei -t dns/` templates
- `subjack`, `subover`, `dnsreaper`, `tko-subs`
- `subfinder`, `amass`, `assetfinder`, `dnsx`, `httpx`
- `dig`, `host`, `nslookup`

## References

- [Can I take over XYZ?](https://github.com/EdOverflow/can-i-take-over-xyz)
- [OWASP: Testing for Subdomain Takeover](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover)
- [HackTricks: Domain/Subdomain Takeover](https://book.hacktricks.wiki/en/pentesting-web/domain-subdomain-takeover.html)
- [MDN: Cookies and SameSite](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cookies)

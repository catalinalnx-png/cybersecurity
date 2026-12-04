Phishing Email Investigation – DBS/POSB Impersonation

1. Incident Overview

Investigation Type: Phishing Email Analysis  
Impersonated Organization: DBS/POSB  
Subject: Account Notice: Digital Token Update Needed  
Email Date: 12 February 2026  
Classification:Suspicious – Likely Phishing

The investigation focuses on an email impersonating DBS/POSB and requesting customers to update their Digital Token.

2. Email Header Analysis

Display Name: DBS/POSB  
Sender Address: noreply@substackss.firebaseapp.com  
Sender IP: 209.85.222.71

Authentication Results

| Mechanism | Result |
|---|---|
| SPF | PASS |
| DKIM | PASS |
| DMARC | PERMERROR |
| Composite Authentication | PASS |

Security Filter Results

- Microsoft SCL: 5
- Delivery Classification: JunkEmail

Findings:

The sender address uses a firebaseapp.com subdomain rather than an official DBS domain.

SPF and DKIM passed for the sending domain. However, these results do not establish that the sender represents DBS/POSB.

3. URL Analysis

Email Button: Update Your DBS Digital Token

Sanitized URL:
```text
hxxps://email[.]notify[.]thinkific[.]com/c/[REDACTED-TRACKING-TOKEN]
```
Domain: email.notify.thinkific.com

Findings:
- The link does not use an official DBS domain.
- The URL contains a long encoded identifier.
- The final redirect destination has not been verified.
- The link was not opened.

The email also contains an unsubscribe link to bing.com and an image URL referencing the DBS website.

4. VirusTotal Analysis

Domain Analyzed: email.notify.thinkific.com

Reported Detection Results: 2/92 security vendors flagged the domain as malicious.

Reported Detection Names:
- Chong Lua Dao – Malicious
- Criminal IP – Malicious
- Gridinsoft – Suspicious

These results are security indicators and do not independently prove that the specific URL is malicious.

5. Indicators of Compromise (IOCs)

| Indicator | Value |
|---|---|
| Sender domain | substackss.firebaseapp.com |
| Sender IP | 209.85.222.71 |
| URL domain | email.notify.thinkific.com |
| Email subject | Account Notice: Digital Token Update Needed |

The URL tracking token has been redacted from this public report.

6. Risk Assessment

Risk Level: High – Suspected Phishing

Reasons:
- Brand impersonation involving a banking organization.
- Mismatch between the displayed sender identity and actual sender domain.
- Request to update a banking authentication token.
- Suspicious external link.
- Spam

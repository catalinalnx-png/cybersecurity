Phishing Email Investigation – DBS/POSB Impersonation

Project Overview

This project documents a practical phishing email investigation involving an email impersonating DBS/POSB.

The investigation focuses on identifying suspicious sender information, analyzing email authentication results, inspecting URLs, and evaluating domain reputation.

Objectives

- Analyze email headers.
- Identify sender domain inconsistencies.
- Understand SPF, DKIM, and DMARC results.
- Inspect suspicious URLs without opening them.
- Evaluate domain reputation using VirusTotal.
- Document findings and assess potential phishing indicators.

Investigation Process

1. Sender information analysis.
2. Email header analysis.
3. URL structure and domain analysis.
4. VirusTotal reputation check.
5. Identification of Indicators of Compromise (IOCs).
6. Risk assessment and final conclusion.

Tools Used

- **VirusTotal** – Domain reputation analysis.
- **URLScan.io** – Historical search attempted.
- **Email headers** – Authentication and sender analysis.
- **Manual inspection** – URL and domain analysis.

Key Findings

- The email impersonates DBS/POSB.
- The sender address uses a firebaseapp.com subdomain.
- SPF and DKIM passed, but this does not prove the sender is legitimate.
- DMARC returned PERMERROR.
- Microsoft classified the email as Junk Email.
- The main URL uses a domain different from the official DBS domain.
- VirusTotal reported 2/92 malicious detections for the investigated domain.

Final Assessment

The email contains multiple indicators consistent with a phishing attempt.

The investigation classifies the email as Suspicious – Likely Phishing.

The final URL destination was not verified, and no interaction with the suspicious link was performed.

Disclaimer

This project was created for educational purposes as part of a beginner cybersecurity portfolio.

The analysis is based on the available email evidence and reported security tool results. It does not establish that the link successfully stole credentials or executed malicious activity.

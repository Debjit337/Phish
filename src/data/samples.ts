export const SAMPLES: { id: string; title: string; description: string; raw: string }[] = [
  {
    id: "high-phish",
    title: "High risk — spoof + lure URL",
    description: "DMARC/DKIM fail, urgency text, suspicious shortener (thesis-style scenario).",
    raw: `From: "Security Alert" <noreply@paypa1-security.example>
To: user@company.com
Subject: Urgent: verify your account immediately
Authentication-Results: mx.google.com; spf=fail (google.com: domain of noreply@paypa1-security.example does not designate permitted sender) smtp.mailfrom=noreply@paypa1-security.example; dkim=fail (body hash did not verify) header.d=paypa1-security.example; dmarc=fail (p=NONE sp=NONE dis=none) header.from=paypa1-security.example

Your account has been suspended. Click here to verify within 24 hours or access will be locked.

Wire transfer instructions are attached for invoice #9921.

https://bit.ly/verify-now-secure-update
`,
  },
  {
    id: "medium-newsletter",
    title: "Medium — marketing / auth drift",
    description: "SPF pass but DMARC neutral; multiple tracking links.",
    raw: `From: Deals Newsletter <news@mailer.example.org>
To: user@company.com
Subject: Invoice attached — limited offer
Authentication-Results: mx.google.com; spf=pass (google.com: domain of mailer.example.org designates 192.0.2.10 as permitted sender) smtp.mailfrom=news@mailer.example.org; dkim=pass header.d=mailer.example.org; dmarc=neutral header.from=mailer.example.org

Hello! Your invoice is ready. Click here for details.

https://track.mailer.example.org/c/abc
https://track.mailer.example.org/c/def
https://promo.mailer.example.org/sale
`,
  },
  {
    id: "low-legit",
    title: "Low — aligned institutional mail",
    description: "SPF/DKIM/DMARC pass, benign domain (illustrative).",
    raw: `From: IIIT Kottayam <noreply@iiitkottayam.ac.in>
To: student@iiitkottayam.ac.in
Subject: Course registration reminder
Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=iiitkottayam.ac.in; dkim=pass header.d=iiitkottayam.ac.in; dmarc=pass header.from=iiitkottayam.ac.in

This is a routine reminder about registration. No payment links are included.

https://www.iiitkottayam.ac.in/academics
`,
  },
];

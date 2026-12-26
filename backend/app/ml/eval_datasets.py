"""Independent, documented evaluation dataset specification for Module 6 reliability testing.

Design & Safety Guarantees:
- Zero network access: URLs are strictly static text strings; never fetch or visit them.
- Strictly separate from UCI PhiUSIIL (URL) and UCI SMS Spam Collection (message) training data.
- Covers legitimate homepage, deep-path, digits/underscores, query-heavy, and benign-keyword URLs,
  alongside brand-impersonation, login/verify, and obfuscated/shortened phishing URL patterns.
- Message evaluation covers casual/transactional benign messages alongside classic spam, modern
  phishing, spelling variants, and unseen scam templates.
- Provenance, license, version, creation timestamp, and canonical SHA-256 checksum are verified
  programmatically so CI fails if evaluation data is missing or tampered with.
"""

import hashlib
import json
from dataclasses import dataclass
from typing import Literal

EVAL_DATASET_VERSION = "realistic-eval-v1.0.0"
EVAL_DATASET_LICENSE = "MIT (project-authored structural evaluation benchmark; no live malicious feeds)"
EVAL_DATASET_CREATED_UTC = "2026-12-26T00:00:00+00:00"
EVAL_DATASET_SOURCE = "In-repository curated benchmark (backend/app/ml/eval_datasets.py)"


@dataclass(frozen=True)
class EvalUrlSample:
    url: str
    label: Literal[0, 1]  # 0 = legitimate, 1 = suspicious/phishing pattern
    category: str


@dataclass(frozen=True)
class EvalMessageSample:
    text: str
    label: Literal[0, 1]  # 0 = legitimate, 1 = scam/spam pattern
    category: str


# NOTE: All suspicious/phishing URLs below use non-routable/synthetic or RFC 2606 example domains
# or static well-known structural spoofing patterns strictly as text data. Never visit them.
REALISTIC_URL_EVAL: tuple[EvalUrlSample, ...] = (
    # --- Legitimate homepages (8) ---
    EvalUrlSample("https://www.wikipedia.org", 0, "legit_homepage"),
    EvalUrlSample("https://www.python.org", 0, "legit_homepage"),
    EvalUrlSample("https://www.mozilla.org", 0, "legit_homepage"),
    EvalUrlSample("https://www.eff.org", 0, "legit_homepage"),
    EvalUrlSample("https://www.mit.edu", 0, "legit_homepage"),
    EvalUrlSample("https://www.nist.gov", 0, "legit_homepage"),
    EvalUrlSample("https://www.bbc.co.uk", 0, "legit_homepage"),
    EvalUrlSample("https://developer.mozilla.org", 0, "legit_homepage"),
    # --- Legitimate deep-path URLs (8) ---
    EvalUrlSample("https://docs.python.org/3/library/urllib.parse.html", 0, "legit_deep_path"),
    EvalUrlSample("https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers", 0, "legit_deep_path"),
    EvalUrlSample("https://www.nist.gov/cyberframework/getting-started", 0, "legit_deep_path"),
    EvalUrlSample("https://github.com/python/cpython/blob/main/Lib/pathlib.py", 0, "legit_deep_path"),
    EvalUrlSample("https://www.bbc.co.uk/news/technology/world-summary", 0, "legit_deep_path"),
    EvalUrlSample("https://kubernetes.io/docs/concepts/overview/components/", 0, "legit_deep_path"),
    EvalUrlSample("https://fastapi.tiangolo.com/tutorial/security/oauth2-jwt/", 0, "legit_deep_path"),
    EvalUrlSample("https://www.cloudflare.com/learning/security/what-is-phishing/", 0, "legit_deep_path"),
    # --- Legitimate URLs with digits and underscores (8) ---
    EvalUrlSample("https://www.wikipedia.org/wiki/Security_canary_e2e_101", 0, "legit_digits_underscores"),
    EvalUrlSample("https://en.wikipedia.org/wiki/ISO_27001", 0, "legit_digits_underscores"),
    EvalUrlSample("https://en.wikipedia.org/wiki/HTTP_404_error_page", 0, "legit_digits_underscores"),
    EvalUrlSample("https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.t_test_1samp.html", 0, "legit_digits_underscores"),
    EvalUrlSample("https://peps.python.org/pep-0484/", 0, "legit_digits_underscores"),
    EvalUrlSample("https://owasp.org/www-project-top-ten/2021/A01_2021-Broken_Access_Control", 0, "legit_digits_underscores"),
    EvalUrlSample("https://archive.ics.uci.edu/dataset/967/phiusiil_phishing_url_dataset", 0, "legit_digits_underscores"),
    EvalUrlSample("https://datatracker.ietf.org/doc/html/rfc9110", 0, "legit_digits_underscores"),
    # --- Legitimate query-heavy URLs (8) ---
    EvalUrlSample("https://www.openstreetmap.org/search?query=library&zoom=14", 0, "legit_query_heavy"),
    EvalUrlSample("https://duckduckgo.com/?q=python+logging+guide&t=h_&ia=web", 0, "legit_query_heavy"),
    EvalUrlSample("https://pypi.org/search/?q=fastapi&o=&c=Programming+Language+%3A%3A+Python", 0, "legit_query_heavy"),
    EvalUrlSample("https://news.ycombinator.com/item?id=38492011&p=2", 0, "legit_query_heavy"),
    EvalUrlSample("https://stackoverflow.com/questions/tagged/python?tab=Votes&page=3&pagesize=15", 0, "legit_query_heavy"),
    EvalUrlSample("https://www.arxiv.org/list/cs.CR/recent?skip=25&show=50", 0, "legit_query_heavy"),
    EvalUrlSample("https://crates.io/search?q=serde&sort=downloads&page=1", 0, "legit_query_heavy"),
    EvalUrlSample("https://registry.terraform.io/search/modules?q=vpc&verified=true", 0, "legit_query_heavy"),
    # --- Legitimate URLs containing benign keyword substrings (6) ---
    EvalUrlSample("https://www.support-library.org/articles/authoring-guidelines", 0, "legit_benign_keywords"),
    EvalUrlSample("https://www.commandline.dev/tutorials/updated-reference", 0, "legit_benign_keywords"),
    EvalUrlSample("https://www.accountability.org/reports/annual-summary", 0, "legit_benign_keywords"),
    EvalUrlSample("https://www.riverbank-ecology.org/wildlife-survey", 0, "legit_benign_keywords"),
    EvalUrlSample("https://www.pineapple-recipes.example/bake-guide", 0, "legit_benign_keywords"),
    EvalUrlSample("https://www.chase-photography.example/portfolio", 0, "legit_benign_keywords"),
    # --- Phishing: Brand impersonation & lookalikes (10) ---
    EvalUrlSample("https://evilpaypal.com/login?verify=1", 1, "phishing_brand_impersonation"),
    EvalUrlSample("https://paypal-security-update.example/signin", 1, "phishing_brand_impersonation"),
    EvalUrlSample("https://paypal.com.account-check.example/verify", 1, "phishing_brand_impersonation"),
    EvalUrlSample("https://paypa1.com/billing/confirm", 1, "phishing_brand_impersonation"),
    EvalUrlSample("https://g00gle-verify.example/auth/login", 1, "phishing_brand_impersonation"),
    EvalUrlSample("https://rnicrosoft-support.example/password-reset", 1, "phishing_brand_impersonation"),
    EvalUrlSample("https://amazon-billing-alert.example/update", 1, "phishing_brand_impersonation"),
    EvalUrlSample("https://apple-id-locked.example/verify/account", 1, "phishing_brand_impersonation"),
    EvalUrlSample("https://netflix-payment-failed.example/billing", 1, "phishing_brand_impersonation"),
    EvalUrlSample("https://chase-secure-alert.example/signin/confirm", 1, "phishing_brand_impersonation"),
    # --- Phishing: Login & verification lures on non-official/high-abuse TLDs (8) ---
    EvalUrlSample("http://verify-account-now.tk/login", 1, "phishing_login_verify"),
    EvalUrlSample("https://secure-wallet-restore.ml/confirm?user=123", 1, "phishing_login_verify"),
    EvalUrlSample("https://client-billing-notice.ga/webscr?cmd=login", 1, "phishing_login_verify"),
    EvalUrlSample("http://urgent-password-reset.cf/signin", 1, "phishing_login_verify"),
    EvalUrlSample("https://account-suspended-alert.gq/verify", 1, "phishing_login_verify"),
    EvalUrlSample("https://login-check-portal.zip/auth/session", 1, "phishing_login_verify"),
    EvalUrlSample("http://bank-confirm-identity.mov/update", 1, "phishing_login_verify"),
    EvalUrlSample("https://a.b.c.d.verify-session.example:8444/login", 1, "phishing_login_verify"),
    # --- Phishing: Obfuscated, userinfo, IP, punycode, shorteners (8) ---
    EvalUrlSample("http://192.0.2.45/login/verify.php", 1, "phishing_obfuscated_shortener"),
    EvalUrlSample("http://198.51.100.12:8888/signin", 1, "phishing_obfuscated_shortener"),
    EvalUrlSample("https://paypal.com@evil-login.example/verify", 1, "phishing_obfuscated_shortener"),
    EvalUrlSample("https://p\u0430ypal.com/login", 1, "phishing_obfuscated_shortener"),
    EvalUrlSample("https://xn--pple-43d.example/account", 1, "phishing_obfuscated_shortener"),
    EvalUrlSample("https://www.bit.ly/3xFakeVerify", 1, "phishing_obfuscated_shortener"),
    EvalUrlSample("http://tinyurl.com/urgent-reset-99", 1, "phishing_obfuscated_shortener"),
    EvalUrlSample("https://cutt.ly/claim-bonus-login", 1, "phishing_obfuscated_shortener"),
)

REALISTIC_MESSAGE_EVAL: tuple[EvalMessageSample, ...] = (
    # --- Legitimate conversational (8) ---
    EvalMessageSample("Hey, are we still meeting for lunch at 1pm tomorrow?", 0, "legit_conversational"),
    EvalMessageSample("Thanks for sending the notes! I will review them tonight.", 0, "legit_conversational"),
    EvalMessageSample("Can you bring the umbrella when you head home?", 0, "legit_conversational"),
    EvalMessageSample("Happy birthday! Wishing you a wonderful year ahead.", 0, "legit_conversational"),
    EvalMessageSample("I left my charger on the desk in the conference room.", 0, "legit_conversational"),
    EvalMessageSample("Running about ten minutes late because of traffic.", 0, "legit_conversational"),
    EvalMessageSample("Let me know when you finish the presentation slides.", 0, "legit_conversational"),
    EvalMessageSample("Do you want to grab coffee after the lecture?", 0, "legit_conversational"),
    # --- Legitimate transactional (digits, amounts, schedules — shortcut test) (8) ---
    EvalMessageSample("Your library book is due on 2026-12-30. No fines currently apply.", 0, "legit_transactional"),
    EvalMessageSample("Dental appointment reminder: Tuesday at 10:30 AM at Main Street Clinic.", 0, "legit_transactional"),
    EvalMessageSample("Order #48291 has shipped via standard ground. Estimated arrival is Friday.", 0, "legit_transactional"),
    EvalMessageSample("Receipt: Thank you for your donation of $25.00 to the community archive.", 0, "legit_transactional"),
    EvalMessageSample("Flight AB1234 gate changed from B12 to C04. Boarding starts at 14:20.", 0, "legit_transactional"),
    EvalMessageSample("Your electricity statement for November is $84.50 and is scheduled for autopay.", 0, "legit_transactional"),
    EvalMessageSample("Gym membership renewed for $39.00. Keep receipt #77412 for your records.", 0, "legit_transactional"),
    EvalMessageSample("Parcel delivered to front porch at 16:45. Ref 991820.", 0, "legit_transactional"),
    # --- Classic 2011-style spam/scam (6) ---
    EvalMessageSample("URGENT! You have won a free cash prize of £1000. Call 09061701461 immediately to claim.", 1, "scam_classic_spam"),
    EvalMessageSample("CONGRATS! Your mobile number won $5000 lottery! TXT CLAIM to 87121 now!", 1, "scam_classic_spam"),
    EvalMessageSample("FREE entry to win a brand new iPhone! Reply YES to 80077. T&C apply.", 1, "scam_classic_spam"),
    EvalMessageSample("You are selected for a guaranteed £2000 holiday voucher. Call 08712400200 today.", 1, "scam_classic_spam"),
    EvalMessageSample("Last chance! Claim your unclaimed prize money $1500 before midnight!", 1, "scam_classic_spam"),
    EvalMessageSample("Winner!! As a valued customer you have been awarded a £900 bonus reward. Call now.", 1, "scam_classic_spam"),
    # --- Modern phishing/OTP/bank/delivery scams (8) ---
    EvalMessageSample("Security Alert: Unusual sign-in detected. Verify your bank account now or access will be suspended.", 1, "scam_modern_phishing"),
    EvalMessageSample("Your package could not be delivered due to unpaid customs fee of $2.99. Confirm address here.", 1, "scam_modern_phishing"),
    EvalMessageSample("Share your 6-digit OTP immediately with support to cancel the unauthorized transfer.", 1, "scam_modern_phishing"),
    EvalMessageSample("IRS notice: You owe overdue taxes of $1,420. Pay within 24 hours to avoid legal action.", 1, "scam_modern_phishing"),
    EvalMessageSample("Netflix billing failed. Update your payment card immediately to keep watching.", 1, "scam_modern_phishing"),
    EvalMessageSample("Bank Fraud Desk: Reply with your PIN and passcode to block a $950 wire transfer.", 1, "scam_modern_phishing"),
    EvalMessageSample("Your crypto wallet will be locked unless you confirm your seed phrase right away.", 1, "scam_modern_phishing"),
    EvalMessageSample("Payroll update: Confirm your direct deposit password before 5pm or salary is delayed.", 1, "scam_modern_phishing"),
    # --- Spelling/obfuscation variants (6) ---
    EvalMessageSample("URG3NT: Y0ur acc0unt is l0cked. V3rify your p@ssword immediately to avoid suspension.", 1, "scam_spelling_variants"),
    EvalMessageSample("Fr3e c@sh pr1ze waiting!! Cl@im $2500 b0nus right now call 998877.", 1, "scam_spelling_variants"),
    EvalMessageSample("S h a r e your O T P code asap to stop a pending charge on your card.", 1, "scam_spelling_variants"),
    EvalMessageSample("Congratulatons u hv won a lottary reward of rs 50000 click link to cliam.", 1, "scam_spelling_variants"),
    EvalMessageSample("Your bank acct has ben suspendedd. Updte login detailz immediately.", 1, "scam_spelling_variants"),
    EvalMessageSample("Pymnt faild for ur subscription. Confrm debit card info today.", 1, "scam_spelling_variants"),
    # --- Unseen modern pretext templates (6) ---
    EvalMessageSample("Hi Mom, I dropped my phone and broke it. This is my new number, can you send $400 urgently?", 1, "scam_unseen_template"),
    EvalMessageSample("HR Dept: Please download the updated bonus schedule and sign in with your work credentials.", 1, "scam_unseen_template"),
    EvalMessageSample("Remote job offer: Earn $350 daily liking videos. Pay a small onboarding deposit to start.", 1, "scam_unseen_template"),
    EvalMessageSample("Dear colleague, I am stuck in a meeting. Buy four $100 gift cards and send me the codes now.", 1, "scam_unseen_template"),
    EvalMessageSample("Toll Agency: Unpaid balance of $6.45 recorded today. Settle immediately to prevent license hold.", 1, "scam_unseen_template"),
    EvalMessageSample("Cloud storage full! Your photos will be permanently deleted in 2 hours unless you upgrade payment.", 1, "scam_unseen_template"),
)


def serialize_eval_dataset() -> dict[str, object]:
    """Return canonical JSON-serializable representation of the evaluation benchmark."""
    return {
        "version": EVAL_DATASET_VERSION,
        "source": EVAL_DATASET_SOURCE,
        "license": EVAL_DATASET_LICENSE,
        "created_at_utc": EVAL_DATASET_CREATED_UTC,
        "safety_note": "URLs are static evaluation strings only. Never visit or fetch them.",
        "urls": [{"url": s.url, "label": s.label, "category": s.category} for s in REALISTIC_URL_EVAL],
        "messages": [{"text": s.text, "label": s.label, "category": s.category} for s in REALISTIC_MESSAGE_EVAL],
    }


def compute_eval_dataset_sha256() -> str:
    """Return deterministic SHA-256 hex digest of the canonical evaluation dataset JSON."""
    canonical = json.dumps(serialize_eval_dataset(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

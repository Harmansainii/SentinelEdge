FUZZY_AVAILABLE = False

KNOWN_PHISHING_URLS = [
    "http://paypal.com.secure-login.tk/webscr?cmd=login",
    "http://www.paypal.com.account-verify.ml/signin",
    "http://amazon.com.account-verify.tk/signin",
    "http://signin.amazon.com.secure-login.ml/verify",
    "http://secure.bankofamerica.com.login-verify.tk/signin",
    "http://apple.com.account-verify.tk/signin",
    "http://appleid.apple.com.secure-login.ml/verify",
    "http://microsoft.com.account-verify.tk/signin",
    "http://login.microsoftonline.com.secure.ml/auth",
    "http://netflix.com.account-verify.tk/signin",
    "http://192.168.1.1/login/verify/account",
    "http://45.33.32.156/login/verify/account",
    "http://google.com.account-verify.tk/signin",
    "http://accounts.google.com.login-secure.ml/auth",
    "http://facebook.com.account-verify.tk/login",
    "http://instagram.com.account-verify.tk/login",
    "http://twitter.com.account-verify.ml/signin",
    "http://linkedin.com.account-verify.xyz/signin",
    "http://blockchain.com.wallet-verify.tk/login",
    "http://irs.gov.refund-verify.tk/account/login",
    "http://chase.com.account-verify.tk/signin/login",
    "http://citibank.com.secure-login.xyz/account/verify",
    "http://hsbc.com.account-verify.ml/signin/login",
    "http://sbi.secure-login.tk/netbanking/verify",
    "http://hdfcbank.com.secure-login.ml/account",
    "http://secure-login-verify.tk/account/signin",
    "http://account-update-secure.ml/login/verify",
    "http://verify-account-secure.xyz/signin/login",
    "http://www.paypa1.com/account/verify/login",
    "http://www.amaz0n.com/signin/verify/account"
]

def compute_hashes() -> list:
    return []

KNOWN_HASHES = compute_hashes()

def match_url(url: str) -> dict:
    return {
        "available": False,
        "max_similarity": 0,
        "matched_url": None,
        "is_similar": False,
        "error": "ssdeep not available"
    }

def get_fuzzy_contribution(match_result: dict) -> int:
    return 0

import csv
import random

safe_urls = [
    "https://www.google.com",
    "https://github.com/login",
    "https://www.microsoft.com/en-us/",
    "https://aws.amazon.com/",
    "https://www.apple.com/mac/",
    "https://www.wikipedia.org/",
    "https://www.nytimes.com/",
    "https://twitter.com/home",
    "https://www.linkedin.com/feed/",
    "https://www.paypal.com/us/home"
]

phish_urls = [
    "http://paypal.com.secure-login.tk/webscr?cmd=login",
    "http://www.paypal.com.account-verify.ml/signin",
    "http://amazon.com.account-verify.tk/signin",
    "http://signin.amazon.com.secure-login.ml/verify",
    "http://secure.bankofamerica.com.login-verify.tk/signin",
    "http://apple.com.account-verify.tk/signin",
    "http://appleid.apple.com.secure-login.ml/verify",
    "http://microsoft.com.account-verify.tk/signin",
    "http://192.168.1.1/login/verify/account",
    "http://45.33.32.156/login/verify/account",
]

with open("sentineledge_dataset.csv", "w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow(["url", "label", "type"])
    
    # 250 safe
    for _ in range(250):
        writer.writerow([random.choice(safe_urls) + "?session=" + str(random.randint(1000, 9999)), 0, "benign"])
        
    # 250 phish
    for _ in range(250):
        writer.writerow([random.choice(phish_urls) + "&id=" + str(random.randint(1000, 9999)), 1, "phishing"])

print("Successfully generated sentineledge_dataset.csv with 500 URLs!")

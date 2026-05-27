function analyzeURL(url) {
  let score = 0;
  const flags = [];
  let parsedUrl;

  try {
    parsedUrl = new URL(url);
  } catch (e) {
    return { score: 0, riskLevel: "safe", flags: [] };
  }

  const hostname = parsedUrl.hostname;
  const fullUrl = url;
  const protocol = parsedUrl.protocol;
  const pathname = parsedUrl.pathname;

  // CHECK 1 — Suspicious TLD (+20 pts)
  const suspiciousTLDs = ['.xyz', '.tk', '.ml', '.ga', '.cf', '.pw', '.top', '.click', '.gq'];
  const tldMatch = hostname.match(/\.[a-z]+$/i);
  if (tldMatch && suspiciousTLDs.includes(tldMatch[0].toLowerCase())) {
    score += 20;
    flags.push({
      label: "Suspicious TLD",
      detail: "Domain uses a high-risk free TLD",
      points: 20,
      severity: "medium"
    });
  }

  // CHECK 2 — IP address as hostname (+25 pts)
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
    score += 25;
    flags.push({
      label: "IP address hostname",
      detail: "Site uses a raw IP instead of a domain name",
      points: 25,
      severity: "high"
    });
  }

  // CHECK 3 — Excessive subdomains (+15 pts)
  const dotCount = (hostname.match(/\./g) || []).length;
  if (dotCount > 3) {
    score += 15;
    flags.push({
      label: "Excessive subdomains",
      detail: "More than 3 subdomains — possible domain spoofing",
      points: 15,
      severity: "medium"
    });
  }

  // CHECK 4 — Long URL (+15 pts)
  if (fullUrl.length > 75) {
    score += 15;
    flags.push({
      label: "Suspicious URL length",
      detail: "URL is unusually long — possible obfuscation",
      points: 15,
      severity: "medium"
    });
  }

  // CHECK 5 — Sensitive keywords in path (+20 pts)
  const keywords = ["login", "verify", "secure", "account", "update", "banking", "password", "confirm", "signin", "webscr"];
  const pathLower = pathname.toLowerCase();
  const keywordInPath = keywords.some(kw => pathLower.includes(kw));
  if (keywordInPath) {
    score += 20;
    flags.push({
      label: "Sensitive keyword in path",
      detail: "URL path contains a credential-harvesting keyword",
      points: 20,
      severity: "medium"
    });
  }

  // CHECK 6 — HTTP + sensitive keyword (+30 pts)
  const urlLower = fullUrl.toLowerCase();
  const keywordInUrl = keywords.some(kw => urlLower.includes(kw));
  if (protocol === "http:" && keywordInUrl) {
    score += 30;
    flags.push({
      label: "Plaintext connection with sensitive keyword",
      detail: "Unencrypted HTTP combined with a login-related keyword",
      points: 30,
      severity: "high"
    });
  }

  // CHECK 7 — Hyphen-heavy domain (+10 pts)
  const hyphenCount = (hostname.match(/-/g) || []).length;
  if (hyphenCount >= 2) {
    score += 10;
    flags.push({
      label: "Hyphen-heavy domain",
      detail: "Multiple hyphens in domain — common phishing pattern",
      points: 10,
      severity: "low"
    });
  }

  // Cap score at 100
  score = Math.min(score, 100);

  // Determine risk level
  let riskLevel = "safe";
  if (score >= 30 && score <= 59) {
    riskLevel = "suspicious";
  } else if (score >= 60) {
    riskLevel = "danger";
  }

  return { score, riskLevel, flags };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'ANALYZE') {
    const result = analyzeURL(message.url);
    try {
      const hostname = new URL(message.url).hostname;
      chrome.storage.local.set({ [hostname]: { ...result, timestamp: Date.now() } });
    } catch (e) {
      // Ignore if url is not valid
    }
    sendResponse(result);
    return true;
  }
});

// DEMO — triggers DANGER (score ~80):
// http://secure-login.payp4l.tk/verify/account?update=true
// Flags: HTTP+keyword (+30), suspicious TLD (+20), keyword in path (+20), hyphen domain (+10)

// DEMO — triggers SAFE (score 0):
// https://www.google.com

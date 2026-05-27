import socket
import ssl
from datetime import datetime

try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

def check_ssl(hostname: str) -> dict:
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                
                issuer = dict(x[0] for x in cert.get("issuer", []))
                issuer_name = issuer.get("organizationName", "Unknown")
                
                not_after_str = cert.get("notAfter")
                not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                days_until = (not_after - datetime.utcnow()).days
                
                return {
                    "valid": True,
                    "issuer": issuer_name,
                    "expiry_date": not_after.strftime("%Y-%m-%d"),
                    "days_until_expiry": days_until,
                    "error": None
                }
    except Exception as e:
        return {
            "valid": False,
            "issuer": "",
            "expiry_date": "",
            "days_until_expiry": 0,
            "error": str(e)
        }

def check_whois(domain: str) -> dict:
    if not WHOIS_AVAILABLE:
        return {
            "registered": False,
            "creation_date": "",
            "age_days": -1,
            "registrar": "",
            "error": "python-whois not installed"
        }
        
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
            
        if creation_date:
            age_days = (datetime.now() - creation_date).days
            creation_str = creation_date.strftime("%Y-%m-%d")
        else:
            age_days = -1
            creation_str = ""
            
        registrar = w.registrar
        if isinstance(registrar, list):
            registrar = registrar[0]
            
        return {
            "registered": True,
            "creation_date": creation_str,
            "age_days": age_days,
            "registrar": registrar or "Unknown",
            "error": None
        }
    except Exception as e:
        return {
            "registered": False,
            "creation_date": "",
            "age_days": -1,
            "registrar": "",
            "error": str(e)
        }

def get_risk_flags(ssl_r: dict, whois_r: dict) -> list:
    flags = []
    try:
        if not ssl_r.get("valid", False):
            flags.append({
                "label": "SSL Invalid",
                "detail": f"SSL certificate check failed: {ssl_r.get('error', 'Unknown')}",
                "severity": "high"
            })
        else:
            days = ssl_r.get("days_until_expiry", 0)
            if days < 7:
                flags.append({
                    "label": "SSL Expiring Soon",
                    "detail": f"SSL certificate expires in {days} days",
                    "severity": "high"
                })
            elif days < 30:
                flags.append({
                    "label": "SSL Expiring",
                    "detail": f"SSL certificate expires in {days} days",
                    "severity": "medium"
                })
                
        if not whois_r.get("registered", False):
            if whois_r.get("error") != "python-whois not installed":
                flags.append({
                    "label": "No WHOIS Data",
                    "detail": "Could not retrieve domain registration info",
                    "severity": "medium"
                })
        else:
            age = whois_r.get("age_days", -1)
            if age >= 0:
                if age < 7:
                    flags.append({
                        "label": "Very New Domain",
                        "detail": f"Domain is only {age} days old",
                        "severity": "high"
                    })
                elif age < 30:
                    flags.append({
                        "label": "New Domain",
                        "detail": f"Domain is only {age} days old",
                        "severity": "medium"
                    })
                    
    except Exception:
        pass
        
    return flags

import sqlite3
import json
from datetime import datetime, timedelta

DB_FILE = "sentineledge.db"

def init_db():
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute('''
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT,
                domain TEXT,
                risk_score INTEGER,
                risk_level TEXT,
                ml_prediction REAL,
                fuzzy_similarity INTEGER,
                flags_json TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        try:
            c.execute("ALTER TABLE scans ADD COLUMN status TEXT DEFAULT 'open'")
        except Exception:
            pass # Column may already exist
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"DB init error: {e}")

def save_scan(url, domain, risk_score, risk_level, ml_prediction, fuzzy_similarity, flags):
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        flags_json = json.dumps(flags)
        c.execute('''
            INSERT INTO scans (url, domain, risk_score, risk_level, ml_prediction, fuzzy_similarity, flags_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (url, domain, risk_score, risk_level, ml_prediction, fuzzy_similarity, flags_json))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"DB save error: {e}")

def get_recent_scans(limit=50) -> list:
    try:
        conn = sqlite3.connect(DB_FILE)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute('SELECT * FROM scans ORDER BY timestamp DESC LIMIT ?', (limit,))
        rows = c.fetchall()
        conn.close()
        
        results = []
        for row in rows:
            r = dict(row)
            try:
                r["flags"] = json.loads(r["flags_json"])
            except:
                r["flags"] = []
            results.append(r)
        return results
    except Exception as e:
        print(f"DB recent scans error: {e}")
        return []

def get_stats() -> dict:
    try:
        conn = sqlite3.connect(DB_FILE)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        c.execute('SELECT COUNT(*) as total FROM scans')
        total = c.fetchone()["total"]
        
        c.execute('SELECT COUNT(*) as count FROM scans WHERE risk_level="danger"')
        danger_count = c.fetchone()["count"]
        
        c.execute('SELECT COUNT(*) as count FROM scans WHERE risk_level="suspicious"')
        suspicious_count = c.fetchone()["count"]
        
        c.execute('SELECT COUNT(*) as count FROM scans WHERE risk_level="safe"')
        safe_count = c.fetchone()["count"]
        
        c.execute('SELECT AVG(risk_score) as avg_score FROM scans')
        avg_row = c.fetchone()
        avg_score = avg_row["avg_score"] if avg_row["avg_score"] else 0.0
        
        twenty_four_hours_ago = (datetime.utcnow() - timedelta(hours=24)).strftime('%Y-%m-%d %H:%M:%S')
        c.execute('SELECT timestamp FROM scans WHERE timestamp >= ?', (twenty_four_hours_ago,))
        timestamps = c.fetchall()
        
        scans_by_hour = {}
        for row in timestamps:
            ts = row["timestamp"]
            hour_str = ts[11:13] + ":00"
            scans_by_hour[hour_str] = scans_by_hour.get(hour_str, 0) + 1
            
        c.execute('''
            SELECT domain, COUNT(*) as count 
            FROM scans 
            WHERE risk_level IN ("danger", "suspicious") 
            GROUP BY domain 
            ORDER BY count DESC 
            LIMIT 5
        ''')
        top_domains = [row["domain"] for row in c.fetchall() if row["domain"]]
        
        conn.close()
        
        return {
            "total": total,
            "danger_count": danger_count,
            "suspicious_count": suspicious_count,
            "safe_count": safe_count,
            "avg_score": float(avg_score),
            "scans_by_hour": scans_by_hour,
            "top_flagged_domains": top_domains
        }
    except Exception as e:
        print(f"DB stats error: {e}")
        return {
            "total": 0, "danger_count": 0, "suspicious_count": 0, "safe_count": 0,
            "avg_score": 0.0, "scans_by_hour": {}, "top_flagged_domains": []
        }

def get_all_scans() -> list:
    try:
        conn = sqlite3.connect(DB_FILE)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        c.execute('SELECT * FROM scans ORDER BY timestamp DESC')
        rows = c.fetchall()
        conn.close()
        
        results = []
        for row in rows:
            r = dict(row)
            try:
                r["flags"] = json.loads(r["flags_json"])
            except:
                r["flags"] = []
            results.append(r)
        return results
    except Exception as e:
        print(f"DB all scans error: {e}")
        return []

def update_alert_status(scan_id: int, new_status: str):
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute('UPDATE scans SET status = ? WHERE id = ?', (new_status, scan_id))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"DB update status error: {e}")

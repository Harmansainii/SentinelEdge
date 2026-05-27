import sqlite3
import json

DB_PATH = "sentineledge.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            domain TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            flags_json TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

def save_scan(url, domain, risk_score, risk_level, flags):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO scans (url, domain, risk_score, risk_level, flags_json)
        VALUES (?, ?, ?, ?, ?)
    ''', (url, domain, risk_score, risk_level, json.dumps(flags)))
    conn.commit()
    conn.close()

def get_recent_scans(limit=50):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM scans ORDER BY timestamp DESC LIMIT ?', (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [dict(row) for row in rows]

def get_stats():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('SELECT risk_level, COUNT(*) FROM scans GROUP BY risk_level')
    rows = cursor.fetchall()
    conn.close()
    
    stats = {
        'total': 0,
        'danger_count': 0,
        'suspicious_count': 0,
        'safe_count': 0
    }
    
    for level, count in rows:
        stats['total'] += count
        if level == 'danger':
            stats['danger_count'] += count
        elif level == 'suspicious':
            stats['suspicious_count'] += count
        elif level == 'safe':
            stats['safe_count'] += count
            
    return stats

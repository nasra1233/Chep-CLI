import sqlite3
import json
from datetime import datetime
from typing import List, Dict, Any

class Database:
    def __init__(self, db_path='chep.db'):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                status TEXT NOT NULL
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                vuln_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                url TEXT NOT NULL,
                parameter TEXT,
                payload TEXT,
                description TEXT,
                evidence TEXT,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans (id)
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS headers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                url TEXT NOT NULL,
                header_name TEXT NOT NULL,
                header_value TEXT,
                status TEXT NOT NULL,
                recommendation TEXT,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans (id)
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def create_scan(self, target: str, scan_type: str) -> int:
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        timestamp = datetime.now().isoformat()
        cursor.execute(
            'INSERT INTO scans (target, scan_type, timestamp, status) VALUES (?, ?, ?, ?)',
            (target, scan_type, timestamp, 'running')
        )
        
        scan_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        return scan_id if scan_id is not None else 0
    
    def update_scan_status(self, scan_id: int, status: str):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('UPDATE scans SET status = ? WHERE id = ?', (status, scan_id))
        
        conn.commit()
        conn.close()
    
    def add_vulnerability(self, scan_id: int, vuln_data: Dict[str, Any]):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        timestamp = datetime.now().isoformat()
        cursor.execute('''
            INSERT INTO vulnerabilities 
            (scan_id, vuln_type, severity, url, parameter, payload, description, evidence, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            scan_id,
            vuln_data.get('type'),
            vuln_data.get('severity'),
            vuln_data.get('url'),
            vuln_data.get('parameter'),
            vuln_data.get('payload'),
            vuln_data.get('description'),
            vuln_data.get('evidence'),
            timestamp
        ))
        
        conn.commit()
        conn.close()
    
    def add_header_finding(self, scan_id: int, header_data: Dict[str, Any]):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        timestamp = datetime.now().isoformat()
        cursor.execute('''
            INSERT INTO headers 
            (scan_id, url, header_name, header_value, status, recommendation, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            scan_id,
            header_data.get('url'),
            header_data.get('header_name'),
            header_data.get('header_value'),
            header_data.get('status'),
            header_data.get('recommendation'),
            timestamp
        ))
        
        conn.commit()
        conn.close()
    
    def get_scan_results(self, scan_id: int) -> Dict[str, Any]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM scans WHERE id = ?', (scan_id,))
        scan = dict(cursor.fetchone())
        
        cursor.execute('SELECT * FROM vulnerabilities WHERE scan_id = ?', (scan_id,))
        vulnerabilities = [dict(row) for row in cursor.fetchall()]
        
        cursor.execute('SELECT * FROM headers WHERE scan_id = ?', (scan_id,))
        headers = [dict(row) for row in cursor.fetchall()]
        
        conn.close()
        
        return {
            'scan': scan,
            'vulnerabilities': vulnerabilities,
            'headers': headers
        }
    
    def get_all_scans(self) -> List[Dict[str, Any]]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM scans ORDER BY timestamp DESC')
        scans = [dict(row) for row in cursor.fetchall()]
        
        conn.close()
        return scans

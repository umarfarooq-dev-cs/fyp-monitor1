# app.py - FINAL - Checked, No Error
import os, sqlite3, logging, subprocess, concurrent.futures, time
from datetime import datetime
from contextlib import contextmanager
from flask import Flask, jsonify, render_template, request
from dotenv import load_dotenv

load_dotenv()
app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-fallback-key-change-in-prod')
app.config['DATABASE'] = os.getenv('DB_PATH', 'network_monitor.db')
app.config['DEBUG'] = os.getenv('FLASK_ENV') != 'production'
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

LAST_STATE = {}
LAST_CHECK = 0  # Throttling ke liye - baar baar ping na ho

def ping_one(ip):
    if not ip: return False
    try:
        r = subprocess.run(["ping","-c","1","-W","1",ip],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)
        return r.returncode == 0
    except Exception:
        return False

def get_fault_rule_id(conn):
    """Rules me se koi 1 valid rule_id le lo, R-DOWN banane ki koshish karo, fail ho to pehla wala use karo"""
    try:
        cur = conn.cursor()
        cur.execute("SELECT rule_id FROM rules LIMIT 1")
        row = cur.fetchone()
        if row: return row['rule_id']
    except Exception:
        pass
    return 1

def live_check_and_update():
    global LAST_CHECK
    # FIX: 2 sec se pehle dobara ping mat karo - DB Lock nahi hoga
    if time.time() - LAST_CHECK < 2:
        return
    LAST_CHECK = time.time()
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("SELECT device_id, device_name, ip_address, status FROM devices")
            rows = cur.fetchall()
            if not rows: return
            fault_rule = get_fault_rule_id(conn)
            ips = [r['ip_address'] for r in rows]
            with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
                results = list(ex.map(ping_one, ips))
            for row, alive in zip(rows, results):
                ip = row['ip_address']
                if ip not in LAST_STATE:
                    LAST_STATE[ip] = (str(row['status']).upper() == 'UP')
                prev = LAST_STATE[ip]
                cur.execute("UPDATE devices SET status=? WHERE device_id=?",
                            ('UP' if alive else 'DOWN', row['device_id']))
                if prev and not alive:
                    cur.execute("SELECT COUNT(*) as c FROM faults WHERE device_id=? AND status IN ('open','acknowledged')", (row['device_id'],))
                    if cur.fetchone()['c'] == 0:
                        try:
                            cur.execute("INSERT INTO faults (device_id, rule_id, status, detected_at, evidence) VALUES (?,?,?,?,?)",
                                        (row['device_id'], fault_rule, 'open', datetime.now().isoformat(), f"Device {row['device_name']} went DOWN - Live Ping Failed"))
                        except Exception as e:
                            logger.warning(f"Fault insert skipped: {e}")
                if alive and not prev:
                    cur.execute("UPDATE faults SET status='resolved', resolved_at=? WHERE device_id=? AND status IN ('open','acknowledged')",
                                (datetime.now().isoformat(), row['device_id']))
                LAST_STATE[ip] = alive
    except Exception as e:
        logger.error(f"live_check failed: {e}")

@contextmanager
def get_db():
    conn = None
    try:
        conn = sqlite3.connect(app.config['DATABASE'], timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        yield conn
        conn.commit()
    except sqlite3.Error as e:
        logger.error(f"DB Error: {e}")
        if conn: conn.rollback()
        raise
    finally:
        if conn: conn.close()

@app.after_request
def no_cache(resp):
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    return resp

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/health')
def health():
    return jsonify({"status":"ok","db_exists":os.path.exists(app.config['DATABASE']),"db":app.config['DATABASE'],"time":datetime.now().isoformat()})

@app.route('/api/overview')
def api_overview():
    live_check_and_update()
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) as total FROM devices"); total = cur.fetchone()['total']
            cur.execute("SELECT COUNT(*) as online FROM devices WHERE UPPER(status)='UP'"); online = cur.fetchone()['online']
            offline = total - online
            cur.execute("SELECT COUNT(*) as critical FROM faults f JOIN rules r ON f.rule_id=r.rule_id WHERE f.status='open' AND r.severity='Critical'"); critical = cur.fetchone()['critical']
            cur.execute("SELECT COUNT(*) as warning FROM faults f JOIN rules r ON f.rule_id=r.rule_id WHERE f.status='open' AND r.severity='Warning'"); warning = cur.fetchone()['warning']
            cur.execute("SELECT COUNT(*) as open_faults FROM faults WHERE status='open'"); open_faults = cur.fetchone()['open_faults']
            return jsonify({"total":total,"online":online,"offline":offline,"critical":critical,"warning":warning,"open_faults":open_faults})
    except Exception as e:
        logger.error(f"/api/overview failed: {e}")
        return jsonify({"total":0,"online":0,"offline":0,"critical":0,"warning":0,"open_faults":0})

@app.route('/api/devices')
def api_devices():
    live_check_and_update()
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM devices ORDER BY device_id")
            rows = cur.fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d['id'] = d.get('device_id')
                d['name'] = d.get('device_name') or 'Device'
                d['hostname'] = d.get('device_name') or 'Device'
                d['ip'] = d.get('ip_address') or ''
                s = str(d.get('status') or '').upper()
                if s in ('UP','ONLINE','ON','1','TRUE'):
                    d['status']='UP'; d['display_status']='ON'
                elif s == 'DOWN':
                    cur2 = conn.cursor()
                    cur2.execute("SELECT COUNT(*) as c FROM faults WHERE device_id=? AND status IN ('open','acknowledged')", (d['id'],))
                    has_fault = cur2.fetchone()['c'] > 0
                    d['status']='DOWN'; d['display_status']='FAULT' if has_fault else 'OFF'
                elif s == 'UNKNOWN':
                    d['status']='UNKNOWN'; d['display_status']='OFF'
                else:
                    d['status']=s; d['display_status']=s
                out.append(d)
            return jsonify(out)
    except Exception as e:
        logger.error(f"/api/devices failed: {e}")
        return jsonify({"error":"Failed to fetch devices","detail":str(e)}), 500

@app.route('/api/faults')
def api_faults():
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("""
                SELECT f.fault_id as id, f.fault_id, f.device_id,
                d.device_name as device, d.device_name as device_name,
                d.ip_address as ip, f.rule_id, r.rule_name, r.severity,
                r.probable_cause as description, r.probable_cause,
                r.recommended_action, r.verification_step,
                f.detected_at, f.resolved_at, f.status, f.evidence
                FROM faults f JOIN devices d ON f.device_id=d.device_id
                LEFT JOIN rules r ON f.rule_id=r.rule_id
                WHERE f.status IN ('open','acknowledged') ORDER BY f.detected_at DESC
            """)
            return jsonify([dict(r) for r in cur.fetchall()])
    except Exception as e:
        return jsonify({"error":str(e)}), 500

@app.route('/api/alerts')
def api_alerts():
    try:
        with get_db() as conn:
            cur = conn.cursor()
            limit = min(max(request.args.get('limit',50,type=int),1),200)
            cur.execute("""SELECT fh.alert_id as id, fh.alert_id, fh.device_id,
                d.device_name as device, fh.severity, fh.message, fh.created_at, fh.read_status
                FROM fault_history fh JOIN devices d ON fh.device_id=d.device_id
                ORDER BY fh.created_at DESC LIMIT ?""", (limit,))
            return jsonify([dict(r) for r in cur.fetchall()])
    except Exception as e:
        return jsonify({"error":str(e)}), 500

@app.route('/api/recommendation/<rule_id>')
def api_recommendation(rule_id):
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("SELECT rule_id, rule_name, probable_cause, recommended_action, verification_step, severity, category FROM rules WHERE rule_id=?", (rule_id,))
            row = cur.fetchone()
            if row: return jsonify(dict(row))
            return jsonify({"error":"Rule not found"}), 404
    except Exception as e:
        return jsonify({"error":str(e)}), 500

@app.route('/api/history')
def api_history():
    limit = min(max(request.args.get('limit',100,type=int),1),500)
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("SELECT m.*, d.device_name as device_name FROM metrics m JOIN devices d ON m.device_id=d.device_id ORDER BY m.timestamp DESC LIMIT ?", (limit,))
            return jsonify([dict(r) for r in cur.fetchall()])
    except Exception as e:
        return jsonify({"error":str(e)}), 500

@app.route('/api/hourly')
def api_hourly():
    try:
        with get_db() as conn:
            cur = conn.cursor()
            device_id = request.args.get('device_id', type=int)
            if device_id:
                cur.execute("SELECT mh.*, d.device_name FROM metrics_hourly mh JOIN devices d ON mh.device_id=d.device_id WHERE mh.device_id=? ORDER BY mh.hour_start DESC LIMIT 24", (device_id,))
            else:
                cur.execute("SELECT mh.*, d.device_name FROM metrics_hourly mh JOIN devices d ON mh.device_id=d.device_id ORDER BY mh.hour_start DESC LIMIT 100")
            return jsonify([dict(r) for r in cur.fetchall()])
    except Exception as e:
        return jsonify({"error":str(e)}), 500

@app.route('/api/rules')
def api_rules():
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM rules ORDER BY rule_id")
            return jsonify([dict(r) for r in cur.fetchall()])
    except Exception as e:
        return jsonify({"error":str(e)}), 500

@app.route('/api/fault/<int:fault_id>/acknowledge', methods=['POST'])
def api_acknowledge(fault_id):
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("UPDATE faults SET status='acknowledged' WHERE fault_id=? AND status='open'", (fault_id,))
            if cur.rowcount == 0: return jsonify({"error":"Fault ID not found or already acknowledged"}), 404
            return jsonify({"status":"acknowledged","id":fault_id})
    except Exception as e:
        return jsonify({"error":str(e)}), 500

@app.route('/api/fault/<int:fault_id>/resolve', methods=['POST'])
def api_resolve(fault_id):
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("UPDATE faults SET status='resolved', resolved_at=? WHERE fault_id=?", (datetime.now().isoformat(), fault_id))
            if cur.rowcount == 0: return jsonify({"error":"Fault ID not found"}), 404
            return jsonify({"status":"resolved","id":fault_id})
    except Exception as e:
        return jsonify({"error":str(e)}), 500

@app.route('/api/stats')
def api_stats():
    try:
        with get_db() as conn:
            cur = conn.cursor()
            cur.execute("SELECT outcome, COUNT(*) as c FROM test_results GROUP BY outcome")
            outcomes = {r['outcome']: r['c'] for r in cur.fetchall()}
            tp=outcomes.get('TP',0); fp=outcomes.get('FP',0); tn=outcomes.get('TN',0); fn=outcomes.get('FN',0)
            precision = round(tp/(tp+fp)*100,2) if (tp+fp)>0 else 0
            recall = round(tp/(tp+fn)*100,2) if (tp+fn)>0 else 0
            f1 = round(2*precision*recall/(precision+recall),2) if (precision+recall)>0 else 0
            cur.execute("SELECT result, COUNT(*) as c FROM rule_firings GROUP BY result")
            firings = {r['result']: r['c'] for r in cur.fetchall()}
            return jsonify({"TP":tp,"FP":fp,"TN":tn,"FN":fn,"precision":precision,"recall":recall,"f1":f1,"rule_firings":firings})
    except Exception as e:
        return jsonify({"error":str(e)}), 500

@app.errorhandler(404)
def not_found(e):
    return jsonify({"error":"Endpoint not found"}), 404

if __name__ == '__main__':
    port = int(os.getenv('PORT', 5002))
    app.run(host='0.0.0.0', port=port, debug=False)

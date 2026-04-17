from flask import Flask, request, jsonify, render_template
import sqlite3

app = Flask(__name__)

def get_db():
    conn = sqlite3.connect("cowrie.db") # wont work unless app.py is run in docker
    conn.row_factory = sqlite3.Row
    return conn

@app.route('/')
def hello_world():
    return render_template('index.html')

@app.route('/dashboard')
def dashboard():
    return render_template('dashboard.html')

@app.route('/logs')
def logs():
    return render_template('Logs.html')

@app.route('/ai')
def ai():
    return render_template('AI.html')

@app.route('/api/logs')
def api_logs():
    conn = get_db()

    logs = conn.execute("""SELECT * FROM cowrie_logs 
                        ORDER BY timestamp DESC
                        LIMIT 50
                        """).fetchall()
    conn.close()
    return jsonify([dict(row) for row in logs])

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9001)
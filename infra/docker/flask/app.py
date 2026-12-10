from flask import Flask, request, jsonify, render_template
from pathlib import Path, PureWindowsPath
import mysql.connector
import os
import json
import docker
import ipaddress
import docker.errors
import re
from binary_ai import BinaryReports
from binary_lab import BinaryLab
from log_ai import LogReports, collect_logs
import posixpath

app = Flask(__name__)
log_reports = LogReports(os.getenv("LOG_AI_REPORT_DIR", "/app/log-ai-reports"),
                         os.getenv("LOG_AI_MODEL", "gpt-4.1-mini"))
binary_lab = BinaryLab('/app/cowrie-downloads', '/app/ghidra-reports', '/app/ghidra-requests')

binary_reports = BinaryReports(
    os.getenv('GHIDRA_REPORT_DIR', '/app/ghidra-reports'),
    os.getenv('BINARY_AI_REPORT_DIR', '/app/binary-ai-reports'),
    os.getenv('BINARY_AI_MODEL', 'gpt-4.1-mini'))

docker_client = docker.from_env()

Network_Name = "honeypot_network"
subnet = ipaddress.ip_network("192.168.10.0/24")
reserved = ipaddress.ip_address("192.168.10.21") # first honeypot should be 192.168.10.22

HOST_PROJECT_DIR = os.getenv("HOST_PROJECT_DIR", "")

def host_project_dir():
    if HOST_PROJECT_DIR:
        return HOST_PROJECT_DIR
    # Docker bind paths must be host paths, not paths inside Flask.
    container = docker_client.containers.get("flask_app")
    for mount in container.attrs.get("Mounts", []):
        if mount.get("Destination") == "/app":
            source = mount["Source"]
            if re.match(r"^[A-Za-z]:", source):
                windows_path = PureWindowsPath(source).parent
                # Linux Docker Desktop daemon resolves host drives under this path.
                return "/run/desktop/mnt/host/" + windows_path.drive[0].lower() + "/" + "/".join(windows_path.parts[1:])
            return str(Path(source).parent)
    raise RuntimeError("Set HOST_PROJECT_DIR to the host infra/docker directory")

#honeypot file stuff
EXPLORER_ROOT = "/cowrie/cowrie-git"
EXPLORER_MAX_ENTRIES = 500

# Container view: real files inside the sensor (distroless image, so use its Python)
LIST_SCRIPT = """
import json, os, sys
path = sys.argv[1]
root = os.path.realpath(sys.argv[2])
real = os.path.realpath(path)
if real != root and not real.startswith(root + '/'):
    sys.exit(3)
out = []
with os.scandir(path) as it:
    for e in it:
        try:
            st = e.stat(follow_symlinks=False)
        except OSError:
            continue
        kind = 'link' if e.is_symlink() else 'dir' if e.is_dir(follow_symlinks=False) else 'file'
        out.append({'name': e.name, 'type': kind, 'size': st.st_size, 'modified': int(st.st_mtime)})
print(json.dumps(out))
"""

# Attacker view: walk Cowrie's fake filesystem (fs.pickle)
# Node layout: [name, type, uid, gid, size, mode, ctime, contents, target, realfile]
# Types: 0 = symlink, 1 = directory, anything else = file
ATTACKER_SCRIPT = """
import configparser, json, os, pickle, sys
BASE = '/cowrie/cowrie-git'
want = sys.argv[1]

def fs_path():
    try:
        cp = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())
        cp.read([BASE + '/etc/cowrie.cfg.dist', BASE + '/etc/cowrie.cfg'])
        p = cp.get('shell', 'filesystem')
        return p if os.path.isabs(p) else os.path.join(BASE, p)
    except Exception:
        return BASE + '/share/cowrie/fs.pickle'

class Restricted(pickle.Unpickler):
    def find_class(self, module, name):
        raise pickle.UnpicklingError('globals are not allowed')

with open(fs_path(), 'rb') as f:
    node = Restricted(f, encoding='utf8').load()

for part in [p for p in want.split('/') if p]:
    nxt = None
    for child in (node[7] or []):
        if child[0] == part:
            nxt = child
            break
    if nxt is None:
        sys.exit(4)
    node = nxt
if node[1] != 1:
    sys.exit(5)

out = []
for c in (node[7] or []):
    kind = 'dir' if c[1] == 1 else 'link' if c[1] == 0 else 'file'
    item = {'name': c[0], 'type': kind, 'size': int(c[4] or 0), 'modified': int(c[6] or 0)}
    if kind == 'link' and c[8]:
        item['target'] = c[8]
    out.append(item)
print(json.dumps(out))
"""


@app.route('/api/hps/<name>/files')
def honeypot_files(name):
    if 'cowrie' not in name:   # same filter /api/hps uses
        return jsonify({'error': 'Not a honeypot sensor'}), 403
    view = request.args.get('view', 'attacker')
    if view not in ('attacker', 'container'):
        return jsonify({'error': 'Unknown view'}), 400

    raw = request.args.get('path') or ('/' if view == 'attacker' else EXPLORER_ROOT)
    if view == 'attacker':
        path = posixpath.normpath('/' + raw.lstrip('/'))
        script, args = ATTACKER_SCRIPT, [path]
    else:
        path = posixpath.normpath(raw)
        if path != EXPLORER_ROOT and not path.startswith(EXPLORER_ROOT + '/'):
            return jsonify({'error': 'Path is outside the sensor directory'}), 400
        script, args = LIST_SCRIPT, [path, EXPLORER_ROOT]

    try:
        container = docker_client.containers.get(name)
        if container.status != 'running':
            return jsonify({'error': 'Start this sensor to browse its files.'}), 409
        # List args, not a shell string, so the path can't inject commands
        result = container.exec_run(['python3', '-c', script, *args], demux=True)
        code = result.exit_code
        stdout, stderr = result.output
    except docker.errors.NotFound:
        return jsonify({'error': 'Honeypot not found'}), 404
    except docker.errors.APIError as error:
        app.logger.warning('Sensor file listing failed: %s', error)
        return jsonify({'error': 'Unable to read this directory.'}), 500

    if code == 4:
        return jsonify({'error': 'Path not found in the attacker filesystem'}), 404
    if code == 5:
        return jsonify({'error': 'Not a directory'}), 400
    if code != 0 or not stdout:
        app.logger.warning('Sensor file listing failed (%s): %s', code, (stderr or b'')[:300])
        return jsonify({'error': 'Unable to read this directory.'}), 500
    try:
        entries = json.loads(stdout)
    except ValueError:
        return jsonify({'error': 'Unable to read this directory.'}), 500

    entries.sort(key=lambda e: (e['type'] != 'dir', e['name'].lower()))
    truncated = len(entries) > EXPLORER_MAX_ENTRIES
    entries = entries[:EXPLORER_MAX_ENTRIES]
    for e in entries:
        e['path'] = posixpath.join(path, e['name'])
    return jsonify({'path': path, 'view': view, 'entries': entries, 'truncated': truncated})
# just a test, remove before pushing 
@app.route("/docker-test")
def docker_test():
    try:
        docker_client.ping()
        containers = docker_client.containers.list(all=True)

        return jsonify({
            "docker_connected": True,
            "containers": [
                {
                    "name": container.name,
                    "status": container.status
                }
                for container in containers
            ]
        })

    except Exception as e:
        return jsonify({
            "docker_connected": False,
            "error": str(e)
        }), 500
## end of the test

MANAGED_NAME = re.compile(r"^cowrie_\d+$") # this will make sure the original honeypot can't be deleted 
 
@app.route("/api/cowrie/<name>", methods=["DELETE"])
def delete_cowrie(name):
    if not MANAGED_NAME.match(name):
        return jsonify({"success": False, "error": "This honeypot is protected"}), 403
    try:
        container = docker_client.containers.get(name)
        container.remove(force=True)
        return jsonify({"success": True, "name": name})
    except docker.errors.NotFound:
        return jsonify({"success": False, "error": "Honeypot not found"}), 404
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

#create the new honeypot and assign it an IP address
def get_used_ips():
    used = set()
    network = docker_client.networks.get(Network_Name)
    network.reload()
    for c in network.attrs.get("Containers", {}).values():
        used.add(c["IPv4Address"].split("/")[0])
    for c in docker_client.containers.list(all=True, filters={"name": "cowrie"}):
        ep = c.attrs["NetworkSettings"]["Networks"].get(Network_Name, {})
        ip = (ep.get("IPAMConfig") or {}).get("IPv4Address") or ep.get("IPAddress")
        if ip:
            used.add(ip)
    return used
def next_ip():
    used = get_used_ips()
    candidate = reserved + 1
    while candidate in subnet:
        if str(candidate) not in used:
            return str(candidate)
        candidate += 1
    raise RuntimeError("No free IPs left in the honeypot subnet")
#give the honeypot a set name
def next_name():
    names = {c.name for c in docker_client.containers.list(all=True, filters={"name": "cowrie_"})}
    n = 1
    while f"cowrie_{n}" in names:
        n += 1
    return f"cowrie_{n}"

TEMPLATE_SENSOR = "cowrie_honeypot"
LOG_DEST = "/cowrie/cowrie-git/var/log/cowrie"

def template_binds():
    """Bind mounts of the original sensor, keyed by container path."""
    template = docker_client.containers.get(TEMPLATE_SENSOR)
    binds = {}
    for mount in template.attrs.get("Mounts", []):
        if mount.get("Type") != "bind" or mount["Destination"] == LOG_DEST:
            continue
        mode = "rw" if mount.get("RW") else "ro"
        binds[mount["Destination"]] = f"{mount['Source']}:{mount['Destination']}:{mode}"
    return binds
@app.route("/api/cowrie", methods=["POST"])
def create_cowrie():
    try:
        try:
            docker_client.images.get("cowrie/cowrie")
        except docker.errors.ImageNotFound:
            docker_client.images.pull("cowrie/cowrie")

        project_dir = host_project_dir()
        name = next_name()
        # Create through the host share before Docker binds it; daemon-created
        # directories can be root-owned and unwritable by Cowrie's nonroot UID.
        log_directory = Path('/app/cowrie-logs') / name
        log_directory.mkdir(parents=True, exist_ok=True)
        log_directory.chmod(0o777)
        ip = next_ip()

                # Start from the original sensor's mounts, then apply the per-sensor ones on top
        binds = template_binds()
        binds[LOG_DEST] = f"{project_dir}/cowrie-logs/{name}:{LOG_DEST}:rw"
        binds["/cowrie/cowrie-git/var/lib/cowrie/downloads"] = f"{project_dir}/cowrie-downloads:/cowrie/cowrie-git/var/lib/cowrie/downloads:rw"
        binds["/cowrie/cowrie-git/etc/cowrie.cfg"] = f"{project_dir}/cowrie.cfg:/cowrie/cowrie-git/etc/cowrie.cfg:rw"

        endpoint_config = docker_client.api.create_endpoint_config(
            ipv4_address=ip
        )

        networking_config = docker_client.api.create_networking_config({
            Network_Name: endpoint_config
        })

        host_config = docker_client.api.create_host_config(
            binds=list(binds.values())
        )

        created = docker_client.api.create_container(
            image="cowrie/cowrie",
            name=name,
            host_config=host_config,
            networking_config=networking_config,
        )
        cid = created["Id"]

        try:
            docker_client.api.start(cid)
        except docker.errors.APIError as e:
            docker_client.api.remove_container(cid, force=True)
            return jsonify({"success": False, "error": e.explanation or str(e)}), 500

        return jsonify({"success": True, "container_id": cid, "name": name, "ip": ip})

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500
    

def get_db():
    return mysql.connector.connect(
        host="mysql_db",
        user="root",
        password="toor",
        database="honeypot")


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

def capture_events():
    directory = Path('/app/ghidra-reports/events')
    paths = sorted(directory.glob('*.json'), key=lambda path: path.stat().st_mtime, reverse=True)[:100]
    events = []
    for path in paths:
        try:
            events.append(json.loads(path.read_text()))
        except (OSError, ValueError):
            continue
    return sorted(events, key=lambda event: event.get('timestamp', ''), reverse=True)


@app.route('/api/capture_events')
def api_capture_events():
    return jsonify(capture_events())


@app.route('/api/analysis_jobs')
def analysis_jobs():
    directory = Path('/app/ghidra-reports/jobs')
    jobs = []
    for path in directory.glob('*.json'):
        try:
            jobs.append(json.loads(path.read_text()))
        except (OSError, ValueError):
            continue
    return jsonify(sorted(jobs, key=lambda job: job.get('started', 0), reverse=True))


@app.route('/api/binary/<digest>/ai-report', methods=['GET', 'POST'])
def binary_ai_report(digest):
    try:
        if request.method == 'POST':
            report = binary_reports.generate(digest, os.getenv('OPENAI_API_KEY'))
        else:
            report = binary_reports.get(digest)
        return jsonify({'report': report})
    except FileNotFoundError:
        return jsonify({'error': 'No Ghidra report exists for this executable'}), 404
    except ValueError as error:
        return jsonify({'error': str(error)}), 422
    except RuntimeError:
        return jsonify({'error': 'OPENAI_API_KEY is not configured'}), 503
    except OSError:
        app.logger.exception('Binary AI report storage failed')
        return jsonify({'error': 'Unable to read or save the binary report'}), 500
    except Exception as error:
        app.logger.warning('Binary AI request failed: %s', type(error).__name__)
        return jsonify({'error': 'AI report generation failed. Check API access and try again.'}), 502


@app.route('/api/binaries')
def binary_inventory():
    return jsonify(binary_lab.inventory())


@app.route('/api/binary/<digest>/analyze', methods=['POST'])
def queue_binary_analysis(digest):
    try:
        status = binary_lab.queue(digest)
        return jsonify({'sha256': digest, 'status': status}), 200 if status == 'complete' else 202
    except ValueError as error:
        return jsonify({'error': str(error)}), 400
    except FileNotFoundError:
        return jsonify({'error': 'Captured artifact not found'}), 404
    except OSError:
        return jsonify({'error': 'Unable to queue analysis'}), 500


@app.route('/binary-analysis')
def binary_analysis():
    directory = Path('/app/ghidra-reports')
    reports = sorted(p.stem for p in directory.glob('*.json')
                     if re.fullmatch(r'[0-9a-f]{64}', p.stem))
    selected = request.args.get('sha256')
    if selected is not None and selected not in reports:
        return jsonify({'error': 'Report not found'}), 404
    if selected is None:
        return render_template('binary_analysis.html', analysis=None, selected=None,
                               reports=reports, events=capture_events(), error=None)
    report_path = directory / ((selected + '.json') if selected else 'test-analysis.json')

    if not report_path.is_file():
        return render_template(
            'binary_analysis.html',
            analysis=None,
            events=capture_events(),
            error='No Ghidra analysis report found.'
        )

    try:
        with report_path.open('r', encoding='utf-8') as file:
            analysis = json.load(file)

        return render_template(
            'binary_analysis.html',
            analysis=analysis,
            events=capture_events(),
            reports=reports,
            selected=selected,
            error=None
        )

    except (OSError, ValueError) as e:
        app.logger.error("Failed to load Ghidra report: %s", e)
        return render_template(
            'binary_analysis.html',
            analysis=None,
            events=capture_events(),
            error='Unable to load the Ghidra analysis report.'
        )
    
@app.route('/api/logs') # for logs.html``
def api_logs():
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT 
            s.starttime AS timestamp,
            s.ip AS src_ip,
            i.input
        FROM sessions s
        LEFT JOIN input i ON s.id = i.session
        ORDER BY s.starttime DESC
        LIMIT 50
    """)
    logs = cursor.fetchall()
    conn.close()

    return jsonify(logs)

@app.route('/api/top_ips') # for dashboard.html
def top_ips():
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT ip AS src_ip, COUNT(*) AS count
        FROM sessions
        GROUP BY ip
        ORDER BY count DESC
        LIMIT 10
    """)
    
    data = cursor.fetchall()
    conn.close()

    return jsonify(data)

# for the dashboard
@app.route('/api/summary')
def summary():
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT s.ip, COUNT(*) as count
        FROM sessions s
        JOIN input i ON s.id = i.session
        GROUP BY s.ip
                   """)
    
    data = cursor.fetchall()
    conn.close()

    return jsonify(data)

# for the main page
@app.route('/api/hps')
def get_honeypots():
    containers = docker_client.containers.list(
        all=True,
        filters={"name":"cowrie"}
    )
    honeypots = []

    for container in containers:
        container.reload()

        networks = container.attrs["NetworkSettings"]["Networks"]
        ip = None

        if "honeypot_network" in networks:
            ip = networks["honeypot_network"]["IPAddress"]
        honeypots.append({
            "name": container.name,
            "ip": ip,
            "status": container.status
        })

    return jsonify(honeypots)

#-------------
# AI Route
#-------------

@app.route('/api/ai_summary', methods=['GET', 'POST'])
def ai_summary():
    # GET only retrieves a saved report. Generation is an explicit POST.
    if request.method == 'GET':
        report = log_reports.latest()
        if request.args.get('download') == '1' and report:
            response = jsonify(report)
            response.headers['Content-Disposition'] = 'attachment; filename="badger-log-report-' + report['report_id'] + '.json"'
            return response
        return jsonify({'report': report})
    conn = None
    try:
        conn = get_db()
        rows = collect_logs(conn)
        conn.close()
        conn = None
        report, cached = log_reports.generate(rows, os.getenv('OPENAI_API_KEY'))
        return jsonify({'report': report, 'cached': cached})
    except ValueError as error:
        return jsonify({'error': str(error)}), 422
    except RuntimeError:
        return jsonify({'error': 'OPENAI_API_KEY is not configured'}), 503
    except Exception as error:
        app.logger.warning('Log report generation failed: %s', type(error).__name__)
        return jsonify({'error': 'Unable to generate the log report. Check database/API access and try again.'}), 502
    finally:
        if conn is not None:
            conn.close()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9001)

    # run docker compose up --build

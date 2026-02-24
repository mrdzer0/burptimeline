import os
import uuid
import time
import threading
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, request, jsonify, render_template, send_from_directory, redirect, url_for
from werkzeug.utils import secure_filename

from burp_timeline_parser import parse_burp_file
from generate_report import generate_html_report

# Initialize Flask app
app = Flask(__name__, template_folder='templates', static_folder='static')

# Configuration
BASE_DIR = Path(__file__).resolve().parent.parent
UPLOAD_FOLDER = BASE_DIR / 'data'
REPORT_FOLDER = BASE_DIR / 'reports'
MAX_CONTENT_LENGTH = 10 * 1024 * 1024 * 1024  # 10 GB (burp files can be huge)

UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
REPORT_FOLDER.mkdir(parents=True, exist_ok=True)

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['REPORT_FOLDER'] = REPORT_FOLDER

# In-memory storage for parsed results (Session ID -> ParseResult)
# In a real production app, you'd use a database or Redis, but for a local GUI tool this is fine.
parsed_sessions = {}
parsing_tasks = {}

def parse_background(session_id, filepath, filename):
    """Background task to parse the uploaded burp file and update progress."""
    try:
        def progress_cb(processed, total, msg="Parsing..."):
            if session_id in parsing_tasks:
                if msg == "Reading file chunks...":
                    pct = (processed / total) * 80
                elif msg == "Auto-detecting scope...":
                    pct = 85
                elif msg == "Extracting Burp annotations...":
                    pct = 90
                elif msg == "Extracting Organizer items...":
                    pct = 92
                elif msg.startswith("Classifying"):
                    pct = 95
                else:
                    pct = (processed / total) * 100

                parsing_tasks[session_id].update({
                    'progress': min(max(pct, 0), 99),
                    'message': msg
                })

        result = parse_burp_file(str(filepath), scope_patterns=[r'.*'], progress_callback=progress_cb)
        
        parsed_sessions[session_id] = {
            'filepath': filepath,
            'result': result,
            'original_filename': filename
        }

        min_date = result.start_time.strftime('%Y-%m-%d') if result.start_time else None
        max_date = result.end_time.strftime('%Y-%m-%d') if result.end_time else None

        parsing_tasks[session_id].update({
            'status': 'done',
            'progress': 100,
            'hosts': sorted(list(result.all_hosts)),
            'min_date': min_date,
            'max_date': max_date
        })

    except Exception as e:
        print(f"[!] Error parsing file: {e}")
        if filepath.exists():
            filepath.unlink()
        parsing_tasks[session_id] = {
            'status': 'error',
            'error': str(e)
        }


@app.route('/')
def index():
    """Serve the main GUI page."""
    return render_template('index.html')


@app.route('/api/upload', methods=['POST'])
def upload_file():
    """Handle .burp file upload and start background parsing."""
    if 'file' not in request.files:
        return jsonify({'error': 'No file part'}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No selected file'}), 400

    if not file.filename.endswith('.burp'):
        return jsonify({'error': 'File must have .burp extension'}), 400

    filename = secure_filename(file.filename)
    # Give it a unique name to prevent collisions
    session_id = str(uuid.uuid4())
    stored_filename = f"{session_id}_{filename}"
    filepath = app.config['UPLOAD_FOLDER'] / stored_filename

    # Save the uploaded file
    file.save(filepath)

    parsing_tasks[session_id] = {'status': 'parsing', 'progress': 0}
    t = threading.Thread(target=parse_background, args=(session_id, filepath, filename))
    t.start()

    return jsonify({
        'message': 'Upload complete, parsing started',
        'session_id': session_id
    })


@app.route('/api/status/<session_id>', methods=['GET'])
def get_status(session_id):
    """Check the status of a background parsing task."""
    task = parsing_tasks.get(session_id)
    if not task:
        return jsonify({'error': 'Session not found'}), 404
    return jsonify(task)


@app.route('/api/generate', methods=['POST'])
def generate_report():
    """Generate the HTML report based on user-selected hosts and dates."""
    data = request.json
    if not data:
        return jsonify({'error': 'No JSON payload provided'}), 400

    session_id = data.get('session_id')
    selected_hosts = data.get('hosts', [])
    start_date_str = data.get('start_date')
    end_date_str = data.get('end_date')
    report_type = data.get('report_type', 'detailed')
    disable_sitemap = data.get('disable_sitemap', False)

    if not session_id or session_id not in parsed_sessions:
        return jsonify({'error': 'Invalid or expired session ID. Please re-upload your file.'}), 400

    session_data = parsed_sessions[session_id]
    result = session_data['result']
    original_filename = session_data['original_filename']

    # Generate a cleaner name for the report
    # Remove .burp extension, add _report timestamp
    base_name = original_filename.replace('.burp', '')
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_filename = f"{base_name}_report_{timestamp}.html"
    report_path = app.config['REPORT_FOLDER'] / report_filename

    try:
        # Instead of modifying the cached result, we create a filtered clone
        import re
        import copy
        from burp_timeline_parser import is_in_scope, compute_sessions
        
        # Convert user selection to exact regex patterns
        scope_patterns = [re.escape(h) + r'$' for h in selected_hosts]
        
        # Update date filters
        start_date = None
        end_date = None
        if start_date_str:
            start_date = datetime.strptime(start_date_str, '%Y-%m-%d').replace(tzinfo=timezone.utc)
        if end_date_str:
            end_date = datetime.strptime(end_date_str, '%Y-%m-%d').replace(
                hour=23, minute=59, second=59, tzinfo=timezone.utc
            )
            
        filtered_entries = []
        in_scope_hosts = set()
        all_hosts = set()
        
        for entry in result.entries:
            if not entry.timestamp:
                continue
            if start_date and entry.timestamp < start_date:
                continue
            if end_date and entry.timestamp > end_date:
                continue
                
            new_entry = copy.copy(entry)
            new_entry.is_in_scope = is_in_scope(entry.host, scope_patterns) if selected_hosts else False
            
            filtered_entries.append(new_entry)
            all_hosts.add(new_entry.host)
            if new_entry.is_in_scope:
                in_scope_hosts.add(new_entry.host)

        # Clone the result object for generation
        filtered_result = copy.copy(result)
        filtered_result.entries = filtered_entries
        filtered_result.all_hosts = all_hosts
        filtered_result.in_scope_hosts = in_scope_hosts
        
        # Recompute sessions
        in_scope_list = [e for e in filtered_entries if e.is_in_scope]
        filtered_result.sessions = compute_sessions(in_scope_list)
        
        # Set default or custom days for newly discovered endpoints
        custom_new_days = data.get('custom_new_days', 7)
        try:
            custom_new_days = int(custom_new_days)
        except (ValueError, TypeError):
            custom_new_days = 7
        filtered_result.custom_new_days = custom_new_days

        # Set default or custom days for stale/old endpoints
        custom_old_days = data.get('custom_old_days', 30)
        try:
            custom_old_days = int(custom_old_days)
        except (ValueError, TypeError):
            custom_old_days = 30
        filtered_result.custom_old_days = custom_old_days

        # Generate the report using the filtered clone
        output_path = generate_html_report(
            filtered_result, 
            str(report_path), 
            report_type=report_type,
            disable_sitemap=disable_sitemap
        )
        
        return jsonify({
            'message': 'Report generated successfully',
            'report_url': url_for('serve_report', filename=report_filename)
        })

    except Exception as e:
        print(f"[!] Error generating report: {e}")
        return jsonify({'error': str(e)}), 500


@app.route('/reports/<path:filename>')
def serve_report(filename):
    """Serve the generated HTML reports."""
    return send_from_directory(str(app.config['REPORT_FOLDER']), filename)


if __name__ == '__main__':
    # Run the Flask app
    print("\n[*] Starting Burp Timeline Web-GUI...")
    print("[*] Open http://127.0.0.1:5000 in your browser to use the interface\n")
    app.run(host='127.0.0.1', port=5000, debug=True)

import uuid
import threading
import copy
import re
from urllib.parse import urlsplit
from functools import wraps
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from importlib.resources import files
from pathlib import Path

from flask import Flask, request, jsonify, render_template, send_from_directory, url_for
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from burp_timeline_parser import ParseCancelled, auto_detect_scope, is_in_scope, parse_burp_file
from generate_report import generate_html_report
from host_scope import canonicalize_host, host_matches_selection, selection_pattern
from report_dataset import linked_metadata_for_entries
from result_model import AnalysisPeriod
from runtime_config import load_runtime_config
from time_filters import filter_entries_by_time, utc_day_boundary

# Initialize Flask app
runtime_config = load_runtime_config()
runtime_config.prepare_storage()
app = Flask(
    __name__,
    template_folder=str(files('slingtrace_ui').joinpath('templates')),
    static_folder=str(files('slingtrace_ui').joinpath('static')),
    static_url_path='/assets',
)
app.config['UPLOAD_FOLDER'] = runtime_config.data_dir
app.config['REPORT_FOLDER'] = runtime_config.report_dir
# Multipart framing adds a small amount around the file. The upload handler
# separately enforces the exact configured file size while copying the stream.
MULTIPART_OVERHEAD_BYTES = 1024 * 1024
app.config['MAX_UPLOAD_BYTES'] = runtime_config.max_upload_bytes
app.config['MAX_CONTENT_LENGTH'] = runtime_config.max_upload_bytes + MULTIPART_OVERHEAD_BYTES

# In-memory storage for parsed results (Session ID -> ParseResult)
# In a real production app, you'd use a database or Redis, but for a local GUI tool this is fine.
parsed_sessions = {}
parsing_tasks = {}
storage_lock = threading.RLock()
active_generations = {}
parse_futures = {}
cancel_events = {}
upload_slots = threading.BoundedSemaphore(
    runtime_config.parse_workers + runtime_config.parse_queue_size
)
parse_executor = ThreadPoolExecutor(
    max_workers=runtime_config.parse_workers, thread_name_prefix='slingtrace-parse'
)
RETENTION_SECONDS = runtime_config.retention_hours * 60 * 60
UPLOAD_CHUNK_BYTES = 1024 * 1024
GENERATED_REPORT_RE = re.compile(r'^.+_report_\d{8}_\d{6}_[a-f0-9]{8}\.(?:html|manifest\.json)$')
STATIC_ASSET_EXTENSIONS = frozenset({
    ".txt", ".css", ".ico", ".ttf", ".woff", ".woff2", ".otf", ".eot",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".bmp",
    ".map",
})
UPLOAD_ID_PREFIX_RE = re.compile(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_',
    re.IGNORECASE,
)


def _display_source_filename(filename):
    """Remove the app's UUID storage prefix from a source display name."""
    basename = Path(str(filename or '').replace('\\', '/')).name.strip()
    basename = UPLOAD_ID_PREFIX_RE.sub('', basename, count=1)
    return basename or 'project.burp'


def _host_periods(entries):
    """Return UTC date coverage for each host with a usable timestamp."""
    periods = {}
    for entry in entries:
        if entry.timestamp is None:
            continue
        host = canonicalize_host(entry.host)
        day = entry.timestamp.astimezone(timezone.utc).date().isoformat()
        period = periods.setdefault(host, {"min_date": day, "max_date": day})
        period["min_date"] = min(period["min_date"], day)
        period["max_date"] = max(period["max_date"], day)
    return periods


def _is_static_asset(path):
    """Classify noisy static file paths without treating JavaScript as an asset."""
    try:
        pathname = urlsplit(str(path)).path
    except ValueError:
        pathname = str(path).split("?", 1)[0].split("#", 1)[0]
    suffix = Path(pathname.rstrip("/")).suffix.casefold()
    return suffix in STATIC_ASSET_EXTENSIONS


def _terminal_task(task):
    return task.get('status') in {'done', 'error', 'cancelled'}


def _owned_file(path, directory):
    """Return a path only when it is a direct child of app-owned storage."""
    if not path:
        return None
    try:
        candidate = Path(path)
        root = Path(directory).resolve()
        resolved = candidate.resolve()
        return resolved if resolved.parent == root else None
    except (OSError, RuntimeError):
        return None


def _unlink_owned(path, directory):
    owned = _owned_file(path, directory)
    if owned is not None:
        try:
            owned.unlink(missing_ok=True)
        except OSError:
            pass


def _remove_run(session_id, task=None, session=None):
    paths = set()
    if task:
        paths.update(task.get('owned_files', ()))
    if session:
        paths.update(session.get('owned_files', ()))
        paths.update(session.get('reports', ()))
    for path in paths:
        path = Path(path)
        directory = app.config['REPORT_FOLDER'] if path.suffix == '.html' or '.manifest.' in path.name else app.config['UPLOAD_FOLDER']
        if directory == app.config['REPORT_FOLDER'] and not GENERATED_REPORT_RE.fullmatch(path.name):
            continue
        _unlink_owned(path, directory)


def _cleanup_expired_runs(now=None):
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    expired = []
    with storage_lock:
        for session_id, task in list(parsing_tasks.items()):
            deadline = task.get('expires_at')
            if _terminal_task(task) and deadline is not None and deadline <= now:
                expired.append(session_id)
        for session_id in expired:
            if active_generations.get(session_id, 0):
                continue
            task = parsing_tasks.pop(session_id, None)
            session = parsed_sessions.pop(session_id, None)
            _remove_run(session_id, task, session)


def _cleanup_orphaned_storage(now=None):
    """Remove expired app-named files left by a prior process lifetime."""
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    cutoff = now - RETENTION_SECONDS
    data_dir = Path(app.config['UPLOAD_FOLDER'])
    report_dir = Path(app.config['REPORT_FOLDER'])
    for path in data_dir.iterdir():
        try:
            if path.stat().st_mtime >= cutoff:
                continue
            name = path.name
            if name.startswith('.') and name.endswith('.uploading'):
                uuid.UUID(name[1:-10])
            else:
                prefix, separator, _rest = name.partition('_')
                if not separator:
                    continue
                uuid.UUID(prefix)
            _unlink_owned(path, data_dir)
        except (OSError, ValueError, AttributeError):
            continue
    for path in report_dir.iterdir():
        try:
            if GENERATED_REPORT_RE.fullmatch(path.name) and path.stat().st_mtime < cutoff:
                _unlink_owned(path, report_dir)
        except OSError:
            continue


def generation_guard(view):
    """Prevent cleanup from deleting a run while a report is being written."""
    @wraps(view)
    def guarded(*args, **kwargs):
        data = request.get_json(silent=True)
        session_id = data.get('session_id') if isinstance(data, dict) else None
        if isinstance(session_id, str):
            with storage_lock:
                if session_id in parsed_sessions:
                    active_generations[session_id] = active_generations.get(session_id, 0) + 1
        try:
            return view(*args, **kwargs)
        finally:
            if isinstance(session_id, str):
                with storage_lock:
                    count = active_generations.get(session_id, 0)
                    if count <= 1:
                        active_generations.pop(session_id, None)
                    else:
                        active_generations[session_id] = count - 1
    return guarded


def _save_upload(file_storage, destination, limit):
    """Stream one upload to a temporary file and atomically publish it."""
    directory = Path(destination).parent
    temporary = directory / f'.{uuid.uuid4()}.uploading'
    total = 0
    try:
        with temporary.open('xb') as output:
            while True:
                chunk = file_storage.stream.read(min(UPLOAD_CHUNK_BYTES, limit - total + 1))
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise RequestEntityTooLarge()
                output.write(chunk)
        temporary.replace(destination)
    except Exception:
        _unlink_owned(temporary, directory)
        raise
    return total


def _set_task_terminal(session_id, **fields):
    with storage_lock:
        task = parsing_tasks.get(session_id)
        if task is not None:
            task.update(fields)
            task['finished_at'] = datetime.now(timezone.utc).timestamp()
            task['expires_at'] = task['finished_at'] + RETENTION_SECONDS


def parse_background(session_id, filepath, filename):
    """Parse one queued upload, retaining results but not the source file."""
    try:
        with storage_lock:
            task = parsing_tasks.get(session_id)
            cancel_event = cancel_events.get(session_id)
            if task is None or _terminal_task(task):
                return
            task.update({'status': 'parsing', 'progress': 0})

        if cancel_event is not None and cancel_event.is_set():
            _set_task_terminal(
                session_id, status='cancelled', error='Import cancelled by the user.',
                owned_files=set(),
            )
            return

        def progress_cb(processed, total, msg="Parsing..."):
            if cancel_event is not None and cancel_event.is_set():
                raise ParseCancelled("Parsing was cancelled.")
            if msg == "Reading HTTP candidates...":
                pct = (processed / total) * 80 if total else 0
            elif msg == "Auto-detecting scope...":
                pct = 85
            elif msg == "Extracting Burp annotations...":
                pct = 90
            elif msg == "Extracting Organizer items...":
                pct = 92
            elif msg.startswith("Classifying"):
                pct = 95
            else:
                pct = (processed / total) * 100 if total else 0

            with storage_lock:
                task = parsing_tasks.get(session_id)
                if task is not None and not _terminal_task(task):
                    task.update({'progress': min(max(pct, 0), 99), 'message': msg})

        result = parse_burp_file(
            str(filepath), scope_patterns=[r'.*'], progress_callback=progress_cb,
            max_metadata_items=runtime_config.max_metadata_items,
            metadata_memory_bytes=runtime_config.metadata_memory_bytes,
            cancel_check=(cancel_event.is_set if cancel_event is not None else None),
        )
        if result.manifest.input_status in {'unsupported', 'malformed'}:
            _set_task_terminal(
                session_id, status='error', input_status=result.manifest.input_status,
                error='No supported HTTP records found in this project file.',
                owned_files=set(),
            )
            return

        suggested_patterns = auto_detect_scope(result.entries)
        suggested_hosts = sorted({
            canonicalize_host(host) for host in result.all_hosts
            if is_in_scope(host, suggested_patterns)
        })
        min_date = result.start_time.strftime('%Y-%m-%d') if result.start_time else None
        max_date = result.end_time.strftime('%Y-%m-%d') if result.end_time else None

        with storage_lock:
            if cancel_event is not None and cancel_event.is_set():
                raise ParseCancelled("Parsing was cancelled.")
            parsed_sessions[session_id] = {
                'result': result,
                'original_filename': filename,
                'owned_files': set(),
                'reports': set(),
            }
            task = parsing_tasks.get(session_id)
            if task is not None:
                task.update({
                    'status': 'done', 'progress': 100,
                    'input_status': result.manifest.input_status,
                    'source_format': result.manifest.source_format,
                    'warning_count': result.warning_count,
                    'request_count': len(result.entries),
                    'response_count': result.paired_response_count,
                    'unpaired_count': result.unpaired_request_count,
                    'recorded_time_count': result.recorded_timestamp_count,
                    'estimated_time_count': result.estimated_timestamp_count,
                    'undated_count': result.undated_entry_count,
                    'hosts': sorted(list(result.all_hosts)),
                    'suggested_hosts': suggested_hosts,
                    'host_periods': _host_periods(result.entries),
                    'min_date': min_date,
                    'max_date': max_date,
                })
                task['finished_at'] = datetime.now(timezone.utc).timestamp()
                task['expires_at'] = task['finished_at'] + RETENTION_SECONDS

    except ParseCancelled:
        _set_task_terminal(
            session_id, status='cancelled', error='Import cancelled by the user.',
            owned_files=set(),
        )
    except Exception as e:
        print(f"[!] Error parsing file: {e}")
        _set_task_terminal(
            session_id, status='error',
            error='The project could not be parsed. Check the file and try again.',
            owned_files=set(),
        )
    finally:
        _unlink_owned(filepath, app.config['UPLOAD_FOLDER'])
        with storage_lock:
            parse_futures.pop(session_id, None)
            cancel_events.pop(session_id, None)
            task = parsing_tasks.get(session_id)
            if task is not None:
                task['owned_files'] = set()
        upload_slots.release()

@app.before_request
def cleanup_expired_runs_before_request():
    _cleanup_expired_runs()


@app.errorhandler(RequestEntityTooLarge)
def upload_too_large(_error):
    if request.path.startswith('/api/'):
        return jsonify({
            'error': f"File exceeds the configured upload limit of {app.config['MAX_UPLOAD_BYTES'] // (1024 * 1024)} MiB."
        }), 413
    return 'Request exceeds the configured size limit.', 413


@app.route('/')
def index():
    """Serve the main GUI page."""
    return render_template(
        'index.html',
        max_upload_mb=app.config['MAX_UPLOAD_BYTES'] // (1024 * 1024),
        retention_hours=runtime_config.retention_hours,
        max_upload_bytes=app.config['MAX_UPLOAD_BYTES'],
    )


@app.route('/api/limits', methods=['GET'])
def get_limits():
    return jsonify({
        'max_upload_bytes': app.config['MAX_UPLOAD_BYTES'],
        'max_upload_mb': app.config['MAX_UPLOAD_BYTES'] // (1024 * 1024),
        'parse_workers': runtime_config.parse_workers,
        'parse_queue_size': runtime_config.parse_queue_size,
        'accepted_jobs': runtime_config.parse_workers + runtime_config.parse_queue_size,
        'retention_hours': runtime_config.retention_hours,
    })


@app.route('/api/upload', methods=['POST'])
def upload_file():
    """Handle .burp file upload and start background parsing."""
    if not upload_slots.acquire(blocking=False):
        response = jsonify({
            'error': 'The parser is at capacity. Wait for a current job to finish, then try again.'
        })
        response.status_code = 429
        response.headers['Retry-After'] = '5'
        return response

    session_id = None
    filepath = None
    slot_transferred = False
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file part'}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No selected file'}), 400
        if not file.filename.lower().endswith('.burp'):
            return jsonify({'error': 'File must have .burp extension'}), 400

        display_filename = _display_source_filename(file.filename)
        filename = secure_filename(display_filename) or 'project.burp'
        session_id = str(uuid.uuid4())
        stored_filename = f"{session_id}_{filename}"
        filepath = Path(app.config['UPLOAD_FOLDER']) / stored_filename
        _save_upload(file, filepath, app.config['MAX_UPLOAD_BYTES'])
        with storage_lock:
            parsing_tasks[session_id] = {
                'status': 'queued', 'progress': 0,
                'owned_files': {filepath},
            }
            cancel_events[session_id] = threading.Event()
        future = parse_executor.submit(parse_background, session_id, filepath, display_filename)
        with storage_lock:
            task = parsing_tasks.get(session_id)
            if task is not None and not _terminal_task(task):
                parse_futures[session_id] = future
        slot_transferred = True
    except RequestEntityTooLarge:
        if filepath is not None:
            _unlink_owned(filepath, app.config['UPLOAD_FOLDER'])
        return upload_too_large(RequestEntityTooLarge())
    except Exception:
        if filepath is not None:
            _unlink_owned(filepath, app.config['UPLOAD_FOLDER'])
        if session_id is not None:
            with storage_lock:
                parsing_tasks.pop(session_id, None)
                parse_futures.pop(session_id, None)
                cancel_events.pop(session_id, None)
        return jsonify({'error': 'The upload could not be saved. Check available disk space and try again.'}), 500
    finally:
        if not slot_transferred:
            upload_slots.release()

    return jsonify({
        'message': 'Upload complete, parsing started',
        'session_id': session_id
    })


@app.route('/api/status/<session_id>', methods=['GET'])
def get_status(session_id):
    """Check the status of a background parsing task."""
    with storage_lock:
        task = dict(parsing_tasks[session_id]) if session_id in parsing_tasks else None
    if not task:
        return jsonify({'error': 'Session not found'}), 404
    task.pop('owned_files', None)
    task.pop('finished_at', None)
    if task.get('expires_at') is not None:
        task['expires_at'] = datetime.fromtimestamp(task['expires_at'], timezone.utc).isoformat()
        task['retention_hours'] = runtime_config.retention_hours
    return jsonify(task)


@app.route('/api/runs/<session_id>', methods=['DELETE'])
def delete_run(session_id):
    with storage_lock:
        task = parsing_tasks.get(session_id)
        session = parsed_sessions.get(session_id)
        if task is None and session is None:
            return jsonify({'error': 'Run not found or already deleted.'}), 404
        if (task is not None and not _terminal_task(task)) or active_generations.get(session_id, 0):
            return jsonify({'error': 'This run is still active. Wait for it to finish before clearing it.'}), 409
        task = parsing_tasks.pop(session_id, None)
        session = parsed_sessions.pop(session_id, None)
    _remove_run(session_id, task, session)
    return jsonify({'message': 'Run and its generated reports were removed from this workspace.'})


@app.route('/api/runs/<session_id>/cancel', methods=['POST'])
def cancel_run(session_id):
    release_slot = False
    upload_path = None
    with storage_lock:
        task = parsing_tasks.get(session_id)
        if task is None or _terminal_task(task):
            return jsonify({'error': 'No active job exists for this run.'}), 409
        future = parse_futures.get(session_id)
        if task.get('status') == 'queued' and future is None:
            return jsonify({'error': 'The job is still being scheduled. Try cancel again shortly.'}), 409
        if task.get('status') == 'queued' and future.cancel():
            upload_path = next(iter(task.get('owned_files', ())), None)
            task.update({
                'status': 'cancelled', 'error': 'Import cancelled by the user.',
                'owned_files': set(),
            })
            task['finished_at'] = datetime.now(timezone.utc).timestamp()
            task['expires_at'] = task['finished_at'] + RETENTION_SECONDS
            parse_futures.pop(session_id, None)
            cancel_events.pop(session_id, None)
            release_slot = True
        else:
            event = cancel_events.get(session_id)
            if event is None:
                return jsonify({'error': 'The parser is no longer active.'}), 409
            event.set()
            task['cancel_requested'] = True
            return jsonify({'message': 'Cancellation requested; parsing will stop at a safe checkpoint.'}), 202
    if upload_path is not None:
        _unlink_owned(upload_path, app.config['UPLOAD_FOLDER'])
    if release_slot:
        upload_slots.release()
    return jsonify({'message': 'Queued import cancelled.'})


@app.route('/api/generate', methods=['POST'])
@generation_guard
def generate_report():
    """Generate the HTML report based on user-selected hosts and dates."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'A JSON object is required.'}), 400

    session_id = data.get('session_id')
    selected_hosts = data.get('hosts', [])
    include_subdomains = data.get('include_subdomains', False)
    start_date_str = data.get('start_date')
    end_date_str = data.get('end_date')
    include_undated = data.get('include_undated', False)
    exclude_static_assets = data.get('exclude_static_assets', False)
    report_type = data.get('report_type', 'detailed')
    disable_sitemap = data.get('disable_sitemap', False)
    if not isinstance(selected_hosts, list) or not selected_hosts or not all(
        isinstance(host, str) for host in selected_hosts
    ):
        return jsonify({'error': 'Select at least one host.'}), 400
    if not isinstance(include_subdomains, bool):
        return jsonify({'error': 'include_subdomains must be boolean.'}), 400
    if not isinstance(include_undated, bool):
        return jsonify({'error': 'include_undated must be boolean.'}), 400
    if not isinstance(exclude_static_assets, bool):
        return jsonify({'error': 'exclude_static_assets must be boolean.'}), 400
    if report_type not in {'detailed', 'executive'}:
        return jsonify({'error': 'Choose a valid report type.'}), 400
    if not isinstance(disable_sitemap, bool):
        return jsonify({'error': 'disable_sitemap must be boolean'}), 400

    if not session_id or session_id not in parsed_sessions:
        return jsonify({'error': 'Invalid or expired session ID. Please re-upload your file.'}), 400

    session_data = parsed_sessions[session_id]
    result = session_data['result']
    original_filename = session_data['original_filename']
    known_hosts = {canonicalize_host(host) for host in result.all_hosts}
    selected_host_set = {canonicalize_host(host) for host in selected_hosts}
    if not selected_host_set <= known_hosts:
        return jsonify({'error': 'Host selection contains an unknown host.'}), 400

    try:
        start_date = utc_day_boundary(start_date_str)
        end_date = utc_day_boundary(end_date_str, end_of_day=True)
    except (TypeError, ValueError):
        return jsonify({'error': 'Dates must use YYYY-MM-DD.'}), 400
    if start_date and end_date and start_date > end_date:
        return jsonify({'error': 'Start date must be on or before end date.'}), 400

    selected_timestamped = [
        entry.timestamp for entry in result.entries
        if entry.timestamp is not None and host_matches_selection(
            entry.host, selected_host_set, include_subdomains
        )
    ]
    if start_date or end_date:
        if not selected_timestamped:
            return jsonify({'error': 'The selected hosts have no recorded dates to filter.'}), 400
        first_day = min(value.astimezone(timezone.utc).date() for value in selected_timestamped)
        last_day = max(value.astimezone(timezone.utc).date() for value in selected_timestamped)
        if start_date and start_date.date() < first_day:
            return jsonify({'error': f'Start date is before the selected hosts’ available range ({first_day.isoformat()} to {last_day.isoformat()} UTC).'}), 400
        if start_date and start_date.date() > last_day:
            return jsonify({'error': f'Start date is after the selected hosts’ available range ({first_day.isoformat()} to {last_day.isoformat()} UTC).'}), 400
        if end_date and end_date.date() < first_day:
            return jsonify({'error': f'End date is before the selected hosts’ available range ({first_day.isoformat()} to {last_day.isoformat()} UTC).'}), 400
        if end_date and end_date.date() > last_day:
            return jsonify({'error': f'End date is after the selected hosts’ available range ({first_day.isoformat()} to {last_day.isoformat()} UTC).'}), 400

    base_name = secure_filename(Path(original_filename).stem) or 'project'
    run_id = uuid.uuid4().hex
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_filename = f"{base_name}_report_{timestamp}_{run_id[:8]}.html"
    report_path = app.config['REPORT_FOLDER'] / report_filename

    try:
        # Instead of modifying the cached result, we create a filtered clone
        from burp_timeline_parser import compute_sessions
        
        # Store a whole-host scope description alongside the exact filtered data.
        scope_patterns = [
            selection_pattern(host, include_subdomains)
            for host in sorted(selected_host_set)
        ]

        filtered_time_entries, _ = filter_entries_by_time(
            result.entries,
            start_date,
            end_date,
            include_undated=include_undated,
        )
        excluded_undated_count = 0
        if (start_date or end_date) and not include_undated:
            excluded_undated_count = sum(
                entry.timestamp is None and host_matches_selection(
                    entry.host, selected_host_set, include_subdomains
                )
                for entry in result.entries
            )

        excluded_static_asset_count = 0
        if exclude_static_assets:
            excluded_static_asset_count = sum(
                host_matches_selection(entry.host, selected_host_set, include_subdomains)
                and _is_static_asset(entry.path)
                for entry in filtered_time_entries
            )
            filtered_time_entries = [
                entry for entry in filtered_time_entries
                if not (
                    host_matches_selection(entry.host, selected_host_set, include_subdomains)
                    and _is_static_asset(entry.path)
                )
            ]

        filtered_entries = []
        in_scope_hosts = set()
        all_hosts = set()
        
        for entry in filtered_time_entries:
            new_entry = copy.copy(entry)
            new_entry.is_in_scope = host_matches_selection(
                entry.host, selected_host_set, include_subdomains
            )
            
            filtered_entries.append(new_entry)
            all_hosts.add(new_entry.host)
            if new_entry.is_in_scope:
                in_scope_hosts.add(new_entry.host)

        # Clone the result object for generation
        filtered_result = copy.copy(result)
        filtered_result.filename = original_filename
        filtered_result.entries = filtered_entries
        filtered_result.all_hosts = all_hosts
        filtered_result.in_scope_hosts = in_scope_hosts
        filtered_result.annotations, filtered_result.organizer_items = linked_metadata_for_entries(
            result.annotations, result.organizer_items, filtered_entries
        )
        
        # Recompute sessions
        in_scope_list = [e for e in filtered_entries if e.is_in_scope]
        filtered_result.sessions = compute_sessions(in_scope_list)
        
        # Set default or custom days for newly discovered endpoints
        custom_new_days = data.get('custom_new_days', 7)
        try:
            custom_new_days = int(custom_new_days)
        except (ValueError, TypeError):
            custom_new_days = 7
        if custom_new_days < 0:
            custom_new_days = 7
        filtered_result.custom_new_days = custom_new_days

        # Set default or custom days for stale/old endpoints
        custom_old_days = data.get('custom_old_days', 30)
        try:
            custom_old_days = int(custom_old_days)
        except (ValueError, TypeError):
            custom_old_days = 30
        if custom_old_days < 0:
            custom_old_days = 30
        filtered_result.custom_old_days = custom_old_days

        if result.manifest:
            filtered_result.manifest = replace(
                result.manifest,
                run_id=run_id,
                created_at=datetime.now(timezone.utc),
                analysis_options=replace(
                    result.manifest.analysis_options,
                    scope_patterns=tuple(scope_patterns),
                    start_date=start_date,
                    end_date=end_date,
                    report_type=report_type,
                    disable_sitemap=disable_sitemap,
                    new_endpoint_days=custom_new_days,
                    old_endpoint_days=custom_old_days,
                    include_undated=include_undated,
                    exclude_static_assets=exclude_static_assets,
                ),
                selected_period=AnalysisPeriod.from_entries(in_scope_list),
                excluded_undated_records=excluded_undated_count,
                excluded_static_asset_records=excluded_static_asset_count,
            )

        # Generate the report using the filtered clone
        output_path = generate_html_report(
            filtered_result, 
            str(report_path), 
            report_type=report_type,
            disable_sitemap=disable_sitemap
        )

        manifest_path = Path(output_path).with_suffix('.manifest.json')
        with storage_lock:
            session_data.setdefault('reports', set()).update({Path(output_path), manifest_path})
        
        return jsonify({
            'message': 'Report generated successfully',
            'excluded_undated_count': excluded_undated_count,
            'excluded_static_asset_count': excluded_static_asset_count,
            'selected_undated_count': sum(entry.timestamp is None for entry in in_scope_list),
            'report_url': url_for('serve_report', filename=report_filename),
            'manifest_url': url_for(
                'serve_report',
                filename=Path(report_filename).with_suffix('.manifest.json').name,
            ),
        })

    except Exception as e:
        print(f"[!] Error generating report: {e}")
        _unlink_owned(report_path, app.config['REPORT_FOLDER'])
        _unlink_owned(report_path.with_suffix('.manifest.json'), app.config['REPORT_FOLDER'])
        return jsonify({'error': 'The report could not be generated. Review the options and try again.'}), 500


@app.route('/reports/<path:filename>')
def serve_report(filename):
    """Serve the generated HTML reports."""
    return send_from_directory(str(app.config['REPORT_FOLDER']), filename)


_cleanup_orphaned_storage()


def main():
    print(f"[*] Local web app: http://{runtime_config.host}:{runtime_config.port}")
    app.run(host=runtime_config.host, port=runtime_config.port, debug=runtime_config.debug)


if __name__ == '__main__':
    main()

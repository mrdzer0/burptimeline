(() => {
  const $ = (id) => document.getElementById(id);
  const state = { sessionId: null, runId: null, ready: false, importing: false, generating: false, clearing: false, timer: null, hostPeriods: {} };
  const maxUploadBytes = Number(document.body.dataset.maxUploadBytes || 0);
  const fileInput = $('project-file');
  const uploadButton = $('upload-button');
  const generateButton = $('generate-button');
  const reportFields = $('report-fields');
  const hostList = $('host-list');
  const cancelImportButton = $('cancel-import');
  const commonCompoundSuffixes = new Set([
    'ac.uk', 'co.uk', 'gov.uk', 'ltd.uk', 'me.uk', 'net.uk', 'org.uk',
    'asn.au', 'com.au', 'edu.au', 'gov.au', 'net.au', 'org.au',
    'co.id', 'web.id', 'or.id', 'ac.id', 'go.id', 'sch.id',
    'com.br', 'com.cn', 'com.hk', 'com.mx', 'com.sg', 'com.tr', 'com.tw',
    'co.jp', 'co.kr', 'co.nz', 'co.za', 'com.ar', 'com.pl', 'com.ua',
  ]);

  function feedback(prefix, title, message, kind = '') {
    const panel = $(prefix + '-feedback');
    panel.hidden = false;
    panel.className = 'feedback' + (kind ? ' ' + kind : '');
    panel.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    $(prefix + '-feedback-title').textContent = title;
    $(prefix + '-feedback-text').textContent = message;
  }

  function selectedHosts() {
    return [...hostList.querySelectorAll('.host-checkbox:checked')].map((input) => input.value);
  }

  function hostParts(host) {
    const value = String(host || '').trim().toLowerCase().replace(/\.$/, '');
    if (value.startsWith('[')) {
      const close = value.indexOf(']');
      return { name: value.slice(0, close + 1), port: value.slice(close + 1).replace(/^:/, ''), ip: true };
    }
    const portMatch = value.match(/^(.*):(\d{1,5})$/);
    const name = portMatch ? portMatch[1] : value;
    const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(name) || name.includes(':');
    return { name, port: portMatch ? portMatch[2] : '', ip: isIp };
  }

  function hostMatches(selected, candidate, includeSubdomains) {
    const parent = hostParts(selected);
    const host = hostParts(candidate);
    if (selected.toLowerCase() === candidate.toLowerCase()) return true;
    return Boolean(includeSubdomains && !parent.ip && !host.ip && parent.port === host.port &&
      host.name.endsWith('.' + parent.name));
  }

  function domainForHost(host) {
    const parts = hostParts(host);
    if (parts.ip || !parts.name.includes('.')) return parts.name;
    const labels = parts.name.split('.');
    const lastTwo = labels.slice(-2).join('.');
    return labels.slice(-(commonCompoundSuffixes.has(lastTwo) ? 3 : 2)).join('.');
  }

  function refreshDomainToggles() {
    for (const group of hostList.querySelectorAll('.host-domain-group')) {
      const toggle = group.querySelector('.domain-checkbox');
      const hosts = [...group.querySelectorAll('.host-checkbox')];
      const selected = hosts.filter((input) => input.checked).length;
      toggle.checked = hosts.length > 0 && selected === hosts.length;
      toggle.indeterminate = selected > 0 && selected < hosts.length;
    }
  }

  function dateCoverage() {
    const selected = selectedHosts();
    const includeSubdomains = $('include-subdomains').checked;
    const dates = [];
    for (const [host, period] of Object.entries(state.hostPeriods)) {
      if (selected.some((item) => hostMatches(item, host, includeSubdomains))) {
        dates.push(period.min_date, period.max_date);
      }
    }
    if (!dates.length) return null;
    dates.sort();
    return { min: dates[0], max: dates[dates.length - 1] };
  }

  function updateDateBounds() {
    const start = $('start-date');
    const end = $('end-date');
    const coverage = dateCoverage();
    const windowNote = $('date-window');
    if (!coverage) {
      start.removeAttribute('min');
      start.removeAttribute('max');
      end.removeAttribute('min');
      end.removeAttribute('max');
      start.disabled = true;
      end.disabled = true;
      start.value = '';
      end.value = '';
      windowNote.hidden = true;
      if (state.ready && selectedHosts().length) {
        $('date-hint').textContent = 'No dates are available for these hosts. Leave the date fields blank to include their requests.';
      } else {
        $('date-hint').textContent = 'Select hosts to see their date range. Requests without a known time are included when the date fields are blank.';
      }
      return null;
    }

    for (const input of [start, end]) {
      input.min = coverage.min;
      input.max = coverage.max;
      input.disabled = false;
      if (input.value && input.value < coverage.min) input.value = coverage.min;
      if (input.value && input.value > coverage.max) input.value = coverage.max;
    }
    windowNote.hidden = false;
    windowNote.textContent = `Available UTC dates: ${coverage.min} – ${coverage.max}. The calendar is limited to this range.`;
    $('date-hint').textContent = 'Leave dates blank to include requests without a known time. With a date filter, they are left out unless you check the option below.';
    return coverage;
  }

  function formatFileSize(bytes) {
    const [size, unit] = bytes >= 1024 * 1024
      ? [bytes / (1024 * 1024), 'MiB']
      : bytes >= 1024 ? [bytes / 1024, 'KiB'] : [bytes, 'B'];
    return `${size.toLocaleString(undefined, { maximumFractionDigits: 1 })} ${unit}`;
  }

  function reportOptionsChanged() {
    $('report-result').hidden = true;
    $('report-feedback').hidden = true;
    $('disable-sitemap-option').hidden = $('report-type').value === 'executive';
    updateControls();
  }

  function updateControls() {
    const count = selectedHosts().length;
    const coverage = updateDateBounds();
    const from = $('start-date').value;
    const to = $('end-date').value;
    const ordered = !from || !to || from <= to;
    const inAvailableRange = (!from && !to) || Boolean(coverage &&
      (!from || (from >= coverage.min && from <= coverage.max)) &&
      (!to || (to >= coverage.min && to <= coverage.max)));
    const datesValid = ordered && inAvailableRange;
    const busy = state.importing || state.generating;
    $('selection-count').textContent = `${count} selected`;
    $('date-error').hidden = datesValid;
    $('date-error').textContent = !ordered
      ? 'Start date must be on or before end date.'
      : 'Choose dates within the recorded range shown above.';
    $('start-date').setAttribute('aria-invalid', String(!datesValid));
    $('end-date').setAttribute('aria-invalid', String(!datesValid));
    reportFields.disabled = !state.ready || busy;
    generateButton.disabled = !state.ready || busy || !count || !datesValid;
    const selectedFile = fileInput.files[0];
    uploadButton.disabled = !selectedFile || busy || (maxUploadBytes > 0 && selectedFile.size > maxUploadBytes);
    fileInput.disabled = busy;

    let hint = 'Import a project to continue.';
    if (state.generating) hint = 'Building your report…';
    else if (state.ready && !datesValid) hint = 'Review the date range above.';
    else if (state.ready && !count) hint = 'Choose at least one target host.';
    else if (state.ready) hint = `${count} ${count === 1 ? 'host' : 'hosts'} selected. Ready to export.`;
    $('report-ready-hint').textContent = hint;
  }

  function filterHosts() {
    const query = $('host-search').value.trim().toLowerCase();
    let visible = 0;
    for (const group of hostList.querySelectorAll('.host-domain-group')) {
      let groupVisible = false;
      const domain = group.dataset.domain || '';
      for (const row of group.querySelectorAll('.host-option[data-host]')) {
        const host = row.dataset.host || '';
        row.hidden = Boolean(query && !host.includes(query) && !domain.includes(query));
        if (!row.hidden) {
          visible++;
          groupVisible = true;
        }
      }
      group.hidden = Boolean(query && !groupVisible && !domain.includes(query));
      if (!query && !group.hidden) groupVisible = true;
      const toggle = group.querySelector('.domain-option');
      toggle.hidden = Boolean(query && !domain.includes(query) && !groupVisible);
    }
    $('no-host-matches').hidden = !state.ready || visible > 0;
  }

  function renderHosts(hosts, suggestedHosts = [], hostPeriods = {}) {
    const suggested = new Set(suggestedHosts);
    state.hostPeriods = hostPeriods || {};
    const groups = new Map();
    for (const host of hosts) {
      const domain = domainForHost(host);
      if (!groups.has(domain)) groups.set(domain, []);
      groups.get(domain).push(host);
    }

    const rows = document.createDocumentFragment();
    for (const [domain, domainHosts] of [...groups.entries()].sort(([a], [b]) => a.localeCompare(b))) {
      const group = document.createElement('section');
      group.className = 'host-domain-group';
      group.dataset.domain = domain.toLowerCase();

      const heading = document.createElement('label');
      heading.className = 'domain-option';
      const domainCheckbox = document.createElement('input');
      domainCheckbox.type = 'checkbox';
      domainCheckbox.className = 'domain-checkbox';
      domainCheckbox.setAttribute('aria-label', `Select all hosts under ${domain}`);
      const domainName = document.createElement('span');
      domainName.className = 'domain-name';
      domainName.textContent = domain;
      const domainCount = document.createElement('small');
      domainCount.textContent = `${domainHosts.length} ${domainHosts.length === 1 ? 'host' : 'hosts'}`;
      heading.append(domainCheckbox, domainName, domainCount);
      group.append(heading);

      for (const host of domainHosts.sort((a, b) => a.localeCompare(b))) {
        const label = document.createElement('label');
        label.className = 'host-option';
        label.dataset.host = host.toLowerCase();
        const checkbox = document.createElement('input');
        checkbox.type = 'checkbox';
        checkbox.className = 'host-checkbox';
        checkbox.value = host;
        checkbox.checked = suggested.has(host);
        const text = document.createElement('span');
        text.textContent = host;
        label.append(checkbox, text);
        if (suggested.has(host)) {
          const badge = document.createElement('small');
          badge.className = 'scope-mark';
          badge.textContent = 'Suggested';
          label.append(badge);
        }
        group.append(label);
      }
      rows.append(group);
    }
    hostList.replaceChildren(rows);
    hostList.hidden = false;
    $('scope-empty').hidden = true;
    const suggestionCopy = $('suggested-scope-copy');
    suggestionCopy.hidden = false;
    suggestionCopy.textContent = suggested.size
      ? `${suggested.size} host${suggested.size === 1 ? '' : 's'} suggested from request frequency. This is a heuristic; review the selection.`
      : 'No hosts met the suggestion threshold. Select target hosts manually.';
    refreshDomainToggles();
    filterHosts();
    updateControls();
  }

  function showEmptyScope(title, message) {
    hostList.replaceChildren();
    hostList.hidden = true;
    $('scope-empty').hidden = false;
    $('suggested-scope-copy').hidden = true;
    $('scope-empty-title').textContent = title;
    $('scope-empty-copy').textContent = message;
    $('no-host-matches').hidden = true;
  }

  async function readJson(response) {
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || 'The request could not be completed. Please try again.');
    return data;
  }

  function importFailed(title, error) {
    state.importing = false;
    state.ready = false;
    $('parse-progress').hidden = true;
    cancelImportButton.hidden = true;
    showEmptyScope('Project not loaded', 'Check the source file and try importing it again.');
    feedback('upload', title, error.message, 'error');
    updateControls();
  }

  async function pollStatus(sessionId) {
    try {
      const status = await readJson(await fetch('/api/status/' + encodeURIComponent(sessionId)));
      if (sessionId !== state.sessionId) return;
      if (status.status === 'queued' || status.status === 'parsing') {
        const progress = $('parse-progress');
        progress.hidden = false;
        cancelImportButton.hidden = Boolean(status.cancel_requested);
        if (status.progress) progress.value = Number(status.progress);
        else progress.removeAttribute('value');
        feedback('upload', status.status === 'queued' ? 'Waiting for parser' : 'Reading project',
          status.status === 'queued' ? 'The current queue is full; your file is safely waiting.' : (status.message || 'Looking for HTTP records…'));
        state.timer = window.setTimeout(() => pollStatus(sessionId), 900);
        return;
      }
      if (status.status === 'cancelled') {
        state.importing = false;
        state.sessionId = null;
        $('parse-progress').hidden = true;
        cancelImportButton.hidden = true;
        $('run-summary').hidden = true;
        showEmptyScope('Import cancelled', 'Choose a project file when you are ready to continue.');
        feedback('upload', 'Import cancelled', 'The partial analysis and uploaded source were removed.');
        updateControls();
        return;
      }
      if (status.status !== 'done') throw new Error(status.error || 'Parsing stopped. Try importing the project again.');
      state.importing = false;
      state.ready = true;
      state.runId = sessionId;
      $('parse-progress').hidden = true;
      cancelImportButton.hidden = true;
      $('run-summary').hidden = false;
      $('run-toolbar').hidden = false;
      const nativeHistory = status.source_format === 'burp-proxy-history-v1';
      $('summary-status').textContent = nativeHistory ? 'Proxy history' : (status.input_status || 'partial');
      $('summary-count-label').textContent = nativeHistory ? 'Proxy requests' : 'Request candidates';
      $('summary-count').textContent = Number(status.request_count || 0).toLocaleString();
      $('summary-hosts').textContent = String((status.hosts || []).length);
      $('summary-paired').textContent = Number(status.response_count || 0).toLocaleString();
      $('summary-time-label').textContent = nativeHistory ? 'Recorded times' : 'HTTP Date estimates';
      $('summary-estimated').textContent = Number(nativeHistory ? status.recorded_time_count || 0 : status.estimated_time_count || 0).toLocaleString();
      renderHosts(status.hosts || [], status.suggested_hosts || [], status.host_periods || {});

      if (nativeHistory) {
        const message = `${Number(status.unpaired_count || 0).toLocaleString()} Proxy requests have no saved response; ` +
          `${Number(status.undated_count || 0).toLocaleString()} have no recorded time. ` +
          'This view covers Proxy HTTP history; other Burp tools are outside its scope.';
        feedback('upload', 'Proxy history loaded', message);
      } else {
        const partial = status.input_status !== 'valid';
        const message = `${Number(status.unpaired_count || 0).toLocaleString()} requests have no linked response; ` +
          `${Number(status.undated_count || 0).toLocaleString()} have no usable time. ` +
          `${Number(status.warning_count || 0).toLocaleString()} parser diagnostics. ` +
          'HTTP Date values are estimates; native Burp history coverage is unverified.';
        feedback('upload', partial ? 'Project loaded · partial extraction' : 'Project loaded', message, partial ? 'warning' : '');
      }
    } catch (error) {
      if (sessionId === state.sessionId) importFailed('Could not read the project', error);
    }
  }

  fileInput.addEventListener('change', () => {
    const file = fileInput.files[0];
    $('selected-file').textContent = file ? file.name : 'Choose a file';
    $('selected-file').title = file ? file.name : '';
    $('selected-size').textContent = file
      ? `${formatFileSize(file.size)} · .burp`
      : 'Burp project · .burp';
    if (file && maxUploadBytes > 0 && file.size > maxUploadBytes) {
      feedback('upload', 'File is over the limit', `Choose a file up to ${formatFileSize(maxUploadBytes)}. This file is ${formatFileSize(file.size)}.` , 'error');
    }
    state.ready = false;
    state.sessionId = null;
    $('run-summary').hidden = true;
    $('upload-feedback').hidden = true;
    $('host-search').value = '';
    $('include-subdomains').checked = false;
    $('include-undated').checked = false;
    $('exclude-static-assets').checked = false;
    state.hostPeriods = {};
    showEmptyScope('No project loaded', file
      ? 'Read the selected project to see its host inventory.'
      : 'Choose a project file. Its hosts will appear here after parsing.');
    reportOptionsChanged();
  });

  $('upload-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!fileInput.files.length || state.importing || state.generating) return;
    if (maxUploadBytes > 0 && fileInput.files[0].size > maxUploadBytes) {
      feedback('upload', 'File is over the limit', `Choose a file up to ${formatFileSize(maxUploadBytes)}.`, 'error');
      return;
    }
    window.clearTimeout(state.timer);
    state.sessionId = null;
    state.ready = false;
    state.importing = true;
    $('host-search').value = '';
    $('start-date').value = '';
    $('end-date').value = '';
    $('report-result').hidden = true;
    $('run-summary').hidden = true;
    $('report-feedback').hidden = true;
    showEmptyScope('Reading your project', 'The host inventory will appear when parsing finishes.');
    updateControls();
    feedback('upload', 'Uploading project', 'Keep this page open while the file is read.');
    const progress = $('parse-progress');
    progress.hidden = false;
    cancelImportButton.hidden = false;
    progress.removeAttribute('value');
    const body = new FormData();
    body.append('file', fileInput.files[0]);
    try {
      const upload = await readJson(await fetch('/api/upload', { method: 'POST', body }));
      state.sessionId = upload.session_id;
      await pollStatus(state.sessionId);
    } catch (error) {
      importFailed('Upload failed', error);
    }
  });

  cancelImportButton.addEventListener('click', async () => {
    if (!state.sessionId || cancelImportButton.disabled) return;
    cancelImportButton.disabled = true;
    try {
      const result = await readJson(await fetch('/api/runs/' + encodeURIComponent(state.sessionId) + '/cancel', {
        method: 'POST'
      }));
      cancelImportButton.hidden = true;
      feedback('upload', 'Cancellation requested', result.message || 'The import is stopping at a safe checkpoint.');
    } catch (error) {
      feedback('upload', 'Could not cancel import', error.message, 'error');
    } finally {
      cancelImportButton.disabled = false;
    }
  });

  $('clear-run').addEventListener('click', async () => {
    if (!state.runId || state.clearing) return;
    if (!window.confirm('Clear this run and delete all reports generated from it? This cannot be undone.')) return;
    const runId = state.runId;
    state.clearing = true;
    $('clear-run').disabled = true;
    try {
      await readJson(await fetch('/api/runs/' + encodeURIComponent(runId), { method: 'DELETE' }));
      if (state.sessionId === runId) {
        window.clearTimeout(state.timer);
        state.sessionId = null;
        state.ready = false;
        $('run-summary').hidden = true;
        $('report-result').hidden = true;
        $('report-fields').disabled = true;
        hostList.replaceChildren();
        hostList.hidden = true;
        showEmptyScope('No project loaded', 'Choose a project file. Its hosts will appear here after parsing.');
        $('selected-file').textContent = 'Choose a file';
        $('selected-size').textContent = 'Burp project · .burp';
        fileInput.value = '';
      }
      state.runId = null;
      $('run-toolbar').hidden = true;
      feedback('upload', 'Run cleared', 'The cached analysis and its generated reports were removed from this workspace.');
    } catch (error) {
      feedback('upload', 'Could not clear this run', error.message, 'error');
    } finally {
      state.clearing = false;
      $('clear-run').disabled = false;
      updateControls();
    }
  });

  hostList.addEventListener('change', (event) => {
    if (event.target.matches('.domain-checkbox')) {
      const group = event.target.closest('.host-domain-group');
      group.querySelectorAll('.host-checkbox').forEach((checkbox) => {
        checkbox.checked = event.target.checked;
      });
    }
    refreshDomainToggles();
    reportOptionsChanged();
  });
  $('host-search').addEventListener('input', filterHosts);
  $('select-all-hosts').addEventListener('click', () => {
    hostList.querySelectorAll('.host-checkbox').forEach((checkbox) => { checkbox.checked = true; });
    refreshDomainToggles();
    reportOptionsChanged();
  });
  $('clear-hosts').addEventListener('click', () => {
    hostList.querySelectorAll('.host-checkbox').forEach((checkbox) => { checkbox.checked = false; });
    refreshDomainToggles();
    reportOptionsChanged();
  });
  $('include-subdomains').addEventListener('change', reportOptionsChanged);
  $('include-undated').addEventListener('change', reportOptionsChanged);
  $('start-date').addEventListener('change', reportOptionsChanged);
  $('end-date').addEventListener('change', reportOptionsChanged);
  $('report-type').addEventListener('change', reportOptionsChanged);
  $('exclude-static-assets').addEventListener('change', reportOptionsChanged);
  $('disable-sitemap').addEventListener('change', reportOptionsChanged);

  $('report-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    updateControls();
    if (generateButton.disabled) return;
    const payload = {
      session_id: state.sessionId,
      hosts: selectedHosts(),
      include_subdomains: $('include-subdomains').checked,
      start_date: $('start-date').value || null,
      end_date: $('end-date').value || null,
      include_undated: $('include-undated').checked,
      report_type: $('report-type').value,
      disable_sitemap: $('report-type').value === 'detailed' && $('disable-sitemap').checked,
      exclude_static_assets: $('exclude-static-assets').checked
    };
    state.generating = true;
    updateControls();
    $('report-result').hidden = true;
    feedback('report', 'Generating report', 'Preparing the selected hosts and report options.');
    try {
      const output = await readJson(await fetch('/api/generate', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload)
      }));
      $('open-report').href = output.report_url;
      $('download-report').href = output.report_url;
      $('download-manifest').href = output.manifest_url;
      const retainedUndated = Number(output.selected_undated_count || 0).toLocaleString();
      const excludedUndated = Number(output.excluded_undated_count || 0).toLocaleString();
      const excludedStatic = Number(output.excluded_static_asset_count || 0).toLocaleString();
      const hasDateFilter = Boolean(payload.start_date || payload.end_date);
      const timeNote = hasDateFilter
        ? `Requests without a known time: ${retainedUndated} kept, ${excludedUndated} left out by the date filter.`
        : `Requests without a known time: ${retainedUndated}. No date filter was used.`;
      const staticNote = payload.exclude_static_assets
        ? ` Static file requests removed: ${excludedStatic}. JavaScript files were kept.`
        : '';
      $('result-note').textContent = `${timeNote}${staticNote} See the report and manifest for details.`;
      $('report-result').hidden = false;
      $('report-feedback').hidden = true;
      $('report-result').focus();
    } catch (error) {
      feedback('report', 'Could not generate the report', error.message, 'error');
    } finally {
      state.generating = false;
      updateControls();
    }
  });
})();

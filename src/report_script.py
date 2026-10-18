"""Small, dependency-free controls embedded in detailed HTML reports."""

REPORT_JS = r"""
(() => {
  const form = document.getElementById('inventory-filters');
  if (!form) return;

  const controls = {
    query: document.getElementById('filter-query'),
    host: document.getElementById('filter-host'),
    method: document.getElementById('filter-method'),
    status: document.getElementById('filter-status'),
    signal: document.getElementById('filter-signal'),
    sort: document.getElementById('filter-sort'),
  };
  const counter = document.getElementById('inventory-count');
  const empty = document.getElementById('inventory-empty');
  const groups = Array.from(document.querySelectorAll('.inventory-group')).map(group => {
    const body = group.querySelector('tbody');
    const rows = Array.from(body.rows).map(row => ({
      element: row,
      host: row.dataset.host,
      search: `${row.dataset.host} ${row.dataset.path}`.toLocaleLowerCase(),
      path: row.dataset.path.toLocaleLowerCase(),
      normalizedPath: row.dataset.path,
      observedPaths: JSON.parse(row.dataset.observedPaths || '[]'),
      jsRequests: JSON.parse(row.dataset.jsRequests || '[]'),
      methods: Array.from(row.querySelectorAll('.badge'), badge => badge.textContent.trim()),
      statuses: row.dataset.statuses.split(' '),
      signals: row.dataset.signal.split(' '),
      count: Number(row.dataset.count),
      last: row.dataset.last,
    }));
    return { element: group, body, rows };
  });
  const total = groups.reduce((sum, group) => sum + group.rows.length, 0);

  function sortRows() {
    const order = controls.sort.value;
    for (const group of groups) {
      group.rows.sort((a, b) => {
        if (order === 'count-asc') return a.count - b.count || a.path.localeCompare(b.path);
        if (order === 'path-asc') return a.path.localeCompare(b.path);
        if (order === 'last-desc') return b.last.localeCompare(a.last) || b.count - a.count;
        return b.count - a.count || a.path.localeCompare(b.path);
      });
      for (const row of group.rows) group.body.appendChild(row.element);
    }
  }

  function update() {
    const query = controls.query.value.trim().toLocaleLowerCase();
    let visible = 0;
    for (const group of groups) {
      let shownInGroup = 0;
      for (const row of group.rows) {
        const matches = (!query || row.search.includes(query))
          && (!controls.host.value || row.host === controls.host.value)
          && (!controls.method.value || row.methods.includes(controls.method.value))
          && (!controls.status.value || row.statuses.includes(controls.status.value))
          && (!controls.signal.value || row.signals.includes(controls.signal.value));
        row.element.hidden = !matches;
        if (matches) shownInGroup++;
      }
      group.element.hidden = shownInGroup === 0;
      visible += shownInGroup;
    }
    counter.textContent = `${visible.toLocaleString()} of ${total.toLocaleString()} endpoints`;
    empty.hidden = visible !== 0;
  }

  function downloadEndpoints() {
    const scope = document.getElementById('export-scope').value;
    const format = document.getElementById('export-format').value;
    const fallbackScheme = document.getElementById('export-js-scheme').value;
    const status = document.getElementById('export-status');
    const selected = groups.flatMap(group => group.rows)
      .filter(row => scope === 'all' || !row.element.hidden);
    const validPath = path => path.startsWith('/') && !/[\x00-\x1f\x7f]/.test(path);
    const validHost = host => host && !/[\x00-\x20\x7f\/\\@?#]/.test(host);
    const values = new Set();
    const mapping = [];

    for (const row of selected) {
      if (format === 'javascript') {
        if (!validHost(row.host)) continue;
        for (const [recordedScheme, path] of row.jsRequests) {
          if (!validPath(path)) continue;
          const scheme = recordedScheme === 'http' || recordedScheme === 'https'
            ? recordedScheme : fallbackScheme;
          values.add(`${scheme}://${row.host}${path}`);
        }
        continue;
      }
      if (format === 'patterns') {
        if (validPath(row.normalizedPath)) values.add(row.normalizedPath);
        continue;
      }
      for (const path of row.observedPaths) {
        if (!validPath(path)) continue;
        if (format === 'observed') values.add(path);
        if (format === 'mapping') mapping.push([row.host, row.normalizedPath, path]);
        if (format === 'values') {
          const patternParts = row.normalizedPath.split('/');
          const pathParts = path.split('/');
          if (patternParts.length !== pathParts.length) continue;
          patternParts.forEach((part, index) => {
            if (/^\{(?:id|uuid|hash)\}$/.test(part) && pathParts[index]) {
              values.add(pathParts[index]);
            }
          });
        }
      }
    }

    const count = format === 'mapping' ? mapping.length : values.size;
    if (!count) {
      status.textContent = selected.length ? 'No paths for this file type.' : 'No endpoints match the current filter.';
      return;
    }
    const csvCell = value => {
      const safe = /^[=+\-@]/.test(value) ? `'${value}` : value;
      return `"${safe.replaceAll('"', '""')}"`;
    };
    const content = format === 'mapping'
      ? [['host', 'endpoint_pattern', 'observed_path'], ...mapping]
          .map(row => row.map(csvCell).join(',')).join('\r\n') + '\r\n'
      : [...values].sort().join('\n') + '\n';
    const extension = format === 'mapping' ? 'csv' : 'txt';
    const type = format === 'mapping' ? 'text/csv' : 'text/plain';
    const url = URL.createObjectURL(new Blob([content], { type: `${type};charset=utf-8` }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `slingtrace-${scope}-${format}.${extension}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    const itemLabel = format === 'mapping' ? 'host and path rows'
      : format === 'javascript' ? 'unique JavaScript URLs' : 'unique entries';
    status.textContent = `Downloaded ${count.toLocaleString()} ${itemLabel}.`;
  }

  function updateExportOptions() {
    document.getElementById('export-js-scheme-field').hidden =
      document.getElementById('export-format').value !== 'javascript';
  }

  form.addEventListener('submit', event => event.preventDefault());
  form.addEventListener('input', event => {
    if (event.target === controls.query) update();
  });
  form.addEventListener('change', event => {
    update();
  });
  controls.sort.addEventListener('change', sortRows);
  document.getElementById('clear-inventory-filters').addEventListener('click', () => {
    form.reset();
    controls.sort.value = 'count-desc';
    sortRows();
    update();
    controls.query.focus();
  });
  document.getElementById('export-endpoints').addEventListener('click', downloadEndpoints);
  document.getElementById('export-format').addEventListener('change', updateExportOptions);

  sortRows();
  update();
  updateExportOptions();
  document.documentElement.classList.add('report-interactive');
})();
"""

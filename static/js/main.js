let abortController = null;
let currentReportText = '';
let chartInstance = null;
let typewriterTimer = null;
let multiFiles = [];
let activeFileIndex = -1;

const $ = (id) => document.getElementById(id);
const qs = (sel) => document.querySelector(sel);
const qsa = (sel) => document.querySelectorAll(sel);

function escapeHtml(str) {
  const d = document.createElement('div');
  d.appendChild(document.createTextNode(str));
  return d.innerHTML;
}

const el = {};

document.addEventListener('DOMContentLoaded', function () {
  if (!document.getElementById('codeEditor')) return;
  const ids = [
    'resultsBody','resultsTitle','resultsActions','analyzeBtn','fileInput','browseBtn','fileInfo',
    'analysisType','themeToggle','historyBtn','historyPanel','historyClose','historyList',
    'chartModal','chartClose','severityChart','knowledgeBtn','knowledgeModal','knowledgeClose',
    'knowledgeInput','browseKnowledgeBtn','knowledgeFileInfo','knowledgeResult','uploadKnowledgeBtn',
    'gasBtn','fixBtn','malwareBtn','fuzzBtn','pocBtn','entryContract',
    'githubUrl','githubFileInfo','editorBody','diffOriginal','diffModified',
    'toggleChart','exportHubBtn','exportHubModal','exportHubClose',
    'projectInput','browseProjectBtn','projectFileInfo','dropZone','quotaDisplay',
    'featuresShowcase', 'stopBtn',
    'fileName','addFileBtn','pasteFileList',
  ];
  ids.forEach(function (id) { el[id] = $(id); });

  // Theme
  const savedTheme = localStorage.getItem('auditor-theme') || 'dark';
  document.documentElement.setAttribute('data-theme', savedTheme);
  el.themeToggle.innerHTML = savedTheme === 'dark' ? '<i class="fas fa-moon"></i>' : '<i class="fas fa-sun"></i>';
  el.themeToggle.addEventListener('click', function () {
    const cur = document.documentElement.getAttribute('data-theme');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('auditor-theme', next);
    el.themeToggle.innerHTML = next === 'dark' ? '<i class="fas fa-moon"></i>' : '<i class="fas fa-sun"></i>';
  });

  // CodeMirror
  const ta = $('codeEditor');
  if (typeof CodeMirror !== 'undefined') {
    window.editor = CodeMirror.fromTextArea(ta, {
      lineNumbers: true,
      mode: 'javascript',
      theme: 'dracula',
      matchBrackets: true,
      styleActiveLine: true,
      indentUnit: 2,
      tabSize: 2,
      autoCloseBrackets: true,
    });
    window.editor.on('change', function () {
      const val = window.editor.getValue();
      const cc = val.length;
      const ct = (val.match(/contract\s+\w+|library\s+\w+|interface\s+\w+|module\s+\w+/g) || []).length;
      el.fileInfo.textContent = cc > 0 ? cc.toLocaleString() + ' chars | ' + ct + ' contract' + (ct !== 1 ? 's' : '') : '';
    });
  } else {
    ta.style.display = 'block';
    ta.style.width = '100%';
    ta.style.height = '100%';
    window.editor = { getValue: function () { return ta.value; }, setValue: function (v) { ta.value = v; }, refresh: function () {} };
  }

  // Tab switching
  qsa('.sidebar-tab').forEach(function (tab) {
    tab.addEventListener('click', function () {
      qsa('.sidebar-tab').forEach(function (t) { t.classList.remove('active'); });
      tab.classList.add('active');
      qsa('.tab-content').forEach(function (c) { c.classList.remove('active'); });
      var target = $('tab-' + tab.dataset.tab);
      if (target) target.classList.add('active');
      if (tab.dataset.tab === 'paste') window.editor.refresh();
    });
  });

  // Sidebar buttons
  el.browseBtn.addEventListener('click', function () { el.fileInput.click(); });
  el.fileInput.addEventListener('change', handleFileUpload);

  el.browseProjectBtn.addEventListener('click', function () { el.projectInput.click(); });
  el.projectInput.addEventListener('change', handleProjectUpload);

  el.analyzeBtn.addEventListener('click', startAnalysis);
  el.githubUrl.addEventListener('keydown', function (e) { if (e.key === 'Enter') startAnalysis(); });

  // History
  el.historyBtn.addEventListener('click', function () { el.historyPanel.classList.add('open'); });
  el.historyClose.addEventListener('click', function () { el.historyPanel.classList.remove('open'); });
  el.historyPanel.addEventListener('click', function (e) { if (e.target === el.historyPanel) el.historyPanel.classList.remove('open'); });

  // Chart
  el.chartClose.addEventListener('click', closeChart);
  el.chartModal.addEventListener('click', function (e) { if (e.target === el.chartModal) closeChart(); });

  // Knowledge
  el.knowledgeBtn.addEventListener('click', function () { el.knowledgeModal.classList.add('open'); });
  el.knowledgeClose.addEventListener('click', function () { el.knowledgeModal.classList.remove('open'); });
  el.knowledgeModal.addEventListener('click', function (e) { if (e.target === el.knowledgeModal) el.knowledgeModal.classList.remove('open'); });
  el.browseKnowledgeBtn.addEventListener('click', function () { el.knowledgeInput.click(); });
  el.knowledgeInput.addEventListener('change', handleKnowledgeFile);
  el.uploadKnowledgeBtn.addEventListener('click', uploadKnowledge);

  // Results actions
  el.gasBtn.addEventListener('click', fetchGasReport);
  el.fixBtn.addEventListener('click', suggestFix);
  el.malwareBtn.addEventListener('click', scanMalware);
  el.fuzzBtn.addEventListener('click', generateFuzzTest);
  el.pocBtn.addEventListener('click', generatePoc);
  el.toggleChart.addEventListener('click', showChart);
  el.exportHubBtn.addEventListener('click', function () { el.exportHubModal.classList.add('open'); });
  el.exportHubClose.addEventListener('click', function () { el.exportHubModal.classList.remove('open'); });
  el.exportHubModal.addEventListener('click', function (e) { if (e.target === el.exportHubModal) el.exportHubModal.classList.remove('open'); });
  el.addFileBtn.addEventListener('click', addCurrentFile);
  el.fileName.addEventListener('keydown', function (e) { if (e.key === 'Enter') addCurrentFile(); });
  document.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === 's') {
      e.preventDefault();
      if (activeFileIndex >= 0 && activeFileIndex < multiFiles.length) {
        multiFiles[activeFileIndex].code = window.editor.getValue();
        multiFiles[activeFileIndex].name = el.fileName.value.trim() || 'contract.sol';
        renderFileList();
      } else {
        addCurrentFile();
      }
    }
  });

  el.stopBtn.addEventListener('click', function () {
    if (abortController) {
      abortController.abort();
      abortController = null;
    }
    el.resultsBody.innerHTML = '<p style="color:var(--text-muted);">Analysis cancelled by user.</p>';
    finalizeAnalysis();
  });

  // Drag and drop
  el.editorBody.addEventListener('dragover', function (e) { e.preventDefault(); el.editorBody.classList.add('dragover'); });
  el.editorBody.addEventListener('dragleave', function () { el.editorBody.classList.remove('dragover'); });
  el.editorBody.addEventListener('drop', function (e) {
    e.preventDefault();
    el.editorBody.classList.remove('dragover');
    var files = e.dataTransfer.files;
    if (files.length > 0) {
      var processed = 0;
      for (var fi = 0; fi < files.length; fi++) {
        (function (file) {
          var reader = new FileReader();
          reader.onload = function (ev) {
            multiFiles.push({ name: file.name, code: ev.target.result });
            processed++;
            if (processed === files.length) {
              activeFileIndex = multiFiles.length - 1;
              window.editor.setValue(multiFiles[activeFileIndex].code);
              el.fileName.value = multiFiles[activeFileIndex].name;
              renderFileList();
              switchTab('paste');
            }
          };
          reader.readAsText(file);
        })(files[fi]);
      }
    }
  });

  loadHistory();
  loadQuota();
});

function switchTab(tab) {
  qsa('.sidebar-tab').forEach(function (t) { t.classList.remove('active'); if (t.dataset.tab === tab) t.classList.add('active'); });
  qsa('.tab-content').forEach(function (c) { c.classList.remove('active'); });
  var target = $('tab-' + tab);
  if (target) target.classList.add('active');
  if (tab === 'paste') window.editor.refresh();
}

function handleFileUpload() {
  var files = el.fileInput.files;
  if (!files || files.length === 0) return;
  var processed = 0;
  for (var fi = 0; fi < files.length; fi++) {
    (function (file) {
      var reader = new FileReader();
      reader.onload = function (e) {
        multiFiles.push({ name: file.name, code: e.target.result });
        processed++;
        if (processed === files.length) {
          activeFileIndex = multiFiles.length - 1;
          window.editor.setValue(multiFiles[activeFileIndex].code);
          el.fileName.value = multiFiles[activeFileIndex].name;
          renderFileList();
          switchTab('paste');
        }
      };
      reader.readAsText(file);
    })(files[fi]);
  }
}

function handleProjectUpload() {
  const file = el.projectInput.files[0];
  if (!file) return;
  el.projectFileInfo.textContent = file.name + ' (' + (file.size / 1024).toFixed(1) + ' KB)';
}

function getCode() {
  if (multiFiles.length === 0) return window.editor.getValue();
  return multiFiles.map(function (f) { return '// File: ' + f.name + '\n' + f.code; }).join('\n\n');
}

function renderSkeleton() {
  return '<div class="skeleton-analysis">'
    + '<div class="skeleton-box skeleton-pill" style="margin-bottom:12px;"></div>'
    + '<div class="skeleton-box skeleton-text"></div>'
    + '<div class="skeleton-box skeleton-text-sm"></div>'
    + '<div class="skeleton-box skeleton-block"></div>'
    + '<div class="skeleton-box skeleton-text"></div>'
    + '<div class="skeleton-box skeleton-text"></div>'
    + '<div class="skeleton-box skeleton-text-sm"></div>'
    + '<div class="skeleton-box skeleton-block"></div>'
    + '<div class="skeleton-box skeleton-text"></div>'
    + '<div class="skeleton-box skeleton-text-sm"></div>'
    + '</div>';
}

function updateStep(step) { el.resultsTitle.textContent = step; }

function renderStreamingReport(text) {
  if (typewriterTimer) return;
  typewriterTimer = true;
  requestAnimationFrame(function () {
    if (typeof DOMPurify !== 'undefined' && typeof marked !== 'undefined') {
      el.resultsBody.innerHTML = DOMPurify.sanitize(marked.parse(text));
    } else {
      el.resultsBody.textContent = text;
    }
    el.resultsBody.scrollTop = el.resultsBody.scrollHeight;
    typewriterTimer = false;
  });
}

function renderFinalReport(report) {
  var reviewNotice = '<div class="review-notice"><i class="fas fa-triangle-exclamation"></i><div><strong>Review checkpoint</strong><span>Validate every result against source, deployment context, and independent testing before remediation or release.</span></div></div>';
  el.resultsBody.innerHTML = reviewNotice + buildAccordion(report);
  el.resultsActions.style.display = 'flex';
  el.resultsTitle.textContent = 'Report - ' + countSeverities(report);
  saveToHistory(report);
}

function buildAccordion(md) {
  const sevMap = {
    critical: { icon: '<span style="color:var(--red)">&#9679;</span>', color: 'var(--red)' },
    high: { icon: '<span style="color:var(--orange)">&#9679;</span>', color: 'var(--orange)' },
    medium: { icon: '<span style="color:var(--accent)">&#9679;</span>', color: 'var(--accent)' },
    low: { icon: '<span style="color:var(--green)">&#9679;</span>', color: 'var(--green)' },
    info: { icon: '<span style="color:var(--text-dim)">&#9432;</span>', color: 'var(--text-dim)' }
  };

  var re = /^#{2,4}\s*(\*\*)?\s*(Critical|High|Medium|Low|Info)/gim;
  var lines = md.split('\n');
  var sections = [];
  var current = { heading: '', lines: [] };

  for (var i = 0; i < lines.length; i++) {
    var m = re.exec(lines[i]);
    re.lastIndex = 0;
    if (m && m[2]) {
      if (current.lines.length > 0) sections.push(current);
      current = { heading: m[2], lines: [] };
    }
    current.lines.push(lines[i]);
  }
  if (current.lines.length > 0) sections.push(current);

  if (sections.length < 2) {
    var safe = (typeof DOMPurify !== 'undefined' && typeof marked !== 'undefined')
      ? DOMPurify.sanitize(marked.parse(md)) : escapeHtml(md);
    return '<div class="finding-card open"><div class="finding-body">' + safe + '</div></div>';
  }

  var result = '';
  for (var j = 0; j < sections.length; j++) {
    var s = sections[j];
    var key = s.heading ? s.heading.toLowerCase() : 'info';
    if (!sevMap[key]) key = 'info';
    var info = sevMap[key];
    var bodyLines = s.lines.slice();
    var headingRe = /^#{2,4}\s*(\*\*)?\s*(Critical|High|Medium|Low|Info)/i;
    if (bodyLines.length > 0 && headingRe.test(bodyLines[0])) bodyLines.shift();
    var bodyHtml = (typeof DOMPurify !== 'undefined' && typeof marked !== 'undefined')
      ? DOMPurify.sanitize(marked.parse(bodyLines.join('\n'))) : escapeHtml(bodyLines.join('\n'));
    var safeH = escapeHtml(s.heading);

    if (j === 0) {
      result += '<div class="finding-card open">';
      result += '<div class="finding-header" onclick="toggleFinding(this)">';
      result += '<div class="finding-header-left"><span class="finding-icon">&#128203;</span><span class="finding-title">Summary / Overview</span></div>';
      result += '<span class="finding-chevron">&#9660;</span></div>';
      result += '<div class="finding-body">' + bodyHtml + '</div></div>';
    } else {
      result += '<div class="finding-card open" style="border-left:3px solid ' + info.color + ';">';
      result += '<div class="finding-header" onclick="toggleFinding(this)">';
      result += '<div class="finding-header-left"><span class="finding-icon">' + info.icon + '</span><span class="finding-title">' + safeH + '</span></div>';
      result += '<span class="finding-chevron">&#9660;</span></div>';
      result += '<div class="finding-body">' + bodyHtml + '</div></div>';
    }
  }
  return result;
}

function toggleFinding(header) {
  header.parentElement.classList.toggle('open');
}

function finalizeAnalysis() {
  el.analyzeBtn.disabled = false;
  el.analyzeBtn.innerHTML = '<i class="fas fa-play"></i> Start review';
  el.stopBtn.style.display = 'none';
  abortController = null;
  if (typeof loadQuota === 'function') loadQuota();
}

function closeChart() {
  el.chartModal.classList.remove('open');
}

function renderFileList() {
  var container = el.pasteFileList;
  if (!container) return;
  if (multiFiles.length === 0) { container.innerHTML = ''; return; }
  var html = '';
  for (var i = 0; i < multiFiles.length; i++) {
    var cls = i === activeFileIndex ? 'multi-file-tag active' : 'multi-file-tag';
    html += '<div class="' + cls + '" data-idx="' + i + '">'
      + '<span class="remove" data-idx="' + i + '">&times;</span> '
      + '<span class="name" data-idx="' + i + '">' + escapeHtml(multiFiles[i].name) + '</span>'
      + '</div>';
  }
  container.innerHTML = html;
  container.querySelectorAll('.name').forEach(function (span) {
    span.addEventListener('click', function () { selectFile(parseInt(span.dataset.idx)); });
  });
  container.querySelectorAll('.remove').forEach(function (span) {
    span.addEventListener('click', function (e) { e.stopPropagation(); removeFile(parseInt(span.dataset.idx)); });
  });
}

function addCurrentFile() {
  var code = window.editor.getValue();
  if (!code.trim()) return;
  var name = el.fileName.value.trim() || 'contract.sol';
  multiFiles.push({ name: name, code: code });
  activeFileIndex = multiFiles.length - 1;
  renderFileList();
}

function removeFile(idx) {
  if (idx < 0 || idx >= multiFiles.length) return;
  multiFiles.splice(idx, 1);
  if (multiFiles.length === 0) {
    activeFileIndex = -1;
    el.fileName.value = 'contract.sol';
    window.editor.setValue('');
  } else {
    activeFileIndex = Math.min(idx, multiFiles.length - 1);
    window.editor.setValue(multiFiles[activeFileIndex].code);
    el.fileName.value = multiFiles[activeFileIndex].name;
  }
  renderFileList();
}

function selectFile(idx) {
  if (idx < 0 || idx >= multiFiles.length) return;
  if (activeFileIndex >= 0 && activeFileIndex < multiFiles.length) {
    multiFiles[activeFileIndex].code = window.editor.getValue();
  }
  activeFileIndex = idx;
  window.editor.setValue(multiFiles[idx].code);
  el.fileName.value = multiFiles[idx].name;
  renderFileList();
}

// Selection preview is available only on explicitly opted-in pages.
function w1Options(surface, confirmed) {
  var selection = JSON.parse(surface.querySelector('[name=w1_selection]').value);
  var exclusions = JSON.parse(surface.querySelector('[name=w1_exclusions]').value);
  var ref = surface.querySelector('[name=w1_confirmation_ref]').value.trim();
  if (confirmed && (!ref || !surface.dataset.preview)) throw new Error('Preview the inventory and type an explicit confirmation reference first.');
  return {w1_enabled: true, w1_selection: selection, w1_exclusions: exclusions,
    w1_confirmation_ref: ref, w1_inventory_identity: surface.querySelector('[name=w1_inventory_identity]').value};
}

function showW1(data, surface) {
  if (!surface) return;
  surface.querySelector('.w1-disclosure').textContent = JSON.stringify(data, null, 2);
}

document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('.w1-selection').forEach(function (surface) {
    surface.querySelector('.w1-preview').addEventListener('click', async function () {
      try {
        var options = w1Options(surface, false);
        options.w1_preview = true;
        var form = surface.closest('form');
        var endpoint, body, headers = {};
        if (form) {
          endpoint = location.pathname;
          body = new FormData(form);
          Object.keys(options).forEach(function (key) { body.set(key, typeof options[key] === 'object' ? JSON.stringify(options[key]) : String(options[key])); });
          // Existing /batch safely enumerates with an empty unconfirmed selection.
          if (endpoint === '/batch' || endpoint === '/explorer') {
            body.set('w1_selection', '[]'); body.set('w1_confirmation_ref', '');
          }
        } else {
          var tab = getActiveTab();
          if (tab === 'github') {
            endpoint = '/api/analyze_github';
            body = JSON.stringify(Object.assign({url: el.githubUrl.value.trim()}, options));
            headers = analysisHeaders({'Content-Type': 'application/json'});
          } else if (tab === 'project') {
            endpoint = '/api/analyze/project'; body = new FormData();
            body.set('project', el.projectInput.files[0]);
            Object.keys(options).forEach(function (key) { body.set(key, typeof options[key] === 'object' ? JSON.stringify(options[key]) : String(options[key])); });
            headers = analysisHeaders();
          } else throw new Error('W1 collection integration is available for GitHub and project ZIP only.');
        }
        var response = await fetch(endpoint, {method: 'POST', body: body, headers: headers});
        var contentType = response.headers.get('Content-Type') || '';
        if (contentType.indexOf('application/json') < 0) {
          // Web pages return escaped JSON inside a dedicated result element.
          var page = new DOMParser().parseFromString(await response.text(), 'text/html');
          var node = page.getElementById('w1-result');
          if (!node) throw new Error('Inventory unavailable');
          var data = JSON.parse(node.textContent);
        } else var data = await response.json();
        if (!data.inventory) throw new Error((data.blockers || ['Inventory unavailable']).join('; '));
        surface.querySelector('.w1-inventory').textContent = JSON.stringify({inventory: data.inventory,
          selection: options.w1_selection, exclusions: options.w1_exclusions,
          shortfalls: data.inventory.shortfalls, record: data.selection}, null, 2);
        surface.querySelector('[name=w1_inventory_identity]').value = data.inventory_identity || '';
        surface.querySelector('[name=w1_confirmation_ref]').value = '';
        surface.dataset.preview = 'true';
      } catch (error) { surface.querySelector('.w1-inventory').textContent = error.message; }
    });
    var form = surface.closest('form');
    if (form) form.addEventListener('submit', async function (event) {
      event.preventDefault();
      try {
        w1Options(surface, true);
        var response = await fetch(location.pathname, {method: 'POST', body: new FormData(form)});
        var text = await response.text();
        if ((response.headers.get('Content-Type') || '').indexOf('application/json') >= 0) showW1(JSON.parse(text), surface);
        else {
          var page = new DOMParser().parseFromString(text, 'text/html');
          var result = page.getElementById('w1-result');
          surface.querySelector('.w1-disclosure').textContent = result ? result.textContent : 'W1 result unavailable';
        }
      } catch (error) { surface.querySelector('.w1-disclosure').textContent = error.message; }
      finally { var loading = document.getElementById('loading'); if (loading) loading.classList.add('hidden'); }
    });
    // Edits refresh the visible selection/exclusion disclosure before submission.
    surface.addEventListener('input', function () {
      surface.querySelector('.w1-disclosure').textContent = 'Selection: ' + surface.querySelector('[name=w1_selection]').value
        + '\nExclusions with reasons: ' + surface.querySelector('[name=w1_exclusions]').value;
    });
  });
});

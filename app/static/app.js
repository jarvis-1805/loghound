const $ = (id) => document.getElementById(id);

let lastJobId = null;
let chatHistory = [];
let chatBusy = false;

function setStatus(kind, text) {
  document.querySelector('#status .dot').className = 'dot ' + kind;
  $('status-text').textContent = text;
}

async function loadHealth() {
  try {
    const response = await fetch('/api/health');
    const health = await response.json();
    if (health.ollama && health.model_present) {
      setStatus('ok', 'Ollama ready · ' + health.model);
    } else if (health.ollama) {
      setStatus('warn', 'Ollama running · ' + health.model + ' not pulled yet');
    } else {
      setStatus('bad', 'Ollama not reachable');
    }
  } catch {
    setStatus('bad', 'Server unreachable');
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function formatBytes(n) {
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  return (n / 1048576).toFixed(1) + ' MB';
}

function showProgress(text) {
  const progress = $('progress');
  progress.textContent = text;
  progress.classList.remove('hidden');
}

function hideProgress() {
  $('progress').classList.add('hidden');
}

async function startAnalysis() {
  const path = $('path-input').value.trim();
  if (!path) {
    showProgress('Enter a file path first.');
    return;
  }
  $('analyze-btn').disabled = true;
  showProgress('Starting analysis...');
  try {
    const response = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ path }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || 'Request failed');
    await pollJob(data.job_id);
  } catch (error) {
    showProgress('Error: ' + error.message);
    $('analyze-btn').disabled = false;
  }
}

async function pollJob(jobId) {
  const started = Date.now();
  while (true) {
    await sleep(1500);
    let job;
    try {
      const response = await fetch('/api/jobs/' + jobId);
      job = await response.json();
    } catch {
      showProgress('Lost connection to server, retrying...');
      continue;
    }
    const elapsed = Math.round((Date.now() - started) / 1000);
    if (job.status === 'running') {
      showProgress((job.progress || 'Working...') + '  (' + elapsed + 's)');
    } else if (job.status === 'done') {
      hideProgress();
      $('analyze-btn').disabled = false;
      lastJobId = jobId;
      renderResult(job.result, jobId);
      enableChat();
      return;
    } else {
      showProgress('Analysis failed: ' + (job.error || 'unknown error'));
      $('analyze-btn').disabled = false;
      return;
    }
  }
}

function renderResult(result, jobId) {
  const { profile, analysis } = result;
  const box = $('result');
  box.replaceChildren();

  const stats = el('div', 'stats');
  const addStat = (label, value) => {
    const stat = el('div', 'stat');
    stat.append(el('div', 'stat-value', value), el('div', 'stat-label', label));
    stats.append(stat);
  };
  addStat('Lines', Number(profile.total_lines).toLocaleString());
  addStat('Size', formatBytes(profile.size_bytes));
  addStat('Format', profile.format);
  addStat('Suspicious', profile.suspicious_lines.length + (profile.suspicious_lines.length >= 300 ? '+' : ''));
  box.append(stats);

  const meta = el('div', 'meta');
  meta.append(
    el('div', '', 'File: ' + profile.path),
    el('div', '', 'SHA-256: ' + profile.sha256),
    el('div', '', 'Time range: ' + (profile.time_range[0] || 'unknown') + ' -> ' + (profile.time_range[1] || 'unknown'))
  );
  box.append(meta);

  box.append(el('h3', '', 'Assessment (' + analysis.model + ')'));
  box.append(el('pre', 'summary', analysis.summary));

  if (profile.top_sources.length) {
    box.append(el('h3', '', 'Top source IPs'));
    const list = el('ul', 'iplist');
    for (const [ip, count] of profile.top_sources) {
      list.append(el('li', '', ip + ' - ' + count + ' hits'));
    }
    box.append(list);
  }

  if (profile.suspicious_lines.length) {
    box.append(el('h3', '', 'Suspicious lines (' + profile.suspicious_lines.length + ')'));
    const list = el('div', 'suspicious');
    for (const item of profile.suspicious_lines.slice(0, 60)) {
      const row = el('div', 'sus-line');
      row.append(el('span', 'sus-no', 'L' + item.line_no));
      row.append(el('span', 'sus-tag', item.reasons.join(', ')));
      row.append(el('code', '', item.text));
      list.append(row);
    }
    box.append(list);
  }

  const download = el('a', 'download', 'Download text report');
  download.href = '/api/report/' + jobId;
  box.append(download);
}

function enableChat() {
  $('chat-input').disabled = false;
  $('chat-btn').disabled = false;
  $('chat-log').replaceChildren(
    el('p', 'muted', 'Analysis loaded. Ask anything, or give a task: search lines, count events, build a timeline, list IPs/users, extract IOCs.')
  );
  chatHistory = [];
}

function addBubble(role, text) {
  const log = $('chat-log');
  const bubble = el('div', 'bubble ' + role, text);
  log.append(bubble);
  log.scrollTop = log.scrollHeight;
  return bubble;
}

async function sendChat(event) {
  event.preventDefault();
  if (chatBusy) return;
  const input = $('chat-input');
  const text = input.value.trim();
  if (!text || !lastJobId) return;
  input.value = '';
  chatBusy = true;
  input.disabled = true;
  $('chat-btn').disabled = true;
  const history = chatHistory.slice(-8);
  chatHistory.push({ role: 'user', content: text });
  addBubble('user', text);
  const pending = addBubble('assistant', 'thinking...');
  try {
    const response = await fetch('/api/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: text, history }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || 'Chat failed');
    if (Array.isArray(data.tools) && data.tools.length) {
      const chips = el('div', 'tool-chips');
      for (const tool of data.tools) {
        chips.append(el('span', 'tool-chip', tool.summary));
      }
      $('chat-log').insertBefore(chips, pending);
    }
    pending.textContent = data.reply.replace(/^ANSWER:\s*/, '');
    chatHistory.push({ role: 'assistant', content: data.reply });
  } catch (error) {
    pending.textContent = 'Error: ' + error.message;
  } finally {
    chatBusy = false;
    input.disabled = false;
    $('chat-btn').disabled = false;
    input.focus();
    $('chat-log').scrollTop = $('chat-log').scrollHeight;
  }
}

$('analyze-btn').addEventListener('click', startAnalysis);
$('chat-form').addEventListener('submit', sendChat);
$('path-input').addEventListener('keydown', (event) => {
  if (event.key === 'Enter') startAnalysis();
});

loadHealth();
setInterval(loadHealth, 30000);

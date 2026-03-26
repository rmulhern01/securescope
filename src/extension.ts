import * as vscode from 'vscode';

// ─── VULNERABILITY DEFINITIONS ───────────────────────────────────────────────

interface VulnRule {
  id: string;
  type: string;
  severity: vscode.DiagnosticSeverity;
  severityLabel: 'HIGH' | 'MEDIUM' | 'LOW';
  pattern: RegExp;
  why: string;
  fix: string;
  fixCode: string;
}

const RULES: VulnRule[] = [
  {
    id: 'sql-injection',
    type: 'SQL Injection',
    severity: vscode.DiagnosticSeverity.Error,
    severityLabel: 'HIGH',
    pattern: /("SELECT|"INSERT|"UPDATE|"DELETE|"select|"insert|"update|"delete).*(\+\s*\w+|\+\s*")/g,
    why: 'String concatenation of user input directly into an SQL query allows attackers to manipulate query logic, bypass authentication, or dump/delete the database.',
    fix: 'Use a parameterized query instead of string concatenation.',
    fixCode: '// Use a parameterized query:\nprepared_stmt = conn.prepare(\n  "SELECT * FROM accounts WHERE username = ?");\nprepared_stmt.bind(username);\nprepared_stmt.execute();',
  },
  {
    id: 'memory-leak',
    type: 'Memory Leak',
    severity: vscode.DiagnosticSeverity.Error,
    severityLabel: 'HIGH',
    pattern: /\bnew\s+(int|char|float|double|string|auto)\s*\[/g,
    why: 'Heap-allocated memory with "new[]" must be freed with "delete[]". If it is never freed, the program leaks memory — exploitable for denial-of-service in long-running services.',
    fix: 'Use std::vector or std::string instead of raw "new", or ensure every "new" has a matching "delete".',
    fixCode: '// Prefer RAII — automatic memory management:\nstd::vector<char> buf(256);\n// No delete needed — freed automatically.',
  },
  {
    id: 'unchecked-input',
    type: 'Unchecked User Input',
    severity: vscode.DiagnosticSeverity.Warning,
    severityLabel: 'MEDIUM',
    pattern: /\bcin\s*>>/g,
    why: 'Reading input with "cin >>" performs no length or format validation. An attacker can supply oversized or malformed input causing buffer overflows or unexpected behavior.',
    fix: 'Validate input length and format before using it. Prefer std::getline with a length check.',
    fixCode: '// Validate input:\nstd::getline(std::cin, userInput);\nif (userInput.length() > 64) {\n  std::cerr << "Input too long";\n  return 1;\n}',
  },
  {
    id: 'hardcoded-creds',
    type: 'Hardcoded Credentials',
    severity: vscode.DiagnosticSeverity.Warning,
    severityLabel: 'MEDIUM',
    pattern: /\b(password|passwd|secret|api_key|apikey|token)\s*=\s*"[^"]+"/gi,
    why: 'Credentials embedded in source code are exposed to anyone with repository access. They cannot be rotated without redeployment and are a common cause of breaches.',
    fix: 'Load credentials from environment variables or a secrets manager instead.',
    fixCode: '// Load from environment:\nconst char* password = std::getenv("DB_PASSWORD");\nif (!password) { /* handle missing env var */ }',
  },
  {
    id: 'gets-unsafe',
    type: 'Unsafe Function: gets()',
    severity: vscode.DiagnosticSeverity.Error,
    severityLabel: 'HIGH',
    pattern: /\bgets\s*\(/g,
    why: '"gets()" has no buffer size limit and is banned by the C11 standard. It is trivially exploitable for stack buffer overflows.',
    fix: 'Replace gets() with fgets() and specify the buffer size explicitly.',
    fixCode: '// Safe replacement:\nfgets(buffer, sizeof(buffer), stdin);',
  },
  {
    id: 'strcpy-unsafe',
    type: 'Unsafe Function: strcpy()',
    severity: vscode.DiagnosticSeverity.Warning,
    severityLabel: 'MEDIUM',
    pattern: /\bstrcpy\s*\(/g,
    why: '"strcpy()" does not check that the destination buffer is large enough, making it vulnerable to buffer overflow attacks.',
    fix: 'Replace strcpy() with strncpy() and always specify the destination buffer size.',
    fixCode: '// Safe replacement:\nstrncpy(dest, src, sizeof(dest) - 1);\ndest[sizeof(dest) - 1] = \'\\0\'; // ensure null-terminated',
  },
];

// ─── DIAGNOSTIC COLLECTION ───────────────────────────────────────────────────

let diagnosticCollection: vscode.DiagnosticCollection;

// ─── SCAN A DOCUMENT ─────────────────────────────────────────────────────────

function scanDocument(doc: vscode.TextDocument): void {
  if (doc.languageId !== 'cpp' && doc.languageId !== 'c') { return; }

  const diagnostics: vscode.Diagnostic[] = [];
  const text = doc.getText();
  const lines = text.split('\n');

  for (const rule of RULES) {
    rule.pattern.lastIndex = 0; // reset regex state

    for (let lineIndex = 0; lineIndex < lines.length; lineIndex++) {
      const line = lines[lineIndex];
      let match: RegExpExecArray | null;
      rule.pattern.lastIndex = 0;

      while ((match = rule.pattern.exec(line)) !== null) {
        const range = new vscode.Range(
          lineIndex, match.index,
          lineIndex, match.index + match[0].length
        );

        const diagnostic = new vscode.Diagnostic(
          range,
          `[${rule.severityLabel}] ${rule.type}: ${rule.fix}`,
          rule.severity
        );

        diagnostic.code = rule.id;
        diagnostic.source = 'SecureScope';
        diagnostics.push(diagnostic);
      }
    }
  }

  diagnosticCollection.set(doc.uri, diagnostics);
}

// ─── CODE ACTION PROVIDER (lightbulb fix suggestions) ────────────────────────

class SecureScopeActionProvider implements vscode.CodeActionProvider {
  provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const actions: vscode.CodeAction[] = [];

    for (const diag of context.diagnostics) {
      if (diag.source !== 'SecureScope') { continue; }

      const rule = RULES.find(r => r.id === diag.code);
      if (!rule) { continue; }

      // "Show explanation" action
      const explainAction = new vscode.CodeAction(
        `SecureScope: Explain "${rule.type}"`,
        vscode.CodeActionKind.Empty
      );
      explainAction.command = {
        command: 'securescope.explain',
        title: 'Explain vulnerability',
        arguments: [rule],
      };
      actions.push(explainAction);

      // "Open panel" action
      const panelAction = new vscode.CodeAction(
        `SecureScope: Open full report`,
        vscode.CodeActionKind.Empty
      );
      panelAction.command = {
        command: 'securescope.openPanel',
        title: 'Open SecureScope panel',
        arguments: [document],
      };
      actions.push(panelAction);
    }

    return actions;
  }
}

// ─── WEBVIEW PANEL ───────────────────────────────────────────────────────────

function buildWebviewContent(
  alerts: { rule: VulnRule; line: number; snippet: string }[]
): string {
  const alertCards = alerts.map((a, i) => `
    <div class="alert-card sev-${a.rule.severityLabel.toLowerCase()}" onclick="openDetail(${i})">
      <div class="card-top">
        <span class="card-type">⚠ ${a.rule.type}</span>
        <span class="sev-pill pill-${a.rule.severityLabel.toLowerCase()}">${a.rule.severityLabel}</span>
      </div>
      <div class="card-loc">Line ${a.line + 1}</div>
      <div class="card-snippet">${a.snippet.replace(/</g,'&lt;').replace(/>/g,'&gt;')}</div>
    </div>
  `).join('');

  const alertData = JSON.stringify(alerts.map(a => ({
    type: a.rule.type,
    severityLabel: a.rule.severityLabel,
    line: a.line + 1,
    snippet: a.snippet,
    why: a.rule.why,
    fixCode: a.rule.fixCode,
  })));

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';">
<style>
  :root {
    --bg: #0d0f14; --panel: #13161d; --panel2: #1a1d27;
    --border: #252836; --accent: #f97316;
    --red: #ef4444; --yellow: #eab308; --green: #22c55e; --blue: #3b82f6;
    --text: #e2e8f0; --muted: #64748b; --dim: #94a3b8; --code-bg: #0a0c10;
  }
  * { margin:0; padding:0; box-sizing:border-box; }
  body { background:var(--bg); color:var(--text); font-family:'Segoe UI',sans-serif; font-size:13px; }
  .topbar { background:var(--panel); padding:12px 16px; border-bottom:1px solid var(--border);
    display:flex; align-items:center; justify-content:space-between; }
  .logo { font-weight:800; font-size:15px; display:flex; align-items:center; gap:8px; }
  .logo-icon { background:var(--accent); border-radius:6px; width:26px; height:26px;
    display:flex; align-items:center; justify-content:center; font-size:13px; }
  .count-badge { background:var(--red); color:#fff; padding:2px 8px; border-radius:20px; font-size:11px; font-weight:700; }
  .alerts-list { padding:12px; display:flex; flex-direction:column; gap:8px; }
  .alert-card { background:var(--panel2); border:1px solid var(--border); border-radius:8px;
    padding:12px; cursor:pointer; border-left:3px solid transparent; transition:all .15s; }
  .alert-card:hover { background:#1e2130; }
  .sev-high { border-left-color:var(--red); }
  .sev-medium { border-left-color:var(--yellow); }
  .sev-low { border-left-color:var(--blue); }
  .card-top { display:flex; align-items:center; justify-content:space-between; margin-bottom:5px; }
  .card-type { font-weight:700; font-size:12px; }
  .sev-pill { font-size:10px; font-weight:700; padding:2px 7px; border-radius:20px; }
  .pill-high { background:rgba(239,68,68,.2); color:var(--red); }
  .pill-medium { background:rgba(234,179,8,.2); color:var(--yellow); }
  .pill-low { background:rgba(59,130,246,.2); color:var(--blue); }
  .card-loc { font-size:10px; color:var(--muted); font-family:monospace; margin-bottom:4px; }
  .card-snippet { font-family:monospace; font-size:11px; background:var(--code-bg);
    padding:5px 8px; border-radius:4px; color:var(--dim); white-space:pre; overflow:hidden; max-height:32px; }
  .drawer { display:none; position:fixed; bottom:0; left:0; right:0; background:var(--panel2);
    border-top:1px solid var(--border); box-shadow:0 -8px 32px rgba(0,0,0,.5); z-index:10; }
  .drawer.open { display:block; }
  .drawer-header { display:flex; align-items:center; justify-content:space-between;
    padding:12px 16px; border-bottom:1px solid var(--border); }
  .drawer-title { font-weight:700; font-size:14px; display:flex; align-items:center; gap:8px; }
  .close-btn { background:none; border:none; color:var(--muted); font-size:18px; cursor:pointer; }
  .close-btn:hover { color:var(--text); }
  .drawer-body { padding:14px 16px; display:grid; grid-template-columns:1fr 1fr; gap:14px; max-height:260px; overflow-y:auto; }
  .section-label { font-size:10px; font-weight:700; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); margin-bottom:6px; }
  .section-text { font-size:12px; color:var(--dim); line-height:1.6; }
  .fix-code { font-family:monospace; font-size:11px; background:var(--code-bg); border:1px solid var(--border);
    border-radius:6px; padding:10px; color:#c3e88d; white-space:pre-wrap; margin-top:6px; }
  .action-row { display:flex; gap:8px; padding:12px 16px; border-top:1px solid var(--border); background:var(--panel); }
  .action-btn { flex:1; padding:8px; border-radius:7px; font-size:12px; font-weight:700;
    cursor:pointer; border:none; font-family:inherit; }
  .accept { background:var(--green); color:#000; }
  .ignore { background:transparent; border:1px solid var(--border); color:var(--dim); }
  .report { background:transparent; border:1px solid var(--border); color:var(--dim); }
  .empty { padding:40px 16px; text-align:center; color:var(--muted); }
</style>
</head>
<body>
<div class="topbar">
  <div class="logo"><div class="logo-icon">🛡</div> SecureScope</div>
  <span class="count-badge">${alerts.length} issue${alerts.length !== 1 ? 's' : ''}</span>
</div>

${alerts.length === 0
  ? '<div class="empty">✅ No vulnerabilities detected in this file.</div>'
  : `<div class="alerts-list">${alertCards}</div>`
}

<div class="drawer" id="drawer">
  <div class="drawer-header">
    <div class="drawer-title" id="drawerTitle"></div>
    <button class="close-btn" onclick="closeDrawer()">✕</button>
  </div>
  <div class="drawer-body" id="drawerBody"></div>
  <div class="action-row">
    <button class="action-btn accept" onclick="closeDrawer()">✓ Noted</button>
    <button class="action-btn ignore" onclick="closeDrawer()">✕ Ignore</button>
    <button class="action-btn report" onclick="closeDrawer()">⚑ False Positive</button>
  </div>
</div>

<script>
  const ALERTS = ${alertData};

  function openDetail(i) {
    const a = ALERTS[i];
    document.getElementById('drawerTitle').innerHTML =
      '⚠ ' + a.type + ' &nbsp;<span class="sev-pill pill-' + a.severityLabel.toLowerCase() + '">' + a.severityLabel + '</span>';
    document.getElementById('drawerBody').innerHTML =
      '<div><div class="section-label">📍 Location</div>' +
      '<div class="section-text" style="font-family:monospace;color:#f97316">Line ' + a.line + '</div>' +
      '<div class="fix-code" style="color:#94a3b8;margin-top:8px">' + a.snippet.replace(/</g,'&lt;').replace(/>/g,'&gt;') + '</div>' +
      '<div class="section-label" style="margin-top:12px">⚠ Why it\'s dangerous</div>' +
      '<div class="section-text">' + a.why + '</div></div>' +
      '<div><div class="section-label">✅ Recommended Fix</div>' +
      '<div class="fix-code">' + a.fixCode.replace(/</g,'&lt;').replace(/>/g,'&gt;') + '</div></div>';
    document.getElementById('drawer').classList.add('open');
  }

  function closeDrawer() {
    document.getElementById('drawer').classList.remove('open');
  }
</script>
</body>
</html>`;
}

// ─── PANEL MANAGER ───────────────────────────────────────────────────────────

let currentPanel: vscode.WebviewPanel | undefined;

function openPanel(doc: vscode.TextDocument): void {
  const text = doc.getText();
  const lines = text.split('\n');
  const alerts: { rule: VulnRule; line: number; snippet: string }[] = [];

  for (const rule of RULES) {
    for (let i = 0; i < lines.length; i++) {
      rule.pattern.lastIndex = 0;
      if (rule.pattern.test(lines[i])) {
        alerts.push({ rule, line: i, snippet: lines[i].trim() });
      }
    }
  }

  if (currentPanel) {
    currentPanel.reveal(vscode.ViewColumn.Two);
    currentPanel.webview.html = buildWebviewContent(alerts);
    return;
  }

  currentPanel = vscode.window.createWebviewPanel(
    'securescope',
    'SecureScope — ' + doc.fileName.split(/[\\/]/).pop(),
    vscode.ViewColumn.Two,
    { enableScripts: true }
  );

  currentPanel.webview.html = buildWebviewContent(alerts);
  currentPanel.onDidDispose(() => { currentPanel = undefined; });
}

// ─── EXTENSION ACTIVATE ───────────────────────────────────────────────────────

export function activate(context: vscode.ExtensionContext): void {
  diagnosticCollection = vscode.languages.createDiagnosticCollection('securescope');
  context.subscriptions.push(diagnosticCollection);

  // Scan when a file is opened
  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(doc => scanDocument(doc))
  );

  // Scan when a file is saved
  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument(doc => scanDocument(doc))
  );

  // Scan when text changes (live)
  context.subscriptions.push(
    vscode.workspace.onDidChangeTextDocument(e => scanDocument(e.document))
  );

  // Register lightbulb code actions
  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider(
      [{ language: 'cpp' }, { language: 'c' }],
      new SecureScopeActionProvider(),
      { providedCodeActionKinds: [vscode.CodeActionKind.Empty] }
    )
  );

  // Command: explain a vulnerability in a popup
  context.subscriptions.push(
    vscode.commands.registerCommand('securescope.explain', (rule: VulnRule) => {
      vscode.window.showInformationMessage(
        `[${rule.severityLabel}] ${rule.type}: ${rule.why}`,
        'Open Full Report'
      ).then(choice => {
        if (choice === 'Open Full Report') {
          const editor = vscode.window.activeTextEditor;
          if (editor) { openPanel(editor.document); }
        }
      });
    })
  );

  // Command: open the full webview panel
  context.subscriptions.push(
    vscode.commands.registerCommand('securescope.openPanel', (doc?: vscode.TextDocument) => {
      const target = doc ?? vscode.window.activeTextEditor?.document;
      if (target) { openPanel(target); }
    })
  );

  // Status bar button
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.text = '🛡 SecureScope';
  statusBar.tooltip = 'Open SecureScope vulnerability report';
  statusBar.command = 'securescope.openPanel';
  statusBar.show();
  context.subscriptions.push(statusBar);

  // Scan any files already open when extension loads
  vscode.workspace.textDocuments.forEach(doc => scanDocument(doc));
}

export function deactivate(): void {
  diagnosticCollection?.clear();
  diagnosticCollection?.dispose();
}

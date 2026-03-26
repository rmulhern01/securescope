# 🛡 SecureScope — C/C++ Security Vulnerability Scanner

> A VS Code extension that automatically scans C and C++ source code for common security vulnerabilities in real time — built as part of a Software Security Testing research project.

**Advisor:** Dr. Danai Chasaki  
**Course:** Software Security Testing  

---

## 📋 Table of Contents

- [What is SecureScope?](#what-is-securescope)
- [What Does It Detect?](#what-does-it-detect)
- [Requirements](#requirements)
- [Installation](#installation)
- [How to Use It](#how-to-use-it)
- [Understanding the Results](#understanding-the-results)
- [Test Files](#test-files)
- [Project Structure](#project-structure)
- [How It Works](#how-it-works)
- [Known Limitations](#known-limitations)
- [Future Work](#future-work)
- [Credits](#credits)

---

## What is SecureScope?

SecureScope is a Visual Studio Code extension that acts like a real-time security advisor for C and C++ developers. As you write or open code, it automatically scans for known security vulnerabilities, highlights them with colored underlines directly in the editor, explains why they are dangerous, and suggests safer alternatives.

The goal is to catch security issues **early** — while the developer is still writing code — rather than discovering them after deployment.

Think of it like Grammarly, but instead of checking grammar it checks your source code for security risks.

---

## What Does It Detect?

| Vulnerability | Severity | Description |
|---|---|---|
| **SQL Injection** | 🔴 HIGH | User input concatenated directly into SQL queries |
| **Memory Leak** | 🔴 HIGH | Heap memory allocated with `new` but never freed with `delete` |
| **Unsafe `gets()`** | 🔴 HIGH | Use of the banned `gets()` function which has no buffer size limit |
| **Unchecked User Input** | 🟡 MEDIUM | Reading input with `cin >>` without any length or format validation |
| **Hardcoded Credentials** | 🟡 MEDIUM | Passwords, API keys, or tokens written directly in source code |
| **Unsafe `strcpy()`** | 🟡 MEDIUM | Use of `strcpy()` which performs no destination buffer size check |

---

## Requirements

Before installing SecureScope, make sure you have the following:

- **Visual Studio Code** — download at https://code.visualstudio.com
- **Node.js (LTS version)** — download at https://nodejs.org
- **Git** — download at https://git-scm.com

To verify you have them installed, open a terminal and run:
```
node --version
git --version
```
Both should print a version number with no errors.

---

## Installation

### Step 1 — Clone the repository

Open a terminal (Command Prompt on Windows, Terminal on Mac/Linux) and run:

```bash
git clone https://github.com/YOURUSERNAME/securescope.git
cd securescope
```

> Replace `YOURUSERNAME` with the actual GitHub username where this repo is hosted.

### Step 2 — Install dependencies

```bash
npm install
```

### Step 3 — Compile the extension

```bash
npm run compile
```

You should see an `out` folder appear in the project directory. If you see any errors, make sure Node.js is properly installed.

### Step 4 — Open in VS Code

```bash
code .
```

### Step 5 — Launch the extension

Press **`F5`** inside VS Code. This opens a second VS Code window called the **Extension Development Host**. SecureScope is now running inside that second window.

> Every time you want to use SecureScope, you open the project in VS Code and press F5. The second window that appears is where you do your work.

---

## How to Use It

### Opening a file
In the **Extension Development Host** window (the second window that opened), open any `.c` or `.cpp` file:
- **File → Open File** and select your file, or
- Drag and drop a `.cpp` file into the window

SecureScope starts scanning **automatically** the moment the file opens. You do not need to click anything.

### Reading the squiggles

| Color | Meaning |
|---|---|
| 🔴 Red underline | HIGH severity vulnerability — fix this immediately |
| 🟡 Yellow underline | MEDIUM severity vulnerability — should be addressed |

### Hovering for details
Hover your mouse over any underlined code. A popup will appear showing:
- The vulnerability type
- The severity level
- A brief description of the fix

### Using the lightbulb menu
Click on any underlined code and look for the 💡 lightbulb icon that appears to the left. Click it to see options:
- **SecureScope: Explain** — shows a detailed explanation of why this is dangerous
- **SecureScope: Open Report** — opens the full vulnerability report panel

### Opening the full report panel
Click the **🛡 SecureScope** button in the bottom-right status bar at any time to open the full report panel. This shows:
- All vulnerabilities found in the current file
- Severity level for each
- The exact line number
- A detailed explanation of why it is dangerous
- Recommended fix with example code

### Interacting with alerts
In the full report panel, click any alert card to expand the detail drawer at the bottom. You will see three buttons:
- **✓ Noted** — acknowledge the issue
- **✕ Ignore** — dismiss the warning
- **⚑ Report False Positive** — flag it if the scanner got it wrong

---

## Understanding the Results

### SQL Injection (HIGH)
**What it looks like:**
```cpp
string query = "SELECT * FROM users WHERE name = '" + username + "'";
```
**Why it's dangerous:** An attacker can type something like `' OR '1'='1` as their username, which manipulates the query logic and bypasses authentication or exposes the entire database.

**Safe fix:**
```cpp
// Use parameterized queries:
prepared_stmt = conn.prepare("SELECT * FROM users WHERE name = ?");
prepared_stmt.bind(username);
prepared_stmt.execute();
```

---

### Memory Leak (HIGH)
**What it looks like:**
```cpp
char* buffer = new char[256];
// ... buffer is never deleted
```
**Why it's dangerous:** Memory that is allocated but never freed accumulates over time. In long-running programs or servers this exhausts available memory and can crash the system — a vector for denial-of-service attacks.

**Safe fix:**
```cpp
// Use RAII — std::vector manages memory automatically:
std::vector<char> buffer(256);
// No delete needed
```

---

### Hardcoded Credentials (MEDIUM)
**What it looks like:**
```cpp
string password = "admin123";
string api_key = "sk-abc123xyz";
```
**Why it's dangerous:** Anyone with access to the source code or repository can see the credentials. They also cannot be changed without modifying and redeploying the code.

**Safe fix:**
```cpp
const char* password = getenv("DB_PASSWORD");
```

---

### Unsafe `gets()` (HIGH)
**What it looks like:**
```cpp
char buffer[64];
gets(buffer);
```
**Why it's dangerous:** `gets()` reads input with no size limit. If the user types more than 64 characters, it overwrites adjacent memory — a classic stack buffer overflow. This function is banned in the C11 standard.

**Safe fix:**
```cpp
fgets(buffer, sizeof(buffer), stdin);
```

---

### Unchecked Input (MEDIUM)
**What it looks like:**
```cpp
cin >> userInput;
```
**Why it's dangerous:** No validation means an attacker can supply oversized, malformed, or malicious input that causes unexpected behavior downstream.

**Safe fix:**
```cpp
std::getline(std::cin, userInput);
if (userInput.length() > 64) {
    std::cerr << "Input too long";
    return 1;
}
```

---

### Unsafe `strcpy()` (MEDIUM)
**What it looks like:**
```cpp
strcpy(dest, src);
```
**Why it's dangerous:** `strcpy()` copies without checking whether the destination buffer is large enough, making it vulnerable to buffer overflow.

**Safe fix:**
```cpp
strncpy(dest, src, sizeof(dest) - 1);
dest[sizeof(dest) - 1] = '\0';
```

---

## Test Files

The repository includes several test files in the `test_files/` folder so you can see the scanner in action right away:

| File | What it demonstrates |
|---|---|
| `test_sql_injection.cpp` | Multiple SQL injection patterns |
| `test_memory_leaks.cpp` | Various memory leak scenarios |
| `test_hardcoded_creds.cpp` | Passwords, API keys, tokens in code |
| `test_unsafe_functions.cpp` | `gets()` and `strcpy()` usage |
| `test_realistic_app.cpp` | All vulnerability types in a simulated banking app |

To use them, open any of these files in the Extension Development Host window and the scanner will flag all the issues automatically.

---

## Project Structure

```
securescope/
├── src/
│   └── extension.ts        # Main extension source code
├── out/                     # Compiled JavaScript (auto-generated)
├── test_files/              # Sample vulnerable C++ files for testing
│   ├── test_sql_injection.cpp
│   ├── test_memory_leaks.cpp
│   ├── test_hardcoded_creds.cpp
│   ├── test_unsafe_functions.cpp
│   └── test_realistic_app.cpp
├── package.json             # Extension manifest and configuration
├── tsconfig.json            # TypeScript configuration
└── README.md                # This file
```

---

## How It Works

SecureScope is built on three core VS Code APIs:

**1. Diagnostic API**
When a `.c` or `.cpp` file is opened or modified, the extension scans each line using regular expression pattern matching. Any matches are reported as `vscode.Diagnostic` objects, which is what creates the colored underlines in the editor.

**2. CodeAction Provider**
When the user clicks on a flagged line, VS Code calls the extension's `CodeActionProvider` which returns contextual options — the "Explain" and "Open Report" commands that appear in the lightbulb menu.

**3. Webview Panel**
The full report sidebar is an embedded browser panel (`vscode.WebviewPanel`) that renders HTML, CSS, and JavaScript. The extension passes the list of detected vulnerabilities into the panel as JSON and the panel renders the alert cards and detail drawer.

Scanning is triggered automatically on:
- File open
- File save
- Any text change (live as you type)

---

## Known Limitations

- Currently uses **regex-based pattern matching** rather than full AST (abstract syntax tree) parsing. This means it may produce false positives in some edge cases — for example, a comment containing the word `gets(` would be flagged.
- Only supports **C and C++** files at this time.
- Does not analyze control flow — it flags patterns line by line rather than tracing how data moves through the program.
- Fix suggestions are educational examples and may need to be adapted to fit the specific codebase.

---

## Future Work

- Replace regex matching with proper AST parsing using `tree-sitter` for higher accuracy
- Add support for Python, Java, and JavaScript
- Integrate an AI model to generate context-aware fix suggestions specific to the flagged code
- Add a "fix preview" diff view so users can see exactly what will change before accepting
- Track false positive feedback to improve detection rules over time
- Package and publish to the VS Code Marketplace

---

## Credits

**Project Advisor:** Dr. Danai Chasaki  
**Course:** Software Security Testing  

Built as a low-fidelity prototype demonstrating IDE-integrated static analysis for security vulnerability detection in C/C++ source code.

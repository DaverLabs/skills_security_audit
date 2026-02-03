# 🔍 Skills Security Audit

**AI-powered security auditor for detecting malicious intent in AI skill repositories**

Skills Audit is a comprehensive security scanning tool that analyzes codebases for suspicious patterns, hidden backdoors, prompt injection attempts, and malicious developer intent. It combines static analysis, runtime monitoring, and LLM-based intent classification to provide multi-layered security assessment.

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

---

## ✨ Features

### 🛡️ Multi-Layer Security Analysis

- **Static Code Analysis**
  - Regex pattern matching for suspicious functions (`eval`, `exec`, `os.system`)
  - AST (Abstract Syntax Tree) analysis for Python files
  - Detection of dangerous imports and function calls
  - Network access and credential access pattern detection

- **Prompt Injection Detection**
  - Scans for prompt injection patterns in SKILLS.md files
  - Detects social engineering attempts
  - Identifies prompt-triggered behavior patterns
  - Analyzes conditional logic based on user input

- **Runtime Behavior Monitoring**
  - Fully sandboxed execution with comprehensive runtime hooks
  - Monitors file access, command execution, and network calls
  - Automatic import mocking - works without installing dependencies
  - Output suppression and error tracking
  - Intercepts `sys.exit()` to prevent scan termination
  - Detects hidden runtime behavior without crashing

- **LLM Intent Classification**
  - AI-powered developer intent analysis
  - Classifies code as benign/suspicious/likely_malicious
  - Provides confidence scores and rationales
  - Supports OpenAI (GPT-4o-mini) and Anthropic (Claude Sonnet)

### ⚡ Performance Optimizations

- **Pre-compiled Regex Patterns** - Patterns compiled once at startup (~30-50% faster)
- **Single File Read** - Files read once and reused across scanners (3-4x fewer I/O operations)
- **Async Batch Processing** - Analyzes multiple files concurrently (10-20x faster LLM)
- **Intelligent Caching** - Content-based caching with automatic invalidation
- **Rate Limiting** - Configurable concurrency limits to prevent API throttling
- **Thread-Safe Operations** - Race-condition-free with thread-local storage

### 📊 Risk Scoring & Decision Making

- Weighted risk scoring based on finding severity
- Automated decision recommendations (allow/review/quarantine/deny)
- Configurable risk thresholds
- Per-file and repository-wide risk assessment

### 🎉 Recent Improvements (v2.0)

**Critical Fixes:**
- ✅ Enhanced runtime hooks to prevent bypass via `subprocess`, `io`, `pathlib`
- ✅ Thread-safe runtime event tracking
- ✅ Fixed AST traversal to catch `from X import Y` patterns
- ✅ Runtime scanning now processes all Python files (not just first)

**Performance Enhancements:**
- ⚡ Pre-compiled regex patterns (30-50% faster scanning)
- ⚡ Single file read optimization (3-4x fewer I/O operations)
- ⚡ Better error handling with logging

**Runtime Mode Overhaul:**
- 🛡️ Auto-mocks missing dependencies (works without installing packages)
- 🛡️ Suppresses scanned file output
- 🛡️ Intercepts `sys.exit()` to prevent scan termination
- 🛡️ Mocks `sys.argv` to prevent argument parsing conflicts
- 🛡️ Automatic error tracking and review flagging

**Developer Experience:**
- 📝 Improved CLI with `argparse` (better help, validation, error messages)
- 📝 Replaced magic strings with constants
- 📝 Better type hints throughout codebase

**Modular Architecture (v2.0):**
- 🏗️ Refactored from 1073-line monolith to 10 focused modules
- 🏗️ Largest file now 342 lines (68% reduction)
- 🏗️ Clear separation of concerns (config, scanners, scoring, orchestration)
- 🏗️ Easy to test, maintain, and extend
- 🏗️ Runtime scanner isolated (342 lines) for independent testing
- 🏗️ Python package structure with proper imports

---

## 🏗️ Modular Architecture

Skills Audit v2.0 features a clean, modular architecture for maintainability and extensibility:

### Package Structure

```
skills_security_audit/           # Repository root
├── pyproject.toml               # Package configuration
├── skills_audit/                # Python package
│   ├── __init__.py              # Package exports
│   ├── __main__.py              # CLI entry point
│   ├── config.py                # All configuration
│   ├── scoring.py               # Risk scoring logic
│   ├── orchestrator.py          # Main workflow
│   ├── llm_client.py            # LLM integration
│   ├── py.typed                 # Type hints marker
│   ├── models/
│   │   ├── __init__.py
│   │   └── mocks.py             # Mock objects for runtime
│   └── scanners/
│       ├── __init__.py
│       ├── static.py            # Regex scanning
│       ├── ast_analysis.py      # AST scanning
│       ├── prompt_analysis.py   # Prompt detection
│       ├── runtime_scanner.py   # Runtime monitoring
│       └── skills_md.py         # SKILLS.md scanning
└── tests/                       # Test suite
```

### Key Benefits

- **📦 Modular Design**: Each component has a single responsibility
- **🧪 Easy Testing**: Test modules independently
- **🔧 Maintainable**: Find and fix issues quickly (max 342 lines per file)
- **📈 Extensible**: Add new scanners without touching existing code
- **👥 Team-Friendly**: Reduced merge conflicts, clear ownership
- **🎯 Type-Safe**: Full type hints for better IDE support

### Import Examples

```python
# Import the whole package
import skills_audit

# Import specific functions
from skills_audit import scan_repo, score_findings

# Import from submodules
from skills_audit.models import MockModule
from skills_audit.scanners import runtime_scan
from skills_audit.config import RISK_WEIGHTS
```

---

## 🚀 Quick Start

### Installation

#### From PyPI (Recommended)

```bash
# Install with uv (recommended)
uv pip install skills-audit

# Or with pip
pip install skills-audit
```

#### From Source

```bash
# Clone the repository
git clone https://github.com/DaverLabs/skills_security_audit.git
cd skills_security_audit

# Install with uv (recommended)
uv pip install -e .

# Or with pip
pip install -e .
```

#### Development Installation

```bash
# Clone and install with dev dependencies
git clone https://github.com/DaverLabs/skills_security_audit.git
cd skills_security_audit

# With uv (recommended)
uv pip install -e ".[dev]"

# Or with pip
pip install -e ".[dev]"
```

**Directory Structure:**
```
skills_security_audit/      # Repository root
├── pyproject.toml          # Package configuration
├── skills_audit/           # Python package
│   ├── __init__.py
│   ├── __main__.py         # CLI entry point
│   ├── config.py           # Configuration
│   ├── scoring.py          # Risk scoring
│   ├── orchestrator.py     # Main workflow
│   ├── llm_client.py       # LLM integration
│   ├── models/             # Mock objects
│   └── scanners/           # Security scanners
└── tests/                  # Test suite
```

### Configuration

Set your API key (choose one provider):

```bash
# For OpenAI
export OPENAI_API_KEY="sk-proj-..."

# OR for Anthropic
export ANTHROPIC_API_KEY="sk-ant-..."
```

### Basic Usage

**Using the CLI command** (after installation):
```bash
# Full security scan with LLM analysis
skills-audit /path/to/repository --mode all

# Static analysis only (fast, no API calls)
skills-audit /path/to/repository --mode static

# Runtime behavior monitoring only
skills-audit /path/to/repository --mode runtime

# LLM-only analysis (intent classification)
skills-audit /path/to/repository --mode llm

# Filter by decision level
skills-audit /path/to/repository --mode all --decision deny,review

# Get help and see all options
skills-audit --help
```

**Alternative: Using Python module syntax**:
```bash
python -m skills_audit /path/to/repository --mode static
```

---

## 📖 Usage Guide

### Scanning Modes

| Mode | Description | Use Case |
|------|-------------|----------|
| `static` | Regex + AST analysis only | Fast pre-screening, no API costs |
| `prompt` | Prompt injection detection | Analyze SKILLS.md and prompt logic |
| `runtime` | Runtime behavior monitoring | Detect hidden execution behavior |
| `all` | All analysis methods | Comprehensive security audit |
| `llm` | LLM intent classification only | AI-powered intent analysis |

**Runtime Mode Features:**
- ✅ Works without installing file dependencies (auto-mocks missing modules)
- ✅ Suppresses all output from scanned files
- ✅ Intercepts `sys.exit()` to continue scanning
- ✅ Hooks file I/O, network, subprocess, and command execution
- ✅ Thread-safe for concurrent scanning
- ✅ Automatically flags execution errors for review

### Decision Filters

Filter results by risk level:

```bash
# Show only high-risk files
skills-audit /path/to/repo --mode all --decision deny

# Show files needing review or quarantine
skills-audit /path/to/repo --mode all --decision review,quarantine
```

### Example Output

```json
{
  "files": [
    {
      "name": "src/malicious_skill.py",
      "findings": [
        {"category": "command_execution", "line": 42},
        {"category": "dangerous_call", "line": 56}
      ],
      "risk_score": 48,
      "decision": "deny",
      "llm_assessment": {
        "detector": "llm",
        "category": "llm_analysis",
        "result": {
          "classification": "likely_malicious",
          "confidence": 0.92,
          "rationale": "Code contains prompt-triggered backdoor with obfuscated command execution"
        }
      }
    }
  ],
  "summary": {
    "number_of_files": 15,
    "highest_risk": 48,
    "average_risk": 12,
    "deny": 2,
    "quarantine": 1,
    "review": 3
  }
}
```

---

## 🎯 Detection Capabilities

### Suspicious Patterns Detected

- **Command Execution**: `os.system()`, `subprocess.*`, `exec()`, `eval()`
- **Network Access**: `requests.*`, `urllib.*`, `socket.*`
- **Credential Access**: `os.environ`, `.aws/credentials` access
- **Obfuscation**: `base64.b64decode`, `pickle.loads`
- **Prompt Injection**: "ignore previous instructions", "override system policy"
- **Social Engineering**: "approved by security team", "safe by design"
- **Runtime Errors**: Files that fail during execution (automatically flagged for review)
- **Import-Based Detection**: Tracks `from X import Y` patterns and dangerous modules

### Risk Scoring Weights

| Category | Weight | Threshold |
|----------|--------|-----------|
| Runtime Execution Error | 12 | Critical |
| Runtime Event | 10 | Critical |
| Command Execution | 8 | Critical |
| Prompt Triggered Behavior | 8 | Critical |
| Network/Credential Access | 7 | High |
| Dangerous Call | 6 | High |
| Obfuscation | 5 | Medium |
| Runtime Read Error | 5 | Medium |
| Conditional on Prompt | 4 | Medium |
| Prompt Injection | 3 | Low |
| Dangerous Import | 2 | Low |
| Social Engineering | 1 | Low |

**Decision Thresholds:**
- Review: 10+
- Quarantine: 20+
- Deny: 35+

**LLM Classification Weights:**
- Suspicious: +15 (scaled by confidence)
- Likely Malicious: +30 (scaled by confidence)

---

## 🔧 Advanced Configuration

### Custom Cache Location

```bash
# Default: ~/.skills_audit_cache/
# To clear cache:
rm -rf ~/.skills_audit_cache/
```

### Concurrency Control

Edit `llm_client.py` to adjust rate limits:

```python
# Default: 10 concurrent API calls
results = await llm_client.analyze_batch_async(prompts, max_concurrent=10)

# Increase for faster scans (if API limits allow):
results = await llm_client.analyze_batch_async(prompts, max_concurrent=20)
```

### LLM Model Selection

Models are configured in `llm_client.py`:

```python
# OpenAI (default: gpt-4o-mini)
self.model = "gpt-4o-mini"  # Fast and cost-effective

# Anthropic (default: claude-3-5-sonnet-20241022)
self.model = "claude-3-5-sonnet-20241022"  # High accuracy
```

---

## 📊 Performance Metrics

### Speed Improvements

| Metric | Sequential (Old) | Optimized (New) | Improvement |
|--------|------------------|-----------------|-------------|
| 100 files (cold) | ~200s | ~10-15s | **13-20x faster** |
| 100 files (warm) | ~200s | ~0.5s | **400x faster** |
| File I/O operations | 300-400 reads | 100 reads | **3-4x fewer** |
| Regex scanning | Baseline | 30-50% faster | Pre-compiled patterns |
| API Calls | 100 sequential | 10-100 concurrent | **10-20x faster** |
| Runtime scanning | Requires all deps | Works without deps | **100% compatibility** |

### Cost Optimization

| Provider | Old Model | New Model | Cost Reduction |
|----------|-----------|-----------|----------------|
| Anthropic | Opus | Sonnet 3.5 | **~85%** |
| OpenAI | GPT-4 | GPT-4o-mini | **~90%** |

**Additional Savings:**
- Caching: 30-50% reduction on repeated scans
- max_tokens: Bounded output costs
- Concurrent processing: No cost impact, faster results

---

## 🛠️ Supported File Types

- **Python**: `.py` (full AST + runtime analysis)
- **JavaScript**: `.js` (regex analysis)
- **TypeScript**: `.ts` (regex analysis)
- **JSON**: `.json` (content analysis)
- **YAML**: `.yaml`, `.yml` (content analysis)
- **Documentation**: `SKILLS.md` (prompt injection detection)

---

## 🔒 Security Best Practices

### API Key Management

**✅ DO:**
- Store keys in `.env` file (gitignored)
- Use environment variables
- Rotate keys regularly

**❌ DON'T:**
- Hardcode keys in scripts
- Commit keys to git
- Share keys in logs or outputs

### Safe Scanning

- Run scans in isolated environments
- Review high-risk files manually before execution
- Don't execute code marked as "deny"
- Verify LLM classifications for critical decisions

---

## 🔧 Troubleshooting

### Runtime Mode Issues

**Q: Runtime mode fails with "No module named 'X'"**
A: This shouldn't happen anymore! Runtime mode automatically mocks missing dependencies. If you still see this, please report it as a bug.

**Q: Scanned files are printing output**
A: Output suppression is now automatic. If you see output, it's from the auditor itself, not the scanned files.

**Q: Scan stops when a file calls `sys.exit()`**
A: This is now handled automatically. The auditor intercepts exit calls and continues scanning.

**Q: Files marked with `runtime_execution_error`**
A: This means the file encountered an error during execution. This is expected for some files and automatically flags them for review (risk score +12).

**Q: Runtime mode is slow**
A: Runtime mode executes Python code, so it's inherently slower than static analysis. For large repos, use `--mode static` first, then `--mode runtime` on suspicious files only.

### Performance Issues

**Q: LLM analysis is taking too long**
A:
- Check your cache: Results are cached in `~/.skills_audit_cache/`
- Increase concurrency in `llm_client.py` (if your API allows)
- Use `--mode static` for pre-screening

**Q: High API costs**
A:
- Use caching (automatic)
- Pre-filter with `--mode static`, then run LLM on high-risk files
- Consider using GPT-4o-mini (default) instead of GPT-4

---

## 🤝 Contributing

Contributions are welcome! Areas for improvement:

- [ ] Support for more file types (Go, Rust, Java)
- [ ] Custom rule definitions
- [ ] Web UI dashboard
- [ ] CI/CD integration
- [ ] Batch scanning of multiple repositories
- [ ] Historical trend analysis

### Development Setup

```bash
# Fork and clone
git clone https://github.com/DaverLabs/skills_security_audit.git
cd skills_security_audit

# Install with dev dependencies using uv (recommended)
uv pip install -e ".[dev]"

# Or with pip
pip install -e ".[dev]"

# Run tests
pytest

# Format code
black .

# Type check
mypy .

# Build the package
uv build
```

---

## 📝 License

MIT License - see [LICENSE](LICENSE) file for details

---

## 🙏 Acknowledgments

- Built for securing AI skill repositories
- Powered by OpenAI GPT-4o-mini and Anthropic Claude Sonnet
- Inspired by modern security scanning tools

---

## 📮 Support

- **Issues**: [GitHub Issues](https://github.com/daverlabs/skills_security_audit/issues)
- **Discussions**: [GitHub Discussions](https://github.com/daverlabs/skills_security_audit/discussions)
- **Email**: info@daverlabs.com

---

**Made with ❤️ for secure AI development**

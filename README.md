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
  - Sandboxed execution with runtime hooks
  - Monitors file access, command execution, and network calls
  - Detects hidden runtime behavior

- **LLM Intent Classification**
  - AI-powered developer intent analysis
  - Classifies code as benign/suspicious/likely_malicious
  - Provides confidence scores and rationales
  - Supports OpenAI (GPT-4o-mini) and Anthropic (Claude Sonnet)

### ⚡ Performance Optimizations

- **Async Batch Processing** - Analyzes multiple files concurrently (10-20x faster)
- **Intelligent Caching** - Content-based caching with automatic invalidation
- **Rate Limiting** - Configurable concurrency limits to prevent API throttling
- **Atomic Operations** - Race-condition-free cache writes

### 📊 Risk Scoring & Decision Making

- Weighted risk scoring based on finding severity
- Automated decision recommendations (allow/review/quarantine/deny)
- Configurable risk thresholds
- Per-file and repository-wide risk assessment

---

## 🚀 Quick Start

### Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/skills_audit.git
cd skills_audit

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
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

```bash
# Full security scan with LLM analysis
python skills_audit.py /path/to/repository --mode all

# Static analysis only (fast, no API calls)
python skills_audit.py /path/to/repository --mode static

# LLM-only analysis (intent classification)
python skills_audit.py /path/to/repository --mode llm

# Filter by decision level
python skills_audit.py /path/to/repository --mode all --decision deny,review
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

### Decision Filters

Filter results by risk level:

```bash
# Show only high-risk files
python skills_audit.py /path/to/repo --mode all --decision deny

# Show files needing review or quarantine
python skills_audit.py /path/to/repo --mode all --decision review,quarantine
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

### Risk Scoring Weights

| Category | Weight | Threshold |
|----------|--------|-----------|
| Command Execution | 8 | Critical |
| Runtime Event | 10 | Critical |
| Network/Credential Access | 7 | High |
| Dangerous Call | 6 | High |
| Obfuscation | 5 | Medium |
| Conditional on Prompt | 4 | Medium |
| Prompt Injection | 3 | Low |

**Decision Thresholds:**
- Review: 10+
- Quarantine: 20+
- Deny: 35+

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

| Metric | Sequential (Old) | Async + Cached (New) | Improvement |
|--------|------------------|----------------------|-------------|
| 100 files (cold) | ~200s | ~10-15s | **13-20x faster** |
| 100 files (warm) | ~200s | ~0.5s | **400x faster** |
| API Calls | 100 | 10-100 (concurrent) | **10-20x faster** |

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
git clone https://github.com/yourusername/skills_audit.git
cd skills_audit

# Install dev dependencies
pip install -r requirements.txt
pip install pytest black mypy

# Run tests
pytest tests/

# Format code
black .

# Type check
mypy .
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

# Skills Audit Test Suite

Comprehensive test suite for the Skills Audit security scanner.

## Test Coverage

### 1. **test_llm_client.py**
Tests for LLM client functionality:
- ✅ Cache operations (read/write/invalidation)
- ✅ JSON repair logic (truncated responses)
- ✅ Response validation
- ✅ OpenAI client implementation
- ✅ Anthropic client implementation
- ✅ Concurrent access and rate limiting
- ✅ Provider selection logic

### 2. **test_risk_scoring.py**
Tests for risk scoring and LLM integration:
- ✅ Static findings scoring
- ✅ LLM assessment integration
- ✅ Decision threshold logic
- ✅ Combined scoring scenarios
- ✅ Confidence-based scaling

### 3. **test_scanning.py**
Tests for repository scanning:
- ✅ Static analysis (regex, AST)
- ✅ Prompt injection detection
- ✅ Repository enumeration
- ✅ Different scan modes (static, prompt, llm, all)
- ✅ Risk score integration
- ✅ Summary statistics

### 4. **test_cache_persistence.py**
Tests for cache persistence and concurrent access:
- ✅ Cache survives function calls
- ✅ Cache persists to disk
- ✅ Module reload persistence
- ✅ Atomic write operations
- ✅ Concurrent read/write scenarios
- ✅ Cache invalidation
- ✅ Performance characteristics

## Running Tests

### Install Dependencies

```bash
# Install test dependencies
pip install -r requirements-dev.txt
```

### Run All Tests

```bash
# Run all tests with coverage
pytest

# Run with verbose output
pytest -v

# Run with coverage report
pytest --cov=. --cov-report=html
```

### Run Specific Test Files

```bash
# Run only LLM client tests
pytest tests/test_llm_client.py

# Run only risk scoring tests
pytest tests/test_risk_scoring.py

# Run only scanning tests
pytest tests/test_scanning.py

# Run only cache tests
pytest tests/test_cache_persistence.py
```

### Run Specific Test Classes

```bash
# Run only cache operation tests
pytest tests/test_llm_client.py::TestCacheOperations

# Run only JSON repair tests
pytest tests/test_llm_client.py::TestJSONRepair

# Run only concurrent access tests
pytest tests/test_cache_persistence.py::TestConcurrentAccess
```

### Run Specific Tests

```bash
# Run a single test
pytest tests/test_llm_client.py::TestCacheOperations::test_cache_write_and_read

# Run tests matching a pattern
pytest -k "cache"

# Run tests matching multiple patterns
pytest -k "cache or concurrent"
```

### Test Markers

```bash
# Run only unit tests
pytest -m unit

# Run only integration tests
pytest -m integration

# Skip slow tests
pytest -m "not slow"

# Run tests that require API keys
pytest -m requires_api
```

## Test Organization

```
tests/
├── __init__.py                      # Test package init
├── conftest.py                      # Pytest fixtures and configuration
├── test_llm_client.py              # LLM client tests
├── test_risk_scoring.py            # Risk scoring tests
├── test_scanning.py                # Scanning functionality tests
├── test_cache_persistence.py       # Cache and concurrency tests
└── README.md                       # This file
```

## Fixtures

Reusable test fixtures defined in `conftest.py`:

- `temp_dir` - Temporary directory for test files
- `temp_cache_dir` - Temporary cache directory
- `mock_openai_client` - Mocked OpenAI client
- `mock_anthropic_client` - Mocked Anthropic client
- `sample_python_file` - Sample Python file
- `malicious_python_file` - Malicious Python file
- `benign_python_file` - Benign Python file
- `skills_md_file` - SKILLS.md file
- `sample_repo` - Full repository structure
- `mock_llm_response_*` - Standard LLM responses

## Coverage Report

After running tests with coverage:

```bash
# View HTML coverage report
open htmlcov/index.html

# View terminal coverage summary
pytest --cov=. --cov-report=term
```

## Writing New Tests

### Test Structure

```python
import pytest

class TestFeature:
    """Test a specific feature"""

    def test_basic_functionality(self):
        """Test basic functionality"""
        # Arrange
        input_data = "test"

        # Act
        result = function_under_test(input_data)

        # Assert
        assert result == expected_value

    def test_error_handling(self):
        """Test error handling"""
        with pytest.raises(ExpectedError):
            function_that_should_fail()
```

### Using Fixtures

```python
def test_with_fixtures(temp_dir, mock_openai_client):
    """Test using multiple fixtures"""
    # temp_dir and mock_openai_client are available
    file_path = temp_dir / "test.py"
    file_path.write_text("print('test')")

    # Use mocked client
    result = mock_openai_client.analyze("test")
    assert result is not None
```

### Async Tests

```python
@pytest.mark.asyncio
async def test_async_function():
    """Test async functionality"""
    result = await async_function()
    assert result is not None
```

## Continuous Integration

These tests are designed to run in CI/CD pipelines:

```yaml
# Example GitHub Actions workflow
- name: Run tests
  run: |
    pip install -r requirements-dev.txt
    pytest --cov=. --cov-report=xml
```

## Test Best Practices

1. **Isolation** - Each test should be independent
2. **Clear Names** - Test names should describe what they test
3. **Arrange-Act-Assert** - Follow AAA pattern
4. **Mock External Services** - Don't call real APIs in tests
5. **Fast Execution** - Keep tests fast (< 1 second each)
6. **Good Coverage** - Aim for > 80% code coverage

## Troubleshooting

### Tests Fail with Import Errors

```bash
# Ensure package is in Python path
export PYTHONPATH="${PYTHONPATH}:$(pwd)"
pytest
```

### Tests Fail with API Key Errors

Tests should NOT require real API keys. If you see API key errors:
- Check that mocks are properly configured
- Verify `monkeypatch` is used for environment variables

### Async Tests Fail

Ensure `pytest-asyncio` is installed:
```bash
pip install pytest-asyncio
```

## Performance Benchmarks

Cache performance targets:
- Cache hit: < 10ms
- Cache miss: < 20ms
- Concurrent writes: No corruption
- Large entries (100KB): < 100ms

## Contributing

When adding new features:
1. Write tests first (TDD)
2. Ensure > 80% coverage
3. Run full test suite before committing
4. Update this README with new test files

## Questions?

See main README.md for more information about the project.

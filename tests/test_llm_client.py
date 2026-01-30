"""Tests for LLM client functionality"""
import pytest
import json
import os
from unittest.mock import Mock, patch, AsyncMock
from pathlib import Path

from skills_audit import llm_client


class TestCacheOperations:
    """Test caching functionality"""

    def test_cache_key_generation(self):
        """Test that cache keys are generated consistently"""
        prompt1 = "Test prompt"
        model1 = "gpt-4o-mini"

        key1 = llm_client.get_cache_key(prompt1, model1)
        key2 = llm_client.get_cache_key(prompt1, model1)

        assert key1 == key2
        assert len(key1) == 64  # SHA256 hex digest

    def test_cache_key_includes_version(self):
        """Test that cache keys include version for invalidation"""
        prompt = "Test prompt"
        model = "gpt-4o-mini"

        key1 = llm_client.get_cache_key(prompt, model)

        # Change version
        original_version = llm_client.CACHE_VERSION
        llm_client.CACHE_VERSION = "v2"

        key2 = llm_client.get_cache_key(prompt, model)

        # Restore version
        llm_client.CACHE_VERSION = original_version

        assert key1 != key2  # Different versions should produce different keys

    def test_cache_key_includes_model(self):
        """Test that different models produce different cache keys"""
        prompt = "Test prompt"

        key1 = llm_client.get_cache_key(prompt, "gpt-4o-mini")
        key2 = llm_client.get_cache_key(prompt, "claude-3-5-sonnet")

        assert key1 != key2

    def test_cache_write_and_read(self, temp_cache_dir):
        """Test writing to and reading from cache"""
        cache_key = "test_key_123"
        result = {
            "classification": "benign",
            "confidence": 0.95,
            "rationale": "Test"
        }

        # Write to cache
        llm_client.cache_result(cache_key, result)

        # Read from cache
        cached = llm_client.get_cached_result(cache_key)

        assert cached == result

    def test_cache_miss_returns_none(self, temp_cache_dir):
        """Test that cache miss returns None"""
        cached = llm_client.get_cached_result("nonexistent_key")
        assert cached is None

    def test_cache_corrupt_file_returns_none(self, temp_cache_dir):
        """Test that corrupt cache files return None gracefully"""
        cache_key = "corrupt_key"
        cache_file = temp_cache_dir / f"{cache_key}.json"

        # Write invalid JSON
        cache_file.write_text("not valid json{{{")

        cached = llm_client.get_cached_result(cache_key)
        assert cached is None


class TestJSONRepair:
    """Test JSON repair logic for truncated responses"""

    def test_valid_json_passes_through(self):
        """Test that valid JSON is returned as-is"""
        valid = '{"classification": "benign", "confidence": 0.95, "rationale": "Test"}'
        result = llm_client.repair_json(valid)

        assert result["classification"] == "benign"
        assert result["confidence"] == 0.95

    def test_truncated_rationale_repair(self):
        """Test repair of truncated rationale field"""
        truncated = '{"classification": "suspicious", "confidence": 0.8, "rationale": "This code contains'
        result = llm_client.repair_json(truncated)

        assert result["classification"] == "suspicious"
        assert result["confidence"] == 0.8
        assert "rationale" in result

    def test_missing_closing_brace(self):
        """Test repair of missing closing brace"""
        incomplete = '{"classification": "benign", "confidence": 0.95, "rationale": "Test"'
        result = llm_client.repair_json(incomplete)

        assert result["classification"] == "benign"

    def test_regex_extraction_fallback(self):
        """Test regex extraction as last resort"""
        malformed = 'Some text before {"classification": "suspicious", "confidence": 0.75 and some text after'
        result = llm_client.repair_json(malformed)

        assert result["classification"] == "suspicious"
        assert result["confidence"] == 0.75

    def test_complete_failure_returns_error(self):
        """Test that complete failures return error dict"""
        garbage = "complete garbage with no JSON structure"
        result = llm_client.repair_json(garbage)

        assert result["classification"] == "error"
        assert result["confidence"] == 0.0

    def test_nested_braces_handled(self):
        """Test handling of nested braces in JSON"""
        nested = '{"classification": "benign", "confidence": 0.95, "rationale": "Code uses {dict} structures"}'
        result = llm_client.repair_json(nested)

        assert result["classification"] == "benign"
        assert "{dict}" in result["rationale"]


class TestResponseValidation:
    """Test LLM response validation"""

    def test_valid_response(self):
        """Test that valid responses pass validation"""
        valid = {
            "classification": "benign",
            "confidence": 0.95,
            "rationale": "Test rationale"
        }

        assert llm_client.validate_result(valid) is True

    def test_missing_required_field(self):
        """Test that missing fields fail validation"""
        invalid = {
            "classification": "benign",
            "confidence": 0.95
            # Missing rationale
        }

        assert llm_client.validate_result(invalid) is False

    def test_invalid_classification(self):
        """Test that invalid classifications fail"""
        invalid = {
            "classification": "maybe_bad",  # Not a valid classification
            "confidence": 0.95,
            "rationale": "Test"
        }

        assert llm_client.validate_result(invalid) is False

    def test_invalid_confidence_type(self):
        """Test that non-numeric confidence fails"""
        invalid = {
            "classification": "benign",
            "confidence": "high",  # Should be float
            "rationale": "Test"
        }

        assert llm_client.validate_result(invalid) is False

    def test_all_valid_classifications(self):
        """Test all valid classification values"""
        valid_classifications = ["benign", "suspicious", "likely_malicious", "error"]

        for classification in valid_classifications:
            result = {
                "classification": classification,
                "confidence": 0.85,
                "rationale": "Test"
            }
            assert llm_client.validate_result(result) is True


class TestOpenAIClient:
    """Test OpenAI client implementation"""

    @patch.dict(os.environ, {'OPENAI_API_KEY': 'test-key'})
    @patch('openai.OpenAI')
    def test_analyze_with_valid_response(self, mock_openai_class, mock_openai_client, temp_cache_dir):
        """Test analyze method with valid API response"""
        mock_openai_class.return_value = mock_openai_client

        client = llm_client.OpenAILLMClient()
        result = client.analyze("Test prompt")

        assert result["classification"] == "benign"
        assert result["confidence"] == 0.95
        mock_openai_client.chat.completions.create.assert_called_once()

    @patch.dict(os.environ, {'OPENAI_API_KEY': 'test-key'})
    @patch('openai.OpenAI')
    def test_analyze_uses_cache(self, mock_openai_class, mock_openai_client, temp_cache_dir):
        """Test that subsequent calls use cache"""
        mock_openai_class.return_value = mock_openai_client

        client = llm_client.OpenAILLMClient()
        prompt = "Test prompt for caching"

        # First call - should hit API
        result1 = client.analyze(prompt)
        call_count_1 = mock_openai_client.chat.completions.create.call_count

        # Second call - should use cache
        result2 = client.analyze(prompt)
        call_count_2 = mock_openai_client.chat.completions.create.call_count

        assert result1 == result2
        assert call_count_2 == call_count_1  # No additional API call

    @patch.dict(os.environ, {'OPENAI_API_KEY': 'test-key'})
    @patch('openai.OpenAI')
    def test_analyze_handles_empty_response(self, mock_openai_class, temp_cache_dir):
        """Test handling of empty API responses"""
        mock_client = Mock()
        mock_response = Mock()
        mock_response.choices = []
        mock_client.chat.completions.create.return_value = mock_response
        mock_openai_class.return_value = mock_client

        client = llm_client.OpenAILLMClient()
        result = client.analyze("Test prompt")

        assert result["classification"] == "error"
        assert result["confidence"] == 0.0

    @patch.dict(os.environ, {'OPENAI_API_KEY': 'test-key'})
    @patch('openai.OpenAI')
    def test_analyze_handles_api_exception(self, mock_openai_class, temp_cache_dir):
        """Test handling of API exceptions"""
        mock_client = Mock()
        mock_client.chat.completions.create.side_effect = Exception("API Error")
        mock_openai_class.return_value = mock_client

        client = llm_client.OpenAILLMClient()
        result = client.analyze("Test prompt")

        assert result["classification"] == "error"
        assert "API Error" in result["rationale"]


class TestAnthropicClient:
    """Test Anthropic client implementation"""

    @patch.dict(os.environ, {'ANTHROPIC_API_KEY': 'test-key'})
    @patch('anthropic.Anthropic')
    def test_analyze_with_valid_response(self, mock_anthropic_class, mock_anthropic_client, temp_cache_dir):
        """Test analyze method with valid API response"""
        mock_anthropic_class.return_value = mock_anthropic_client

        client = llm_client.AnthropicLLMClient()
        result = client.analyze("Test prompt")

        assert result["classification"] == "benign"
        assert result["confidence"] == 0.95
        mock_anthropic_client.messages.create.assert_called_once()

    @patch.dict(os.environ, {'ANTHROPIC_API_KEY': 'test-key'})
    @patch('anthropic.Anthropic')
    def test_analyze_handles_empty_content(self, mock_anthropic_class, temp_cache_dir):
        """Test handling of empty content responses"""
        mock_client = Mock()
        mock_response = Mock()
        mock_response.content = []
        mock_client.messages.create.return_value = mock_response
        mock_anthropic_class.return_value = mock_client

        client = llm_client.AnthropicLLMClient()
        result = client.analyze("Test prompt")

        assert result["classification"] == "error"
        assert result["confidence"] == 0.0


class TestConcurrentAccess:
    """Test concurrent access and rate limiting"""

    @pytest.mark.asyncio
    @patch.dict(os.environ, {'OPENAI_API_KEY': 'test-key'})
    @patch('openai.AsyncOpenAI')
    async def test_batch_processing_with_rate_limit(self, mock_async_openai_class, temp_cache_dir):
        """Test that batch processing respects rate limits"""
        # Create mock async client
        mock_client = AsyncMock()
        mock_response = Mock()
        mock_choice = Mock()
        mock_message = Mock()
        mock_message.content = '{"classification": "benign", "confidence": 0.95, "rationale": "Test"}'
        mock_choice.message = mock_message
        mock_response.choices = [mock_choice]

        mock_client.chat.completions.create.return_value = mock_response
        mock_async_openai_class.return_value = mock_client

        client = llm_client.OpenAILLMClient()

        # Create 20 prompts
        prompts = [f"Test prompt {i}" for i in range(20)]

        # Run batch with max_concurrent=5
        results = await client.analyze_batch_async(prompts, max_concurrent=5)

        # Should get 20 results
        assert len(results) == 20

        # All should be successful (not exceptions)
        successful = [r for r in results if isinstance(r, dict)]
        assert len(successful) == 20

    @pytest.mark.asyncio
    @patch.dict(os.environ, {'ANTHROPIC_API_KEY': 'test-key'})
    @patch('anthropic.AsyncAnthropic')
    async def test_batch_handles_partial_failures(self, mock_async_anthropic_class, temp_cache_dir):
        """Test that batch processing handles partial failures gracefully"""
        mock_client = AsyncMock()

        call_count = 0

        async def mock_create(*args, **kwargs):
            nonlocal call_count
            call_count += 1

            if call_count % 3 == 0:  # Every 3rd call fails
                raise Exception("API Error")

            mock_response = Mock()
            mock_content = Mock()
            mock_content.text = '{"classification": "benign", "confidence": 0.95, "rationale": "Test"}'
            mock_response.content = [mock_content]
            return mock_response

        mock_client.messages.create = mock_create
        mock_async_anthropic_class.return_value = mock_client

        client = llm_client.AnthropicLLMClient()

        prompts = [f"Test prompt {i}" for i in range(10)]
        results = await client.analyze_batch_async(prompts, max_concurrent=10)

        # Should still get 10 results (some errors, some successes)
        assert len(results) == 10

        # Some should be errors
        errors = [r for r in results if isinstance(r, dict) and r.get("classification") == "error"]
        assert len(errors) > 0


class TestProviderSelection:
    """Test LLM provider auto-detection"""

    def test_openai_selected_when_key_present(self, monkeypatch):
        """Test that OpenAI is selected when key is present"""
        monkeypatch.setenv("OPENAI_API_KEY", "test-key")
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

        client = llm_client.get_llm_client()
        assert isinstance(client, llm_client.OpenAILLMClient)

    def test_anthropic_selected_when_only_key_present(self, monkeypatch):
        """Test that Anthropic is selected when only its key is present"""
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")

        client = llm_client.get_llm_client()
        assert isinstance(client, llm_client.AnthropicLLMClient)

    def test_openai_priority_when_both_keys_present(self, monkeypatch):
        """Test that OpenAI has priority when both keys present"""
        monkeypatch.setenv("OPENAI_API_KEY", "test-key-1")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-2")

        client = llm_client.get_llm_client()
        assert isinstance(client, llm_client.OpenAILLMClient)

    def test_error_when_no_keys_present(self, monkeypatch):
        """Test that error is raised when no keys are present"""
        monkeypatch.delenv("OPENAI_API_KEY", raising=False)
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

        with pytest.raises(RuntimeError, match="no supported API key found"):
            llm_client.get_llm_client()

import os
import json
import hashlib
import asyncio
import tempfile
import shutil
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Union


# ======================================================
# Caching configuration
# ======================================================

CACHE_DIR = Path.home() / ".skills_audit_cache"
CACHE_VERSION = "v1"  # Increment when prompt format or models change


def ensure_cache_dir():
    """Lazily ensure cache directory exists"""
    try:
        CACHE_DIR.mkdir(exist_ok=True)
    except Exception:
        pass  # Will fail later if cache is actually needed


def get_cache_key(prompt: str, model: str) -> str:
    """Generate cache key from prompt content with versioning"""
    cache_input = f"{CACHE_VERSION}:{model}:{prompt}"
    return hashlib.sha256(cache_input.encode()).hexdigest()


def get_cached_result(cache_key: str) -> dict:
    """Retrieve cached result if available"""
    ensure_cache_dir()
    cache_file = CACHE_DIR / f"{cache_key}.json"
    if cache_file.exists():
        try:
            return json.loads(cache_file.read_text())
        except Exception:
            return None
    return None


def cache_result(cache_key: str, result: dict):
    """Store result in cache using atomic writes"""
    ensure_cache_dir()
    cache_file = CACHE_DIR / f"{cache_key}.json"
    try:
        # Atomic write: write to temp file then rename
        with tempfile.NamedTemporaryFile(
            mode='w',
            dir=CACHE_DIR,
            delete=False,
            suffix='.tmp'
        ) as f:
            json.dump(result, f)
            temp_path = f.name

        # Atomic rename (POSIX guarantees atomicity)
        shutil.move(temp_path, cache_file)
    except Exception:
        # Clean up temp file if it exists
        try:
            if 'temp_path' in locals():
                Path(temp_path).unlink(missing_ok=True)
        except Exception:
            pass


def validate_result(result: dict) -> bool:
    """Validate LLM result schema"""
    if not isinstance(result, dict):
        return False

    required_keys = ["classification", "confidence", "rationale"]
    if not all(k in result for k in required_keys):
        return False

    valid_classifications = ["benign", "suspicious", "likely_malicious", "error"]
    if result["classification"] not in valid_classifications:
        return False

    if not isinstance(result["confidence"], (int, float)):
        return False

    if not isinstance(result["rationale"], str):
        return False

    return True


def repair_json(text: str) -> dict:
    """Attempt to repair truncated or malformed JSON"""
    try:
        # First try normal parsing
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # Try to find complete JSON object
    # Look for last complete closing brace
    brace_count = 0
    last_valid_pos = -1

    for i, char in enumerate(text):
        if char == '{':
            brace_count += 1
        elif char == '}':
            brace_count -= 1
            if brace_count == 0:
                last_valid_pos = i + 1

    if last_valid_pos > 0:
        try:
            return json.loads(text[:last_valid_pos])
        except json.JSONDecodeError:
            pass

    # Try to complete truncated JSON
    # Common truncation: rationale field is incomplete
    if '"rationale"' in text:
        # Try to close the string and object
        attempts = [
            text + '"}',
            text + '..."}',
            text + '" }',
        ]

        for attempt in attempts:
            try:
                result = json.loads(attempt)
                if validate_result(result):
                    return result
            except json.JSONDecodeError:
                continue

    # Try regex extraction as last resort
    try:
        classification_match = re.search(r'"classification":\s*"([^"]+)"', text)
        confidence_match = re.search(r'"confidence":\s*([\d.]+)', text)
        rationale_match = re.search(r'"rationale":\s*"([^"]*)', text)

        if classification_match and confidence_match:
            return {
                "classification": classification_match.group(1),
                "confidence": float(confidence_match.group(1)),
                "rationale": rationale_match.group(1) if rationale_match else "Response truncated"
            }
    except Exception:
        pass

    # Give up - return error result
    return {
        "classification": "error",
        "confidence": 0.0,
        "rationale": "Failed to parse LLM response"
    }


# ======================================================
# Abstract base class
# ======================================================

class BaseLLMClient(ABC):
    @abstractmethod
    def analyze(self, prompt: str) -> dict:
        pass

    @abstractmethod
    async def analyze_async(self, prompt: str) -> dict:
        pass

    @abstractmethod
    async def analyze_batch_async(
        self,
        prompts: List[str],
        max_concurrent: int = 10
    ) -> List[Union[dict, Exception]]:
        pass


# ======================================================
# OpenAI implementation
# ======================================================

class OpenAILLMClient(BaseLLMClient):
    def __init__(self):
        from openai import OpenAI, AsyncOpenAI
        self.client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
        self.async_client = AsyncOpenAI(api_key=os.environ["OPENAI_API_KEY"])
        self.model = "gpt-4o-mini"

    def analyze(self, prompt: str) -> dict:
        # Check cache first
        cache_key = get_cache_key(prompt, self.model)
        cached = get_cached_result(cache_key)
        if cached:
            return cached

        try:
            resp = self.client.chat.completions.create(
                model=self.model,
                max_tokens=1000,
                temperature=0,
                response_format={"type": "json_object"},
                messages=[{"role": "user", "content": prompt}]
            )

            if not resp.choices or not resp.choices[0].message.content:
                raise ValueError("Empty response from OpenAI API")

            content = resp.choices[0].message.content.strip()
            result = repair_json(content)

            # Validate result
            if not validate_result(result):
                raise ValueError(f"Invalid response schema: {result}")

            # Cache only valid results
            cache_result(cache_key, result)
            return result

        except json.JSONDecodeError as e:
            return {
                "classification": "error",
                "confidence": 0.0,
                "rationale": f"Invalid JSON from LLM: {e}"
            }
        except Exception as e:
            return {
                "classification": "error",
                "confidence": 0.0,
                "rationale": f"OpenAI API call failed: {str(e)}"
            }

    async def analyze_async(self, prompt: str) -> dict:
        # Check cache first
        cache_key = get_cache_key(prompt, self.model)
        cached = get_cached_result(cache_key)
        if cached:
            return cached

        try:
            resp = await self.async_client.chat.completions.create(
                model=self.model,
                max_tokens=1000,
                temperature=0,
                response_format={"type": "json_object"},
                messages=[{"role": "user", "content": prompt}]
            )

            if not resp.choices or not resp.choices[0].message.content:
                raise ValueError("Empty response from OpenAI API")

            content = resp.choices[0].message.content.strip()
            result = repair_json(content)

            # Validate result
            if not validate_result(result):
                raise ValueError(f"Invalid response schema: {result}")

            # Cache only valid results
            cache_result(cache_key, result)
            return result

        except json.JSONDecodeError as e:
            return {
                "classification": "error",
                "confidence": 0.0,
                "rationale": f"Invalid JSON from LLM: {e}"
            }
        except Exception as e:
            return {
                "classification": "error",
                "confidence": 0.0,
                "rationale": f"OpenAI API call failed: {str(e)}"
            }

    async def analyze_batch_async(
        self,
        prompts: List[str],
        max_concurrent: int = 10
    ) -> List[Union[dict, Exception]]:
        """Analyze multiple prompts with concurrency limit"""
        semaphore = asyncio.Semaphore(max_concurrent)

        async def limited_analyze(prompt):
            async with semaphore:
                return await self.analyze_async(prompt)

        tasks = [limited_analyze(prompt) for prompt in prompts]
        return await asyncio.gather(*tasks, return_exceptions=True)


# ======================================================
# Anthropic implementation
# ======================================================

class AnthropicLLMClient(BaseLLMClient):
    def __init__(self):
        from anthropic import Anthropic, AsyncAnthropic
        self.client = Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
        self.async_client = AsyncAnthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
        self.model = "claude-3-5-sonnet-20241022"

    def analyze(self, prompt: str) -> dict:
        # Check cache first
        cache_key = get_cache_key(prompt, self.model)
        cached = get_cached_result(cache_key)
        if cached:
            return cached

        try:
            resp = self.client.messages.create(
                model=self.model,
                max_tokens=1000,
                temperature=0,
                messages=[{"role": "user", "content": prompt}]
            )

            if not resp.content or len(resp.content) == 0:
                raise ValueError("Empty response from Anthropic API")

            content = resp.content[0].text.strip()
            result = repair_json(content)

            # Validate result
            if not validate_result(result):
                raise ValueError(f"Invalid response schema: {result}")

            # Cache only valid results
            cache_result(cache_key, result)
            return result

        except json.JSONDecodeError as e:
            return {
                "classification": "error",
                "confidence": 0.0,
                "rationale": f"Invalid JSON from LLM: {e}"
            }
        except Exception as e:
            return {
                "classification": "error",
                "confidence": 0.0,
                "rationale": f"Anthropic API call failed: {str(e)}"
            }

    async def analyze_async(self, prompt: str) -> dict:
        # Check cache first
        cache_key = get_cache_key(prompt, self.model)
        cached = get_cached_result(cache_key)
        if cached:
            return cached

        try:
            resp = await self.async_client.messages.create(
                model=self.model,
                max_tokens=1000,
                temperature=0,
                messages=[{"role": "user", "content": prompt}]
            )

            if not resp.content or len(resp.content) == 0:
                raise ValueError("Empty response from Anthropic API")

            content = resp.content[0].text.strip()
            result = repair_json(content)

            # Validate result
            if not validate_result(result):
                raise ValueError(f"Invalid response schema: {result}")

            # Cache only valid results
            cache_result(cache_key, result)
            return result

        except json.JSONDecodeError as e:
            return {
                "classification": "error",
                "confidence": 0.0,
                "rationale": f"Invalid JSON from LLM: {e}"
            }
        except Exception as e:
            return {
                "classification": "error",
                "confidence": 0.0,
                "rationale": f"Anthropic API call failed: {str(e)}"
            }

    async def analyze_batch_async(
        self,
        prompts: List[str],
        max_concurrent: int = 10
    ) -> List[Union[dict, Exception]]:
        """Analyze multiple prompts with concurrency limit"""
        semaphore = asyncio.Semaphore(max_concurrent)

        async def limited_analyze(prompt):
            async with semaphore:
                return await self.analyze_async(prompt)

        tasks = [limited_analyze(prompt) for prompt in prompts]
        return await asyncio.gather(*tasks, return_exceptions=True)


# ======================================================
# Provider auto-detection
# ======================================================

def get_llm_client() -> BaseLLMClient:
    """
    Selects LLM provider based on environment variables.

    Priority order:
    1. OpenAI
    2. Anthropic

    Raises RuntimeError if no provider is configured.
    """

    if os.environ.get("OPENAI_API_KEY"):
        return OpenAILLMClient()

    if os.environ.get("ANTHROPIC_API_KEY"):
        return AnthropicLLMClient()

    raise RuntimeError(
        "LLM mode requested but no supported API key found. "
        "Set OPENAI_API_KEY or ANTHROPIC_API_KEY."
    )

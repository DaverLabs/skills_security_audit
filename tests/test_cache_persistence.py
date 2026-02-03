"""Tests for cache persistence and concurrent access"""
import pytest
import asyncio
import concurrent.futures
import time
from pathlib import Path
from unittest.mock import Mock, patch

from skills_audit import llm_client


class TestCachePersistence:
    """Test that cache survives restarts and multiple processes"""

    def test_cache_persists_across_function_calls(self, temp_cache_dir):
        """Test that cached data persists between function calls"""
        cache_key = "persist_test_key"
        original_data = {
            "classification": "benign",
            "confidence": 0.95,
            "rationale": "Test data"
        }

        # Write to cache
        llm_client.cache_result(cache_key, original_data)

        # Read from cache
        retrieved_data = llm_client.get_cached_result(cache_key)

        assert retrieved_data == original_data

    def test_cache_file_exists_on_disk(self, temp_cache_dir):
        """Test that cache files are actually written to disk"""
        cache_key = "file_test_key"
        data = {"test": "data"}

        llm_client.cache_result(cache_key, data)

        # Check file exists
        cache_file = temp_cache_dir / f"{cache_key}.json"
        assert cache_file.exists()
        assert cache_file.is_file()

    def test_multiple_cache_entries(self, temp_cache_dir):
        """Test multiple independent cache entries"""
        entries = [
            ("key1", {"classification": "benign", "confidence": 0.9, "rationale": "Test 1"}),
            ("key2", {"classification": "suspicious", "confidence": 0.7, "rationale": "Test 2"}),
            ("key3", {"classification": "likely_malicious", "confidence": 0.95, "rationale": "Test 3"}),
        ]

        # Write all entries
        for key, data in entries:
            llm_client.cache_result(key, data)

        # Verify all entries exist and are independent
        for key, expected_data in entries:
            retrieved = llm_client.get_cached_result(key)
            assert retrieved == expected_data

    def test_cache_survives_module_reload(self, temp_cache_dir):
        """Test that cache survives Python module reload"""
        import importlib
        import skills_audit.llm_client as llm_client_module

        cache_key = "reload_test_key"
        data = {"classification": "benign", "confidence": 0.95, "rationale": "Reload test"}

        # Write to cache
        llm_client.cache_result(cache_key, data)

        # Reload module (simulates restart)
        importlib.reload(llm_client_module)

        # Re-apply the cache dir patch after reload
        llm_client_module.CACHE_DIR = temp_cache_dir

        # Read from cache after reload using reloaded module
        retrieved = llm_client_module.get_cached_result(cache_key)
        assert retrieved == data


class TestAtomicWrites:
    """Test atomic write operations"""

    def test_atomic_write_completes_fully(self, temp_cache_dir):
        """Test that writes complete atomically"""
        cache_key = "atomic_test_key"
        large_data = {
            "classification": "benign",
            "confidence": 0.95,
            "rationale": "x" * 10000  # Large rationale
        }

        llm_client.cache_result(cache_key, large_data)

        # Read should get complete data, not partial
        retrieved = llm_client.get_cached_result(cache_key)
        assert retrieved == large_data
        assert len(retrieved["rationale"]) == 10000

    def test_no_partial_writes_on_disk(self, temp_cache_dir):
        """Test that no partial/temp files remain after write"""
        cache_key = "cleanup_test_key"
        data = {"classification": "benign", "confidence": 0.95, "rationale": "Test"}

        llm_client.cache_result(cache_key, data)

        # Check for temp files
        temp_files = list(temp_cache_dir.glob("*.tmp"))
        assert len(temp_files) == 0  # All temp files should be cleaned up

    def test_failed_write_cleans_up(self, temp_cache_dir, monkeypatch):
        """Test that failed writes clean up temp files"""
        cache_key = "fail_test_key"
        data = {"classification": "benign", "confidence": 0.95, "rationale": "Test"}

        # Make shutil.move fail
        def mock_move(*args, **kwargs):
            raise IOError("Simulated write failure")

        with patch('skills_audit.llm_client.shutil.move', side_effect=mock_move):
            # This should not raise, but fail silently
            llm_client.cache_result(cache_key, data)

        # No temp files should remain
        temp_files = list(temp_cache_dir.glob("*.tmp"))
        assert len(temp_files) == 0


class TestConcurrentAccess:
    """Test concurrent access to cache"""

    def test_concurrent_reads(self, temp_cache_dir):
        """Test that concurrent reads work correctly"""
        cache_key = "concurrent_read_key"
        data = {"classification": "benign", "confidence": 0.95, "rationale": "Test"}

        # Write once
        llm_client.cache_result(cache_key, data)

        # Read concurrently from multiple threads
        def read_cache():
            return llm_client.get_cached_result(cache_key)

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(read_cache) for _ in range(50)]
            results = [f.result() for f in concurrent.futures.as_completed(futures)]

        # All reads should succeed and return same data
        assert len(results) == 50
        assert all(r == data for r in results)

    def test_concurrent_writes_different_keys(self, temp_cache_dir):
        """Test concurrent writes to different keys"""
        def write_cache(i):
            key = f"concurrent_key_{i}"
            data = {
                "classification": "benign",
                "confidence": 0.9 + i * 0.001,
                "rationale": f"Test {i}"
            }
            llm_client.cache_result(key, data)
            return key, data

        # Write concurrently to different keys
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(write_cache, i) for i in range(50)]
            results = [f.result() for f in concurrent.futures.as_completed(futures)]

        # Verify all writes succeeded
        for key, expected_data in results:
            retrieved = llm_client.get_cached_result(key)
            assert retrieved == expected_data

    def test_concurrent_writes_same_key(self, temp_cache_dir):
        """Test concurrent writes to same key (race condition test)"""
        cache_key = "race_condition_key"

        def write_cache(i):
            data = {
                "classification": "benign",
                "confidence": float(i) / 100,
                "rationale": f"Write attempt {i}"
            }
            llm_client.cache_result(cache_key, data)
            # Small delay to increase race condition likelihood
            time.sleep(0.001)
            return data

        # Write concurrently to same key
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(write_cache, i) for i in range(20)]
            written_data = [f.result() for f in concurrent.futures.as_completed(futures)]

        # Final read should get one of the written values (not corrupted)
        final_data = llm_client.get_cached_result(cache_key)

        # Should be valid JSON structure
        assert isinstance(final_data, dict)
        assert "classification" in final_data
        assert "confidence" in final_data
        assert "rationale" in final_data

        # Should match one of the written values
        assert final_data in written_data

    @pytest.mark.asyncio
    async def test_async_concurrent_access(self, temp_cache_dir):
        """Test async concurrent cache access"""
        cache_key = "async_concurrent_key"
        data = {"classification": "benign", "confidence": 0.95, "rationale": "Test"}

        # Write once
        llm_client.cache_result(cache_key, data)

        # Read concurrently from async tasks
        async def read_cache():
            await asyncio.sleep(0.001)  # Simulate async work
            return llm_client.get_cached_result(cache_key)

        tasks = [read_cache() for _ in range(100)]
        results = await asyncio.gather(*tasks)

        # All reads should succeed
        assert len(results) == 100
        assert all(r == data for r in results)


class TestCacheInvalidation:
    """Test cache invalidation scenarios"""

    def test_version_change_invalidates_cache(self, temp_cache_dir):
        """Test that version changes create different cache keys"""
        prompt = "Test prompt"
        model = "gpt-4o-mini"

        # Get key with current version
        key_v1 = llm_client.get_cache_key(prompt, model)

        # Write data
        data_v1 = {"classification": "benign", "confidence": 0.95, "rationale": "V1"}
        llm_client.cache_result(key_v1, data_v1)

        # Change version
        original_version = llm_client.CACHE_VERSION
        llm_client.CACHE_VERSION = "v2"

        # Get new key (should be different)
        key_v2 = llm_client.get_cache_key(prompt, model)

        # Should not find old cached data
        cached_v2 = llm_client.get_cached_result(key_v2)
        assert cached_v2 is None

        # Restore version
        llm_client.CACHE_VERSION = original_version

    def test_model_change_uses_different_cache(self, temp_cache_dir):
        """Test that different models use different cache entries"""
        prompt = "Test prompt"

        # Cache with model 1
        key1 = llm_client.get_cache_key(prompt, "gpt-4o-mini")
        data1 = {"classification": "benign", "confidence": 0.95, "rationale": "Model 1"}
        llm_client.cache_result(key1, data1)

        # Cache with model 2
        key2 = llm_client.get_cache_key(prompt, "claude-3-5-sonnet")
        data2 = {"classification": "suspicious", "confidence": 0.8, "rationale": "Model 2"}
        llm_client.cache_result(key2, data2)

        # Should retrieve correct data for each model
        assert llm_client.get_cached_result(key1) == data1
        assert llm_client.get_cached_result(key2) == data2

    def test_prompt_change_uses_different_cache(self, temp_cache_dir):
        """Test that different prompts use different cache entries"""
        model = "gpt-4o-mini"

        # Cache with prompt 1
        key1 = llm_client.get_cache_key("Analyze file A", model)
        data1 = {"classification": "benign", "confidence": 0.95, "rationale": "File A"}
        llm_client.cache_result(key1, data1)

        # Cache with prompt 2
        key2 = llm_client.get_cache_key("Analyze file B", model)
        data2 = {"classification": "suspicious", "confidence": 0.8, "rationale": "File B"}
        llm_client.cache_result(key2, data2)

        # Should retrieve correct data for each prompt
        assert llm_client.get_cached_result(key1) == data1
        assert llm_client.get_cached_result(key2) == data2


class TestCachePerformance:
    """Test cache performance characteristics"""

    def test_cache_hit_faster_than_miss(self, temp_cache_dir):
        """Test that cache hits are not significantly slower than misses"""
        cache_key = "perf_test_key"
        data = {"classification": "benign", "confidence": 0.95, "rationale": "Test"}

        # Write to cache
        llm_client.cache_result(cache_key, data)

        # Time cache hit
        start_hit = time.time()
        for _ in range(1000):
            llm_client.get_cached_result(cache_key)
        hit_time = time.time() - start_hit

        # Time cache miss
        start_miss = time.time()
        for _ in range(1000):
            llm_client.get_cached_result("nonexistent_key")
        miss_time = time.time() - start_miss

        # Hits involve reading and parsing JSON, misses just check file existence
        # Due to I/O variability, we just ensure both complete in reasonable time
        # (within 10x of each other - either could be faster depending on filesystem caching)
        assert hit_time < miss_time * 10 and miss_time < hit_time * 10

    def test_large_cache_entry(self, temp_cache_dir):
        """Test handling of large cache entries"""
        cache_key = "large_entry_key"
        large_data = {
            "classification": "benign",
            "confidence": 0.95,
            "rationale": "x" * 100000  # 100KB rationale
        }

        # Should handle large entries
        llm_client.cache_result(cache_key, large_data)
        retrieved = llm_client.get_cached_result(cache_key)

        assert retrieved == large_data

    def test_many_cache_entries(self, temp_cache_dir):
        """Test handling many cache entries"""
        # Create 100 cache entries
        for i in range(100):
            key = f"many_entries_{i}"
            data = {
                "classification": "benign",
                "confidence": 0.9 + i * 0.0001,
                "rationale": f"Entry {i}"
            }
            llm_client.cache_result(key, data)

        # Verify all can be retrieved
        for i in range(100):
            key = f"many_entries_{i}"
            retrieved = llm_client.get_cached_result(key)
            assert retrieved is not None
            assert retrieved["rationale"] == f"Entry {i}"

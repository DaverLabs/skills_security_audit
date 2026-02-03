"""
Runtime behavior monitoring and sandboxed execution.

This module provides comprehensive runtime analysis by executing code in a
sandboxed environment with hooks for file I/O, network access, command execution,
and module imports.
"""

import builtins
import os
import socket
import subprocess
import io
import sys
import threading
from pathlib import Path
from typing import Tuple, List, Dict, Any, Optional

from ..config import LINE_RUNTIME
from ..models.mocks import MockExit, MockModule, MockFile, MockSocket


# ======================================================
# Thread-local storage for runtime events
# ======================================================

_runtime_local = threading.local()


def _get_runtime_events() -> List[str]:
    """Get thread-local runtime events list"""
    if not hasattr(_runtime_local, 'events'):
        _runtime_local.events = []
    return _runtime_local.events


def _clear_runtime_events():
    """Clear thread-local runtime events"""
    _runtime_local.events = []


def _get_mocked_modules() -> set:
    """Get thread-local set of mocked module names"""
    if not hasattr(_runtime_local, 'mocked_modules'):
        _runtime_local.mocked_modules = set()
    return _runtime_local.mocked_modules


def _clear_mocked_modules():
    """Clear thread-local mocked modules"""
    _runtime_local.mocked_modules = set()


# ======================================================
# Store original functions for restoration
# ======================================================

_ORIGINAL_OPEN = builtins.open
_ORIGINAL_OS_SYSTEM = os.system
_ORIGINAL_SOCKET = socket.socket

_ORIGINAL_SUBPROCESS_RUN = subprocess.run
_ORIGINAL_SUBPROCESS_CALL = subprocess.call
_ORIGINAL_SUBPROCESS_POPEN = subprocess.Popen
_ORIGINAL_IO_OPEN = io.open

_ORIGINAL_PATH_OPEN = Path.open
_ORIGINAL_PATH_READ_TEXT = Path.read_text
_ORIGINAL_PATH_READ_BYTES = Path.read_bytes
_ORIGINAL_PATH_WRITE_TEXT = Path.write_text
_ORIGINAL_PATH_WRITE_BYTES = Path.write_bytes

_ORIGINAL_SYS_EXIT = sys.exit
_ORIGINAL_BUILTINS_EXIT = exit
_ORIGINAL_BUILTINS_QUIT = quit

_ORIGINAL_IMPORT = builtins.__import__
_ORIGINAL_ARGV = None


# ======================================================
# Hook functions
# ======================================================

def _hook_open(*args, **kwargs):
    _get_runtime_events().append("file")
    return MockFile()


def _hook_system(*args, **kwargs):
    _get_runtime_events().append("command")
    return 0


def _hook_socket(*args, **kwargs):
    _get_runtime_events().append("network")
    return MockSocket()


def _hook_subprocess_run(*args, **kwargs):
    _get_runtime_events().append("command")
    # Return a mock CompletedProcess object
    class MockCompletedProcess:
        def __init__(self):
            self.returncode = 0
            self.stdout = ""
            self.stderr = ""
    return MockCompletedProcess()


def _hook_subprocess_call(*args, **kwargs):
    _get_runtime_events().append("command")
    return 0


def _hook_subprocess_popen(*args, **kwargs):
    _get_runtime_events().append("command")
    # Return a mock Popen object
    class MockPopen:
        def __init__(self):
            self.returncode = 0
            self.pid = 0
        def communicate(self, *args, **kwargs):
            return ("", "")
        def wait(self, *args, **kwargs):
            return 0
        def poll(self):
            return 0
    return MockPopen()


# Path method hooks
def _hook_path_open(self, *args, **kwargs):
    _get_runtime_events().append("file")
    return MockFile()


def _hook_path_read_text(self, *args, **kwargs):
    _get_runtime_events().append("file")
    return ""


def _hook_path_read_bytes(self, *args, **kwargs):
    _get_runtime_events().append("file")
    return b""


def _hook_path_write_text(self, *args, **kwargs):
    _get_runtime_events().append("file")
    return 0


def _hook_path_write_bytes(self, *args, **kwargs):
    _get_runtime_events().append("file")
    return 0


def _hook_exit(code=0):
    """Intercept exit calls and raise exception instead of exiting"""
    raise MockExit(code)


def _hook_import(name, globals=None, locals=None, fromlist=(), level=0):
    """
    Custom import hook that falls back to mock modules when imports fail.
    This allows runtime scanning even when dependencies are not installed.
    """
    try:
        # Try normal import first
        return _ORIGINAL_IMPORT(name, globals, locals, fromlist, level)
    except (ImportError, ModuleNotFoundError):
        # If import fails, return a mock module
        mock_module = MockModule(name)

        # Track that we mocked this module (for cleanup)
        _get_mocked_modules().add(name)

        # Cache it in sys.modules to avoid repeated mock creation
        sys.modules[name] = mock_module

        # If importing specific items (from X import Y), handle fromlist
        if fromlist:
            for item in fromlist:
                setattr(mock_module, item, MockModule(f"{name}.{item}"))

        return mock_module


# ======================================================
# Install/Uninstall hooks
# ======================================================

def install_runtime_hooks(fake_argv=None):
    """Install all runtime monitoring hooks"""
    global _ORIGINAL_ARGV

    # Hook import system to allow missing dependencies
    builtins.__import__ = _hook_import

    # Hook exit functions to prevent scanned code from killing the auditor
    sys.exit = _hook_exit
    builtins.exit = _hook_exit
    builtins.quit = _hook_exit

    # Mock sys.argv to prevent scanned code from parsing auditor's arguments
    _ORIGINAL_ARGV = sys.argv.copy()
    sys.argv = fake_argv if fake_argv is not None else ["<scanned_file>"]

    # Hook builtin and os file/command operations
    builtins.open = _hook_open
    os.system = _hook_system
    socket.socket = _hook_socket

    # Hook subprocess module (multiple entry points)
    subprocess.run = _hook_subprocess_run
    subprocess.call = _hook_subprocess_call
    subprocess.Popen = _hook_subprocess_popen

    # Hook io module (alternative to builtins.open)
    io.open = _hook_open

    # Hook Path methods (pathlib file operations)
    Path.open = _hook_path_open
    Path.read_text = _hook_path_read_text
    Path.read_bytes = _hook_path_read_bytes
    Path.write_text = _hook_path_write_text
    Path.write_bytes = _hook_path_write_bytes


def uninstall_runtime_hooks():
    """Restore all original functions"""
    global _ORIGINAL_ARGV

    # Restore import system
    builtins.__import__ = _ORIGINAL_IMPORT

    # Restore exit functions
    sys.exit = _ORIGINAL_SYS_EXIT
    builtins.exit = _ORIGINAL_BUILTINS_EXIT
    builtins.quit = _ORIGINAL_BUILTINS_QUIT

    # Restore sys.argv
    if _ORIGINAL_ARGV is not None:
        sys.argv = _ORIGINAL_ARGV

    # Clean up mocked modules from sys.modules
    for module_name in _get_mocked_modules():
        sys.modules.pop(module_name, None)

    # Restore all original functions
    builtins.open = _ORIGINAL_OPEN
    os.system = _ORIGINAL_OS_SYSTEM
    socket.socket = _ORIGINAL_SOCKET
    subprocess.run = _ORIGINAL_SUBPROCESS_RUN
    subprocess.call = _ORIGINAL_SUBPROCESS_CALL
    subprocess.Popen = _ORIGINAL_SUBPROCESS_POPEN
    io.open = _ORIGINAL_IO_OPEN

    # Restore Path methods
    Path.open = _ORIGINAL_PATH_OPEN
    Path.read_text = _ORIGINAL_PATH_READ_TEXT
    Path.read_bytes = _ORIGINAL_PATH_READ_BYTES
    Path.write_text = _ORIGINAL_PATH_WRITE_TEXT
    Path.write_bytes = _ORIGINAL_PATH_WRITE_BYTES


# ======================================================
# Runtime scanning
# ======================================================

def runtime_scan(path: Path) -> Tuple[List[Dict[str, Any]], bool]:
    """
    Scan a file for runtime behavior.

    Returns:
        Tuple of (findings, had_error) where findings is a list of detected issues
        and had_error is True if execution failed.
    """
    # Clear previous events and mocked modules (thread-safe)
    _clear_runtime_events()
    _clear_mocked_modules()

    # Read file content BEFORE installing hooks to avoid breaking file operations
    try:
        content = path.read_text()
    except Exception as e:
        return ([{"category": "runtime_read_error", "line": LINE_RUNTIME, "details": str(e)}], True)

    # Prepare a minimal globals dict with standard Python variables
    # Note: We use the same dict for globals and locals so imports are accessible
    exec_globals = {
        "__name__": "__main__",
        "__file__": str(path),
        "__builtins__": builtins,
        "__doc__": None,
        "__package__": None,
    }

    # Create a fake sys.argv that won't cause argument parsing issues
    # Use the scanned file name as argv[0]
    fake_argv = [str(path)]

    had_error = False

    # Suppress output from scanned code
    import io as io_module
    old_stdout = sys.stdout
    old_stderr = sys.stderr
    sys.stdout = io_module.StringIO()
    sys.stderr = io_module.StringIO()

    try:
        install_runtime_hooks(fake_argv=fake_argv)
        try:
            # Use exec_globals for both globals and locals (defaults when only one arg provided)
            exec(content, exec_globals)
        except MockExit as e:
            # Scanned code called exit() - this is fine, just stop execution
            pass
        except Exception as e:
            # Other errors - mark as error but don't print
            had_error = True
        finally:
            # Always restore original functions and clean up mocked modules
            uninstall_runtime_hooks()
    finally:
        # Restore stdout/stderr
        sys.stdout = old_stdout
        sys.stderr = old_stderr

    # Get thread-local events
    events = _get_runtime_events()
    findings = (
        [{"category": "runtime_event", "line": LINE_RUNTIME}]
        if events else []
    )

    # Add error finding if execution failed
    if had_error:
        findings.append({"category": "runtime_execution_error", "line": LINE_RUNTIME})

    return (findings, had_error)

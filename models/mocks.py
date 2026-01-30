"""
Mock objects for sandboxed runtime execution.

These classes provide safe alternatives to dangerous operations during runtime scanning,
allowing code to execute without performing actual file I/O, network calls, or system commands.
"""


class MockExit(Exception):
    """
    Raised when scanned code tries to exit.

    Prevents sys.exit() calls from terminating the auditor process.
    """
    def __init__(self, code=0):
        self.code = code
        super().__init__(f"Mock exit with code {code}")


class MockModule:
    """
    Mock module that returns mock objects for any attribute access.

    Used to simulate missing dependencies during runtime scanning, allowing
    code to execute even when imports fail.
    """
    def __init__(self, name="MockModule", is_class=False):
        self.__name__ = name
        self.__file__ = f"<mock {name}>"
        self._is_class = is_class

    def __getattr__(self, name):
        # Return a new MockModule that can act as class, function, or attribute
        return MockModule(f"{self.__name__}.{name}", is_class=False)

    def __call__(self, *args, **kwargs):
        # When called, return a new instance
        return MockModule(f"{self.__name__}()", is_class=False)

    # Support for class inheritance: class MyClass(SomeMockModule)
    def __mro_entries__(self, bases):
        """Required for using mock as a base class"""
        return (object,)  # Fall back to object as base class

    # Comparison operators (for version checks like sys.version_info >= (3, 8))
    def __lt__(self, other):
        return False

    def __le__(self, other):
        return False

    def __gt__(self, other):
        return True

    def __ge__(self, other):
        return True

    def __eq__(self, other):
        return False

    def __ne__(self, other):
        return True

    # Numeric operators (in case code does math with mock values)
    def __add__(self, other):
        return MockModule(f"{self.__name__}+")

    def __sub__(self, other):
        return MockModule(f"{self.__name__}-")

    def __mul__(self, other):
        return MockModule(f"{self.__name__}*")

    def __truediv__(self, other):
        return MockModule(f"{self.__name__}/")

    def __floordiv__(self, other):
        return MockModule(f"{self.__name__}//")

    def __mod__(self, other):
        return MockModule(f"{self.__name__}%")

    def __pow__(self, other):
        return MockModule(f"{self.__name__}**")

    # Reverse operators
    def __radd__(self, other):
        return MockModule(f"+{self.__name__}")

    def __rsub__(self, other):
        return MockModule(f"-{self.__name__}")

    # Boolean conversion (assume truthy)
    def __bool__(self):
        return True

    # String/repr for debugging
    def __str__(self):
        return f"<MockModule {self.__name__}>"

    def __repr__(self):
        return f"<MockModule {self.__name__}>"

    # Length (for iteration checks)
    def __len__(self):
        return 0

    # Item access (for dict-like or list-like access)
    def __getitem__(self, key):
        return MockModule(f"{self.__name__}[{key}]")

    def __setitem__(self, key, value):
        pass

    def __delitem__(self, key):
        pass

    def __contains__(self, item):
        return False

    # Iteration support
    def __iter__(self):
        return iter([])

    # Context manager support (for 'with' statements)
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    # Descriptor protocol
    def __get__(self, obj, objtype=None):
        return self

    def __set__(self, obj, value):
        pass

    # Async support
    def __await__(self):
        return iter([])

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class MockFile:
    """
    Mock file object that supports context manager protocol.

    Provides safe alternative to actual file operations during runtime scanning.
    """
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, *args):
        return ""

    def readline(self, *args):
        return ""

    def readlines(self, *args):
        return []

    def write(self, *args):
        return 0

    def writelines(self, *args):
        pass

    def close(self):
        pass

    def flush(self):
        pass

    def seek(self, *args):
        return 0

    def tell(self):
        return 0

    def __iter__(self):
        return iter([])

    def __next__(self):
        raise StopIteration


class MockSocket:
    """
    Mock socket object that prevents network operations.

    Tracks network access attempts while preventing actual connections.
    """
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def connect(self, *args):
        from ..scanners.runtime_scanner import _get_runtime_events
        _get_runtime_events().append("network")
        raise RuntimeError("Network access blocked during audit")

    def bind(self, *args):
        from ..scanners.runtime_scanner import _get_runtime_events
        _get_runtime_events().append("network")

    def listen(self, *args):
        from ..scanners.runtime_scanner import _get_runtime_events
        _get_runtime_events().append("network")

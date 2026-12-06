"""keysteward: a local key broker that serves named secrets to sanctioned tools."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("ildan-keysteward")
except PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "0.0.0+unknown"

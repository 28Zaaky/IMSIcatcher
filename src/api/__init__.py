"""REST API module"""

try:
    from .rest_api import app, run_api
    __all__ = ['app', 'run_api']
except ImportError:
    __all__ = []

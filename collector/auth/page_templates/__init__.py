"""Authentication HTML templates split by page to keep modules reviewable."""

from .login import LOGIN_HTML
from .signup import SIGNUP_HTML
from .supabase_login import SUPABASE_LOGIN_HTML

__all__ = ["LOGIN_HTML", "SIGNUP_HTML", "SUPABASE_LOGIN_HTML"]

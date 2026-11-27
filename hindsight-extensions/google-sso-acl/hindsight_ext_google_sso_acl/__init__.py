"""Google Workspace SSO and per-bank access control for Hindsight.

Three classes, one per server slot; configure all three together:

    HINDSIGHT_API_TENANT_EXTENSION=hindsight_ext_google_sso_acl:GoogleSsoTenantExtension
    HINDSIGHT_API_OPERATION_VALIDATOR_EXTENSION=hindsight_ext_google_sso_acl:BankAclValidatorExtension
    HINDSIGHT_API_HTTP_EXTENSION=hindsight_ext_google_sso_acl:SsoHttpExtension

See README.md for the settings.
"""

from .http import SsoHttpExtension
from .tenant import GoogleSsoTenantExtension
from .validator import BankAclValidatorExtension

__all__ = ["BankAclValidatorExtension", "GoogleSsoTenantExtension", "SsoHttpExtension"]

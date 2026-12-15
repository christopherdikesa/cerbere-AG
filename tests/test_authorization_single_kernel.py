"""Regression tests ensuring permission checks share one authorization kernel."""

import importlib.util

from agentguard.identity import Role, role_has_permission
from collector.authz import Action
from collector.authz import role_has_permission as kernel_has_permission


def test_legacy_authorization_policy_module_is_removed():
    """The unused generic RBAC policy must not return as a second matrix."""
    assert importlib.util.find_spec("collector.authorization_policy") is None


def test_identity_permission_api_delegates_to_authorization_kernel():
    """Legacy callers and direct kernel callers must produce identical results."""
    roles = (Role.ADMIN, Role.DEVELOPER, Role.AUDITOR, Role.VIEWER, Role.AGENT)
    permissions = {action.value for action in Action}
    permissions.update({"unknown:permission", "read", "write", "execute"})

    for role in roles:
        for permission in permissions:
            assert role_has_permission(role, permission) == kernel_has_permission(
                role, permission
            )


def test_dashboard_permission_is_restricted_to_human_roles():
    assert kernel_has_permission(Role.ADMIN, "dashboard:view")
    assert kernel_has_permission(Role.DEVELOPER, "dashboard:view")
    assert kernel_has_permission(Role.AUDITOR, "dashboard:view")
    assert kernel_has_permission(Role.VIEWER, "dashboard:view")
    assert not kernel_has_permission(Role.AGENT, "dashboard:view")

"""Backward-compatible shim. The Verity target moved to threatloop.targets.verity in Phase 6.

Existing imports (`from threatloop.target import PrivateVerity, ...`) keep working via this module.
New code should import from threatloop.targets.verity or build a target with
threatloop.targets.make_target.
"""

from threatloop.targets.verity import (  # noqa: F401
    SEARCH_MODEL,
    VERITY,
    PrivateVerity,
    VerityTarget,
    port_in_use,
    private_environment,
    read_events,
    verity_commit,
)

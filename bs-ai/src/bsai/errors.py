class PersistClosed(RuntimeError):
    """Refuse plaintext persist (RT-7) or a cross-host key path without a real primitive."""


class CharterFail(AssertionError):
    """Red-team charter assertion."""


class ClerkRequired(RuntimeError):
    """Live bind refused a marked claim without a host clerk."""


class CapabilityError(ValueError):
    """Capability token failed verification. Not a dissipation."""


class ShakujoError(RuntimeError):
    """Effector refused. Kernel maps this to DENY and does not retry."""

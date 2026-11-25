"""Excepciones de la lógica de la aplicación."""


class UserExistsError(Exception):
    """Ya existe un usuario con ese nombre."""


class InvalidUsernameError(Exception):
    """El nombre de usuario no es válido."""


class WeakPasswordError(Exception):
    """La contraseña no cumple los requisitos mínimos."""


class AuthError(Exception):
    """Usuario o contraseña incorrectos."""


class AccountLockedError(Exception):
    """Cuenta bloqueada temporalmente por demasiados intentos fallidos."""

class CollectionExistsError(Exception):
    """Ya existe una colección con ese nombre."""

class CollectionNotFoundError(Exception):
    """La colección no existe o no pertenece al usuario."""


class ImageNotFoundError(Exception):
    """La imagen no existe o no pertenece al usuario."""


class ManifestVerificationError(Exception):
    """La firma del manifiesto no verifica o el manifiesto está manipulado."""


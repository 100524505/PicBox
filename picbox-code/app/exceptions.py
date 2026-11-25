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


"""Excepciones de la lógica de la aplicación."""

#Errores de usuario y autenticación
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

class UserNotFoundError(Exception):
    """El usuario no existe."""

#Errores de configuración
class ConfigError(RuntimeError):
    """Falta configuración necesaria (huella o passphrase de la CA)."""

#Errores de colecciones e imágenes
class CollectionExistsError(Exception):
    """Ya existe una colección con ese nombre."""

class CollectionNotFoundError(Exception):
    """La colección no existe o no pertenece al usuario."""

class ImageNotFoundError(Exception):
    """La imagen no existe o no pertenece al usuario."""


#Errores de manifiesto
class ManifestError(Exception):
    """El manifiesto no es válido (estructura, firma o contenido)."""

class ManifestVerificationError(Exception):
    """La firma del manifiesto no verifica o el manifiesto está manipulado."""


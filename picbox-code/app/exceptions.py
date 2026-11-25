"""Excepciones de la lógica de aplicación de PicBox."""


class UserExistsError(Exception):
    """Ya existe un usuario con ese nombre."""

    
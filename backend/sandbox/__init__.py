"""Standalone sandbox services (fetch / file / qr).

Nothing in this package imports backend core modules (api, database, security, services,
intelligence); each service depends only on the standard library plus optional packages
(``fastapi`` for the app modules, ``pillow``/``opencv``/``numpy`` for QR decoding).
"""

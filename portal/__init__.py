"""LLDAP portal package. Importing it builds the Flask app.

Modules are imported in the order the former single-file app.py executed its
top-level code (settings load, audit log, rate limiter, route registration).
"""

from portal import (webapp, settings, constants, auditlog, security, storage,  # noqa: F401
                    directory, mail, access_notify, validation, turnstile, reset, routes_public,
                    routes_admin, handlers)

MODULES = (webapp, settings, constants, auditlog, security, storage, directory, mail,
           validation, turnstile, reset, routes_public, routes_admin, handlers)

app = webapp.app

access_notify.restore()
directory.start_directory_poller()

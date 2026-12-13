"""Read-only TAXII 2.1 on the high side.

``index`` keeps the view the server answers from and needs only the standard library; the
receiver updates it as a sink. ``app`` is the HTTP server and needs the ``taxii`` extra.
"""
